import {keys as pinnedKeys} from "../server/permits.js";
// Isolated candidate: registration is not consent to system data.
import {deviceRulesOf} from "../server/safety.js";
import {scopedFetch} from "../worker/device-worker.js";
import {DeviceRegistry,DeviceQueue,runArgs,commandHash,deviceDigest} from "../worker/device-scope.js";
import {LinuxGrant} from "../worker/linux-grant.js";
import {DevicePresence} from "../worker/device-presence.js";
import {DevicePairing,pairingDigest,LABEL,shortCode,pairSource} from "../worker/device-pairing.js";
import {owner,read,issue,verify} from "./owner-enrollment-entry.js";
import {requestTranslator,translator} from "../server/i18n.js";
import {journalWords} from "../server/journal-words.js";
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const hash=/^[0-9a-f]{64}$/;
const security={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"same-origin","Strict-Transport-Security":"max-age=31536000",
  "Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"};
const error=(status)=>Response.json({error:"linux_read_denied"},{status,headers:security});
const officialOrigin=null; // C396 (audit): the old hosted QA site is no longer a trusted form origin
function page(id,until,state,proof,runProof=null,info=null,testProof=null,testStarted=null,approveTestProof=null,diagnosticsProof=null,diagnosticsActive=false,workspace=false,tr=translator("en")){
  const kind=workspace==="session"?"session":workspace==="command"?"command":workspace==="terminal"?"terminal":workspace==="read"?"read":workspace?"workspace":"diag";
  const description=tr("linux.desc_"+kind+"_"+state);
  const heading=kind==="session"?tr("linux.session_title"):kind==="command"?tr("linux.command_title"):kind==="terminal"?tr("linux.terminal_title"):(kind==="workspace"||kind==="read")?tr("linux.workspace_title"):tr("linux.diagnostics_title");
  const detail=kind==="diag"?"<ul><li>"+tr("linux.diag_os")+"</li><li>"+tr("linux.diag_cpu")+"</li><li>"+tr("linux.diag_memory")+"</li><li>"+tr("linux.diag_uptime")+"</li></ul><p>"+tr("linux.diag_note")+"</p>":"<p><code>~/idc-workspace</code></p><p>"+tr("linux."+kind+"_detail")+"</p>";
  const action=state==="pending"?(workspace==="session"?"approve-terminal-session":workspace==="command"?"approve-terminal-command":workspace==="terminal"?"approve-terminal":workspace==="read"?"approve-workspace-read":workspace?"approve-workspace":"approve"):state==="active"?"revoke":null;
  const confirmLabel=kind==="session"?tr("linux.approve_session"):kind==="command"?tr("linux.approve_command"):kind==="terminal"?tr("linux.approve_git_status"):kind==="read"?tr("linux.approve_documents"):kind==="workspace"?tr("linux.approve_listing"):workspace?tr("linux.revoke_project"):action==="approve"?tr("linux.approve_diagnostics"):tr("linux.revoke_diagnostics");
  let form="";
  if(action&&proof){
    form+='<form method="post" action="/owner-linux-read/'+action+'"><input type="hidden" name="csrf" value="'+proof+'">';
    if(action==="approve-terminal-command")form+='<label for=command>'+tr("linux.exact_command")+'</label><textarea id="command" name="command" required maxlength=1024 rows=5 style="width:100%;box-sizing:border-box;background:#07111a;color:#eaf0f6;font:16px monospace;"></textarea>';
    form+='<button name="confirm" value="yes">'+confirmLabel+'</button></form>';
  }
  if(state==="active"&&runProof)form+='<form method="post" action="/owner-linux-read/run"><input type="hidden" name="csrf" value="'+runProof+'"><button name="confirm" value="yes">'+tr("linux.get_info")+'</button></form>';
  if(state==="active"&&testProof)form+='<form method="post" action="/owner-linux-read/test-revoke"><input type="hidden" name="csrf" value="'+testProof+'"><button name="confirm" value="yes">'+tr("linux.test_revoke")+'</button></form><p>'+tr("linux.test_revoke_note")+'</p>';
  if(state==="pending"&&approveTestProof)form+='<form method="post" action="/owner-linux-read/approve-test-revoke"><input type="hidden" name="csrf" value="'+approveTestProof+'"><button name="confirm" value="yes">'+tr("linux.approve_test_revoke")+'</button></form><p>'+tr("linux.approve_test_revoke_note")+'</p>';
  if(diagnosticsProof)form+='<p>'+tr("linux.processes_note")+'</p><form method="post" action="/owner-linux-read/approve-diagnostics"><input type="hidden" name="csrf" value="'+diagnosticsProof+'"><button name="confirm" value="yes">'+tr("linux.approve_processes")+'</button></form>';
  if(diagnosticsActive)form+='<p>'+tr("linux.processes_active")+'</p>';
  if(testStarted===true)form+='<p>'+tr("linux.start_confirmed")+'</p>';
  else if(testStarted===false)form+='<p>'+tr("linux.start_not_confirmed")+'</p>';
  const result=info?'<h2>'+tr("linux.result_title")+'</h2><ul><li>'+tr("linux.info_os",{os:info.os})+'</li><li>'+tr("linux.info_arch",{arch:info.arch})+'</li><li>'+tr("linux.info_cpu",{n:info.cpu_count})+'</li><li>'+tr("linux.info_memory",{avail:info.memory_available_bytes,total:info.memory_total_bytes})+'</li><li>'+tr("linux.info_uptime",{secs:info.uptime_secs})+'</li></ul>':"";
  return new Response('<!doctype html><html lang="'+tr.lang+'" dir="'+tr.dir+'"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+tr("linux.page_title")+'</title><style>body{font:17px system-ui;background:#0b1420;color:#eaf0f6;margin:0}main{max-width:460px;margin:8vh auto;padding:24px;border:1px solid #334354;border-radius:15px;background:#132130}h1{font-size:24px}h1 span{color:#00dce7}p,li{line-height:1.5}code{overflow-wrap:anywhere}button{display:block;width:100%;margin-top:12px;padding:14px;background:#00dce7;color:#081522;border:0;border-radius:8px;font:700 16px system-ui;cursor:pointer}</style><main><h1>Kassentra <span>IDC</span></h1><h2>'+heading+'</h2><p>'+description+'</p><p><code>'+id+'</code></p><p>'+tr("linux.until",{time:new Date(until).toISOString()})+'</p>'+detail+form+result+'</main></html>',{status:testStarted===false?409:200,headers:{...security,"Content-Type":"text/html; charset=utf-8"}});
}
const SHIFT_HOURS=[1,8,12];
const esc=v=>String(v).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]);
function journalHtml(rows,tz,tr=translator("en")){
  if(!rows?.length)return "<h2>"+tr("journal.title")+"</h2><p>"+tr("journal.empty")+"</p>";
  const fmt=new Intl.DateTimeFormat(tr.locale,{timeZone:tz,day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit"});
  const T='<table style="width:100%;border-collapse:collapse;font-size:14px">',row=r=>'<tr style="border-top:1px solid #334354"><td style="padding:6px 4px;white-space:nowrap;vertical-align:top">'+esc(fmt.format(new Date(r.created)))+'</td><td style="padding:6px 4px;vertical-align:top"><b>'+esc(r.op.replace(/^rdc_/,"idc_"))+'</b><br><code>'+(r.client?"<b>"+esc(r.client)+":</b> ":"")+esc(journalWords(r.summary,tr.lang))+'</code></td><td style="padding:6px 4px;vertical-align:top">'+esc(journalWords(r.result,tr.lang))+'</td></tr>';
  // C211: only the latest action is shown; the rest opens on demand.
  const rest=rows.length>1?'<details style="margin-top:6px"><summary>'+tr("journal.all",{n:rows.length})+'</summary>'+T+rows.slice(1).map(row).join("")+'</table></details>':"";
  return "<h2>"+tr("journal.title_7d")+'</h2><p style="margin:4px 0">'+tr("journal.last_action")+"</p>"+T+row(rows[0])+"</table>"+rest;
}
// Release mode, many devices: resolve the target device of this request without trusting it.
// Device routes: the caller's own device_id + credential digest (verified later against the registry).
// MCP: an active device of the authenticated owner named by device_id, or the device of the owner's job.
async function releaseTarget(request,env,path){
  try{
    if(path.startsWith("/device-agent/")){
      const d=JSON.parse(await read(request.clone(),131072));
      if(typeof d?.device_id!=="string"||!uuid.test(d.device_id))return null;
      return {id:d.device_id,digest:await deviceDigest(d.token)};
    }
    if(path==="/mcp"){
      const who=await owner(request);if(!who)return null;
      const m=JSON.parse(await read(request.clone(),131072));
      const a=m?.method==="tools/call"?m.params?.arguments:null;
      if(!a||typeof a!=="object")return null;
      let dev=typeof a.device_id==="string"&&uuid.test(a.device_id)?a.device_id:null;
      if(!dev&&typeof a.job_id==="string"&&uuid.test(a.job_id))dev=(await env.DB.prepare("SELECT device FROM stage1b_linux_jobs WHERE id=? AND owner=?").bind(a.job_id,who).first())?.device??null;
      if(!dev)return null;
      const row=await env.DB.prepare("SELECT device,digest FROM stage1b_active_devices WHERE owner=? AND device=?").bind(who,dev).first();
      return row?{id:row.device,digest:row.digest}:null;
    }
  }catch{}
  return null;
}
async function ownerPage(env,who,primary,csrfEnv,status=200,tr=translator("en")){
  const grant=new LinuxGrant(env.DB),tz=env.KASSENTRA_OWNER_TZ||"Asia/Jerusalem";
  const {results:devices}=await env.DB.prepare("SELECT device,generation,digest FROM stage1b_active_devices WHERE owner=? ORDER BY device").bind(who).all();
  let labels={};try{const {results}=await env.DB.prepare("SELECT device,label FROM stage1b_device_labels WHERE owner=?").bind(who).all();labels=Object.fromEntries(results.map(x=>[x.device,x.label]))}catch{}
  devices.sort((a,b)=>(a.device===primary?-1:b.device===primary?1:0));
  let html="";
  for(const d of devices){
    const shift=await grant.current(d.device,d.digest),until=shift?.deadline??shift?.expires??0,active=until>Date.now();
    const k=a=>"idc-shift:"+a+":"+d.generation+":"+d.digest;
    const proof=await issue(csrfEnv,who,d.device,k(active?"revoke":"approve"),active?until:0);
    let journal="";try{journal=journalHtml(await new DeviceQueue(env.DB,undefined,undefined,"linux-read").journal(who,d.device),tz,tr)}catch{}
    const dev='<input type="hidden" name="device" value="'+d.device+'">';
    html+='<section style="border-top:2px solid #334354;margin-top:18px"><h2>'+esc(labels[d.device]??tr("owner.device_name",{id:d.device.slice(0,8)}))+'</h2><p><code>'+d.device+'</code></p>';
    const pinned=env.IDC_SERVER==="1"&&(await pinnedKeys(env.DB,d.device))?.length;
    if(pinned)html+='<p>Доступ к этому компьютеру открывается и продлевается только в приложении Kassentra IDC.<br>Open or extend access to this computer in the Kassentra IDC app only.</p>';
    if(active)html+='<p>'+tr("owner.access_open_until",{time:"<b>"+new Date(until).toISOString()+"</b>"})+(shift.scope==="terminal-session-android"?tr("owner.phone_on"):tr("owner.phone_off"))+'</p><form method="post" action="/owner/revoke"><input type="hidden" name="csrf" value="'+proof+'">'+dev+'<button class="stop" name="confirm" value="yes">'+tr("owner.close_now")+'</button></form>';
    else if(!pinned)html+='<p>'+tr("owner.open_hint")+'</p><form method="post" action="/owner/approve"><input type="hidden" name="csrf" value="'+proof+'">'+dev+'<p>'+SHIFT_HOURS.map(h=>'<label style="margin-right:14px"><input type="radio" name="hours" value="'+h+'"'+(h===8?" checked":"")+'> '+tr("hours_short",{n:h})+'</label>').join("")+'</p><p><label><input type="checkbox" name="android" value="1">'+tr("owner.phone_checkbox")+'</label></p><button name="confirm" value="yes">'+tr("owner.open_shift")+'</button></form>';
    html+='<form method="post" action="/owner/label" style="margin-top:8px"><input type="hidden" name="csrf" value="'+(await issue(csrfEnv,who,d.device,k("label"),0))+'">'+dev+'<input name="label" maxlength="40" placeholder="'+esc(tr("owner.name_placeholder"))+'" style="width:60%;padding:8px"> <button name="confirm" value="yes" style="display:inline;width:auto;padding:8px 14px">'+tr("owner.rename")+'</button></form>'+journal+'</section>';
  }
  const {results:pending}=await env.DB.prepare("SELECT device,expires,credential_digest,code_digest FROM stage1b_device_pairing p WHERE expires>? AND NOT EXISTS(SELECT 1 FROM stage1b_device_credentials c WHERE c.device=p.device) ORDER BY expires").bind(Date.now()).all();
  if(pending.length){
    html+='<section style="border-top:2px solid #334354;margin-top:18px"><h2>'+tr("owner.new_devices")+'</h2><p>'+tr("owner.new_devices_hint")+'</p>';
    for(const p of pending)html+='<form method="post" action="/owner/pair"><input type="hidden" name="csrf" value="'+(await issue(csrfEnv,who,p.device,"idc-pair",0))+'"><input type="hidden" name="device" value="'+p.device+'"><p><code>'+p.device+'</code> · <code>'+(await shortCode(p))+'</code></p><input name="code" maxlength="32" placeholder="'+esc(tr("owner.code_placeholder"))+'" style="width:100%;padding:8px;font-family:monospace"><input name="label" maxlength="40" placeholder="'+esc(tr("owner.label_placeholder"))+'" style="width:100%;padding:8px;margin-top:6px"><button name="confirm" value="yes">'+tr("owner.pair_device")+'</button></form>';
    html+="</section>";
  }
  return new Response('<!doctype html><html lang="'+tr.lang+'" dir="'+tr.dir+'"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+tr("owner.page_title")+'</title><style>body{font:17px system-ui;background:#0b1420;color:#eaf0f6;margin:0}main{max-width:520px;margin:6vh auto;padding:24px;border:1px solid #334354;border-radius:15px;background:#132130}h1 span{color:#00dce7}p{line-height:1.5}code{overflow-wrap:anywhere}input{background:#07111a;color:#eaf0f6;border:1px solid #334354;border-radius:6px;box-sizing:border-box}button{display:block;width:100%;margin-top:12px;padding:14px;background:#00dce7;color:#081522;border:0;border-radius:8px;font:700 16px system-ui}button.stop{background:#e8615a;color:#fff}</style><main><h1>Kassentra <span>IDC</span></h1>'+html+'</main></html>',{status,headers:{...security,"Content-Type":"text/html; charset=utf-8"}});
}
function shiftPage(id,until,proof,status=200,phone=false,journal="",tr=translator("en")){
  const active=until>Date.now();
  const head='<!doctype html><html lang="'+tr.lang+'" dir="'+tr.dir+'"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+tr("owner.page_title")+'</title><style>body{font:17px system-ui;background:#0b1420;color:#eaf0f6;margin:0}main{max-width:460px;margin:8vh auto;padding:24px;border:1px solid #334354;border-radius:15px;background:#132130}h1 span{color:#00dce7}p{line-height:1.5}code{overflow-wrap:anywhere}button{display:block;width:100%;margin-top:12px;padding:14px;background:#00dce7;color:#081522;border:0;border-radius:8px;font:700 16px system-ui}button.stop{background:#e8615a;color:#fff}</style><main><h1>Kassentra <span>IDC</span></h1><p><code>'+id+'</code></p>';
  const body=active?'<p>'+tr("owner.access_open_until",{time:"<b>"+new Date(until).toISOString()+"</b>"})+(phone?tr("owner.phone_on"):tr("owner.phone_off"))+'</p><form method="post" action="/owner/revoke"><input type="hidden" name="csrf" value="'+proof+'"><button class="stop" name="confirm" value="yes">'+tr("owner.close_now")+'</button></form>':'<p>'+tr("shiftpage.open_hint")+'</p><form method="post" action="/owner/approve"><input type="hidden" name="csrf" value="'+proof+'"><p>'+SHIFT_HOURS.map(h=>'<label style="margin-right:14px"><input type="radio" name="hours" value="'+h+'"'+(h===8?" checked":"")+'> '+tr("hours_short",{n:h})+'</label>').join("")+'</p><p><label><input type="checkbox" name="android" value="1">'+tr("owner.phone_checkbox")+'</label></p><button name="confirm" value="yes">'+tr("owner.open_shift")+'</button></form>';
  return new Response(head+body+journal+'</main></html>',{status,headers:{...security,"Content-Type":"text/html; charset=utf-8"}});
}
export default {async fetch(request,env){
  const tr=requestTranslator(request),render=(...a)=>{while(a.length<12)a.push(undefined);return page(...a,tr);};
  const url=new URL(request.url),path=url.pathname;
  if(url.search)return error(404);
  let id=env.KASSENTRA_LINUX_READ_DEVICE,digest=env.KASSENTRA_LINUX_READ_DIGEST;
  // Release mode: no deployment window; the owner's latest active signed shift (<=12 h) is the pin.
  const release=env.KASSENTRA_LINUX_READ_MODE==="release";
  const primary=id;
  if(release&&env.DB&&uuid.test(id??"")){const t=await releaseTarget(request,env,path);if(t){id=t.id;digest=t.digest}}
  let until=Number(env.KASSENTRA_LINUX_READ_UNTIL);
  const current=release&&uuid.test(id??"")&&hash.test(digest??"")&&env.DB?await new LinuxGrant(env.DB).current(id,digest):null;
  if(release)until=current?.deadline??current?.expires??0;
  const epoch=current?.expires??until;
  const configured=uuid.test(id??"")&&hash.test(digest??"")&&!!env.DB&&(release||(Number.isSafeInteger(until)&&until>=1&&until<=Date.now()+3600000));
  // Host discovery may occur before runtime bindings are available. Only
  // static protocol metadata may be served without a configured grant.
  if(path==="/mcp"){
    return scopedFetch(request,env,{id,digest,until,epoch},async(msg)=>{
      // Owner control-plane metadata does not authorize device operations.
      if(msg.jsonrpc==="2.0"&&msg.method==="tools/call"&&["rdc_list_devices","rdc_list_tasks"].includes(msg.params?.name)){
        if(!env.DB)return error(503);
        return await owner(request)?null:error(401);
      }
      if(!configured)return error(503);
      if(msg.jsonrpc==="2.0"&&msg.method==="tools/call"&&msg.params?.name==="rdc_get_access_status")return await owner(request)?null:error(401);
      const who=await owner(request);
      if(!who)return error(401);
      if(Date.now()>=until||(await new LinuxGrant(env.DB).active(id,digest,epoch))?.owner!==who)return error(403);
      return null;
    });
  }
  if(!configured)return error(503);
  const grant=new LinuxGrant(env.DB);
  if(release&&path.startsWith("/owner-linux-read"))return error(404);
  try{
    if(release&&path==="/device-agent/grant"){
      // Device-authenticated window discovery; reveals only the current deadline.
      if(request.method!=="POST"||!request.headers.get("content-type")?.startsWith("application/json"))return error(400);
      let data;try{data=JSON.parse(await read(request,1024))}catch{return error(400)}
      if(!data||typeof data!=="object"||Object.keys(data).sort().join(",")!=="device_id,token"||data.device_id!==id)return Response.json({error:"unauthorized"},{status:401,headers:security});
      let d;try{d=await deviceDigest(data.token)}catch{return Response.json({error:"unauthorized"},{status:401,headers:security})}
      if(d!==digest||!await new DeviceRegistry(env.DB).auth(id,d))return Response.json({error:"unauthorized"},{status:401,headers:security});
      // C176: a device waiting for a shift is alive too; record contact after its credential checked (same fence as other touches).
      try{await new DevicePresence(env.DB).touch(id,d)}catch{}
      // C339: the owner's "change only the workspace" limit travels with the grant; the device enforces it.
      // Limits are stored under the owner's account name, devices under the owner's hash: look up by the device,
      // which the rules route only lets its own owner change.
      // C421: limits that cannot be read count as the strictest ones; the device checks "readonly" itself.
      const rules=await deviceRulesOf(env.DB,null,id),sandbox=rules.workspace_only;
      const readonly=rules.readonly||(current?.scope??"workspace-read")==="workspace-read";
      // C378: the owner's "files for the AI: home folder"; the workspace-only limit wins over it.
      const home=!sandbox&&rules.files_home;
      const signed=current&&env.IDC_SERVER==="1"?await env.DB.prepare("SELECT permit FROM stage1b_linux_grant_epochs WHERE device=? AND generation=? AND expires=? AND revoked=0").bind(id,current.generation,epoch).first():null;
      return Response.json({...(signed?.permit?{permit:JSON.parse(signed.permit)}:{}),...(rules.readonly_screen?{readonly_screen:true}:{}),grant_until:until>Date.now()?until:null,...(current?.deadline?{shift_id:epoch}:{}),...(sandbox?{sandbox:true}:{}),...(until>Date.now()&&readonly?{readonly:true}:{}),...(home?{files_home:true}:{})},{headers:security});
    }
    if(release&&path==="/device-pair/request"){
      // New device asks to be paired: only digests, bounded pending rows, owner approval required.
      if(request.method!=="POST"||!request.headers.get("content-type")?.startsWith("application/json"))return error(400);
      let data;try{data=JSON.parse(await read(request,1024))}catch{return error(400)}
      if(!data||typeof data!=="object"||!["code_digest,credential_digest,device_id","code_digest,credential_digest,device_id,short_code_hash"].includes(Object.keys(data).sort().join(","))||
        (data.short_code_hash!==undefined&&!/^[a-f0-9]{64}$/.test(data.short_code_hash)))return error(400);
      const pairing=new DevicePairing(env.DB);
      const ok=await pairing.limitedRequest(data.device_id,data.credential_digest,data.code_digest,
        env.pairSource??await pairSource(request),data.short_code_hash,env.IDC_SERVER==="1");
      if(ok===null)return error(429);
      return Response.json({pending:ok},{status:ok?202:409,headers:security});
    }
    if(release&&["/owner","/owner/approve","/owner/revoke","/owner/pair","/owner/label"].includes(path)){
      const who=await owner(request);
      if(!who)return error(401);
      const csrfEnv={KASSENTRA_OWNER_ENROLL_CSRF_KEY:env.KASSENTRA_LINUX_READ_CSRF_KEY};
      const mine=await env.DB.prepare("SELECT device,generation,digest FROM stage1b_active_devices WHERE owner=?").bind(who).all();
      // Self-hosted server: the owner is proven by the owner key, so a first device can be paired.
      if(!mine.results.length&&!(env.IDC_SERVER==="1"&&["/owner","/owner/pair"].includes(path)))return error(403);
      if(path==="/owner"){
        if(request.method!=="GET")return error(404);
        return ownerPage(env,who,primary,csrfEnv,200,tr);
      }
      if(request.method!=="POST")return error(404);
      const origin=request.headers.get("origin"),site=request.headers.get("sec-fetch-site");
      if((origin&&origin!=="null"&&origin!==officialOrigin&&origin!==url.origin)||(site&&site!=="same-origin"&&site!=="none"))return error(403);
      if(!request.headers.get("content-type")?.startsWith("application/x-www-form-urlencoded"))return error(400);
      let form;try{form=new URLSearchParams(await read(request,1024))}catch{return error(400)}
      const keys=[...form.keys()].filter(k=>k!=="device").sort().join(","),devField=form.get("device");
      if([...form.keys()].length!==new Set(form.keys()).size||form.get("confirm")!=="yes")return error(400);
      if(path==="/owner/pair"){
        if(keys!=="code,confirm,csrf,label"||!uuid.test(devField??""))return error(400);
        const code=form.get("code").trim().toLowerCase(),label=form.get("label").trim();
        if(!/^[0-9a-f]{32}$/.test(code)||!LABEL.test(label))return error(400);
        if(!await verify(csrfEnv,who,devField,"idc-pair",0,form.get("csrf")))return error(403);
        if(!await new DevicePairing(env.DB).approve(who,devField,await pairingDigest(code)))return error(409);
        await env.DB.prepare("INSERT OR REPLACE INTO stage1b_device_labels(device,owner,label) VALUES(?,?,?)").bind(devField,who,label).run();
        return ownerPage(env,who,primary,csrfEnv,200,tr);
      }
      // Device field optional for compatibility: default is the primary device.
      const target=mine.results.find(d=>d.device===(devField??primary));
      if(!target)return error(403);
      const k=a=>"idc-shift:"+a+":"+target.generation+":"+target.digest;
      const shift=await grant.current(target.device,target.digest),until=shift?.deadline??shift?.expires??0,active=until>Date.now();
      if(path==="/owner/label"){
        const label=(form.get("label")??"").trim();
        if(keys!=="confirm,csrf,label"||!LABEL.test(label))return error(400);
        if(!await verify(csrfEnv,who,target.device,k("label"),0,form.get("csrf")))return error(403);
        await env.DB.prepare("INSERT OR REPLACE INTO stage1b_device_labels(device,owner,label) VALUES(?,?,?)").bind(target.device,who,label).run();
        return ownerPage(env,who,primary,csrfEnv,200,tr);
      }
      const approve=path==="/owner/approve";
      const phone=approve&&keys==="android,confirm,csrf,hours";
      if(!(approve?(keys==="confirm,csrf,hours"||(phone&&form.get("android")==="1")):keys==="confirm,csrf"))return error(400);
      if(!await verify(csrfEnv,who,target.device,k(approve?"approve":"revoke"),approve?0:until,form.get("csrf")))return error(403);
      if(approve){
        const hours=Number(form.get("hours"));
        if(!SHIFT_HOURS.includes(hours))return error(400);
        if(env.sessionOwner&&(await pinnedKeys(env.DB,target.device))?.length)return Response.json({error:"permit_required"},{status:409,headers:security});
        if(!await grant.approve(who,target.device,target.digest,target.generation,Date.now()+hours*3600000,phone?"terminal-session-android":"terminal-session",null,env.sessionOwner?{owner:env.sessionOwner}:null))return error(409);
        return ownerPage(env,who,primary,csrfEnv,200,tr);
      }
      if(!active||!await grant.revoke(who,target.device,target.digest,target.generation,shift.expires))return error(409);
      return ownerPage(env,who,primary,csrfEnv,200,tr);
    }
    if(["/owner-linux-read","/owner-linux-read/approve","/owner-linux-read/revoke","/owner-linux-read/run","/owner-linux-read/test-revoke","/owner-linux-read/approve-test-revoke","/owner-linux-read/diagnostics","/owner-linux-read/approve-diagnostics","/owner-linux-read/workspace","/owner-linux-read/approve-workspace","/owner-linux-read/workspace-read","/owner-linux-read/approve-workspace-read","/owner-linux-read/terminal","/owner-linux-read/approve-terminal","/owner-linux-read/terminal-command","/owner-linux-read/approve-terminal-command","/owner-linux-read/terminal-session","/owner-linux-read/approve-terminal-session"].includes(path)){
      const who=await owner(request);
      if(!who)return error(401);
      const registered=await new DeviceRegistry(env.DB).auth(id,digest);
      if(registered?.owner!==who)return error(403);
      const generation=registered.generation;
      const csrfEnv={KASSENTRA_OWNER_ENROLL_CSRF_KEY:env.KASSENTRA_LINUX_READ_CSRF_KEY};
      const actionKey=action=>"linux-read:"+action+":"+generation+":"+digest;
      if(path==="/owner-linux-read"||((path==="/owner-linux-read/test-revoke"||(path==="/owner-linux-read/diagnostics"||(path==="/owner-linux-read/workspace"||path==="/owner-linux-read/workspace-read"||path==="/owner-linux-read/terminal"||path==="/owner-linux-read/terminal-command"||path==="/owner-linux-read/terminal-session")))&&request.method==="GET")){
        if(request.method!=="GET")return error(404);
        const record=await grant.record(who,id,generation);
        const now=Date.now();
        const active=record&&record.revoked===0&&record.expires===until&&now<until;
        const renewable=now<until&&(!record||record.expires<until&&(record.revoked===1||record.expires<=now));
        const state=active?"active":renewable?"pending":"closed";
        if(path.endsWith("/terminal-session")||state==="active"&&record.scope==="terminal-session"){
          const sessionState=state==="active"&&record.scope!=="terminal-session"?"closed":state;
          const proof=sessionState==="closed"?null:await issue(csrfEnv,who,id,actionKey(sessionState==="pending"?"approve-terminal-session":"revoke"),until);
          return render(id,until,sessionState,proof,null,null,null,null,null,null,false,"session");
        }
        if(path.endsWith("/terminal-command")||state==="active"&&record.scope==="terminal-command"){
          const commandState=state==="active"&&record.scope!=="terminal-command"?"closed":state;
          const proof=commandState==="closed"?null:await issue(csrfEnv,who,id,actionKey(commandState==="pending"?"approve-terminal-command":"revoke"),until);
          return render(id,until,commandState,proof,null,null,null,null,null,null,false,"command");
        }
        if(path.endsWith("/terminal")||state==="active"&&record.scope==="terminal-status"){
          const terminalState=state==="active"&&record.scope!=="terminal-status"?"closed":state;
          const proof=terminalState==="closed"?null:await issue(csrfEnv,who,id,actionKey(terminalState==="pending"?"approve-terminal":"revoke"),until);
          return render(id,until,terminalState,proof,null,null,null,null,null,null,false,"terminal");
        }
        if(path.endsWith("/workspace")||path.endsWith("/workspace-read")||state==="active"&&["workspace-list","workspace-read"].includes(record.scope)){
          const readMode=path.endsWith("/workspace-read")||state==="active"&&record.scope==="workspace-read";
          const workspaceState=state==="active"&&record.scope!==(readMode?"workspace-read":"workspace-list")?"closed":state;
          const proof=workspaceState==="closed"?null:await issue(csrfEnv,who,id,actionKey(workspaceState==="pending"?(readMode?"approve-workspace-read":"approve-workspace"):"revoke"),until);
          return render(id,until,workspaceState,proof,null,null,null,null,null,null,false,readMode?"read":true);
        }
        if(path.endsWith("/diagnostics")){
          return render(id,until,state,state==="active"?await issue(csrfEnv,who,id,actionKey("revoke"),until):null,null,null,null,null,null,state==="pending"?await issue(csrfEnv,who,id,actionKey("approve-diagnostics"),until):null,state==="active"&&record.scope==="diagnostics");
        }
        if(path.endsWith("/test-revoke")){
          return render(id,until,state,null,null,null,state==="active"?await issue(csrfEnv,who,id,actionKey("test-revoke"),until):null,null,state==="pending"?await issue(csrfEnv,who,id,actionKey("approve-test-revoke"),until):null);
        }
        return render(id,until,state,state==="closed"?null:await issue(csrfEnv,who,id,actionKey(state==="pending"?"approve":"revoke"),until),state==="active"?await issue(csrfEnv,who,id,actionKey("run"),until):null,null,state==="active"?await issue(csrfEnv,who,id,actionKey("test-revoke"),until):null);
      }
      if(request.method!=="POST")return error(404);
      const origin=request.headers.get("origin"),site=request.headers.get("sec-fetch-site");
      if((origin&&origin!=="null"&&origin!==officialOrigin&&origin!==url.origin)||(site&&site!=="same-origin"&&site!=="none"))return error(403);
      if(!request.headers.get("content-type")?.startsWith("application/x-www-form-urlencoded"))return error(400);
      const isCommand=path.endsWith("/approve-terminal-command");
      let form;try{form=new URLSearchParams(await read(request,isCommand?4096:512))}catch{return error(400)}
      const keys=[...form.keys()];
      if(keys.length!==(isCommand?3:2)||new Set(keys).size!==keys.length||form.get("confirm")!=="yes"||!form.has("csrf")||(isCommand&&!form.has("command")))return error(400);
      const action=path.endsWith("/approve")?"approve":path.endsWith("/run")?"run":path.endsWith("/test-revoke")?"test-revoke":path.endsWith("/approve-test-revoke")?"approve-test-revoke":path.endsWith("/approve-diagnostics")?"approve-diagnostics":path.endsWith("/approve-workspace")?"approve-workspace":path.endsWith("/approve-workspace-read")?"approve-workspace-read":path.endsWith("/approve-terminal")?"approve-terminal":path.endsWith("/approve-terminal-session")?"approve-terminal-session":isCommand?"approve-terminal-command":"revoke";
      if(!await verify(csrfEnv,who,id,actionKey(action),until,form.get("csrf")))return error(403);
      if(action==="approve-terminal-command"){
        if(Date.now()>=until)return error(403);
        const args=runArgs({command:form.get("command").replace(/\r\n/g,"\n")});
        if(!args)return error(400);
        if(!await grant.approve(who,id,digest,generation,until,"terminal-command",await commandHash(args.command)))return error(409);
        return render(id,until,"active",await issue(csrfEnv,who,id,actionKey("revoke"),until),null,null,null,null,null,null,false,"command");
      }
      if(action==="approve-terminal-session"){
        if(Date.now()>=until)return error(403);
        if(!await grant.approve(who,id,digest,generation,until,"terminal-session"))return error(409);
        return render(id,until,"active",await issue(csrfEnv,who,id,actionKey("revoke"),until),null,null,null,null,null,null,false,"session");
      }
      if(action==="approve-terminal"){
        if(Date.now()>=until)return error(403);
        if(!await grant.approve(who,id,digest,generation,until,"terminal-status"))return error(409);
        return render(id,until,"active",await issue(csrfEnv,who,id,actionKey("revoke"),until),null,null,null,null,null,null,false,"terminal");
      }
      if(action==="approve-workspace"||action==="approve-workspace-read"){
        const readMode=action==="approve-workspace-read";
        if(Date.now()>=until)return error(403);
        if(!await grant.approve(who,id,digest,generation,until,readMode?"workspace-read":"workspace-list"))return error(409);
        return render(id,until,"active",await issue(csrfEnv,who,id,actionKey("revoke"),until),null,null,null,null,null,null,false,readMode?"read":true);
      }
      if(action==="approve-diagnostics"){
        if(Date.now()>=until)return error(403);
        if(!await grant.approve(who,id,digest,generation,until,"diagnostics"))return error(409);
        let accepted=false;
        try{
          const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(["owner-diagnostics-idempotency",who,id,generation,until])))),v=>v.toString(16).padStart(2,"0")).join("");
          const key=[hash.slice(0,8),hash.slice(8,12),hash.slice(12,16),hash.slice(16,20),hash.slice(20,32)].join("-");
          const call=n=>scopedFetch(new Request(url.origin+"/mcp",{method:"POST",headers:{"Content-Type":"application/json","Idempotency-Key":key,"oai-authenticated-user-id":request.headers.get("oai-authenticated-user-id")},body:JSON.stringify({jsonrpc:"2.0",id:n,method:"tools/call",params:{name:"idc_list_processes",arguments:{device_id:id}}}),signal:request.signal}),env,{id,digest,until});
          const replies=await Promise.all([call(1),call(2)]);
          const payloads=await Promise.all(replies.map(r=>r.json()));
          const values=payloads.map(p=>p.result?.isError?null:p.result?.content?.[0]?.text);
          if(!replies.every(r=>r.status===200)||!values[0]||values[0]!==values[1]||(await grant.active(id,digest,epoch))?.owner!==who)return error(409);
          const response=render(id,until,"active",await issue(csrfEnv,who,id,actionKey("revoke"),until),null,null,null,null,null,null,true);
          accepted=true;
          return response;
        }finally{
          if(!accepted)await grant.revoke(who,id,digest,generation,until);
        }
      }
      if(action==="approve"){
        if(Date.now()>=until)return error(403);
        if(!await grant.approve(who,id,digest,generation,until))return error(409);
        return render(id,until,"active",await issue(csrfEnv,who,id,actionKey("revoke"),until),await issue(csrfEnv,who,id,actionKey("run"),until),null,await issue(csrfEnv,who,id,actionKey("test-revoke"),until));
      }
      if(action==="test-revoke"||action==="approve-test-revoke"){
        if(action==="approve-test-revoke"){
          // This POST is itself explicit, separately signed owner approval.
          if(Date.now()>=until)return error(403);
          if(!await grant.approve(who,id,digest,generation,until))return error(409);
        }else if((await grant.active(id,digest,epoch))?.owner!==who)return error(403);
        let started=false,revoked=false;
        try{
          // One explicit owner action, one job per grant epoch: refresh or replay
          // cannot create another test. No new execution capability or deadline.
          const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(["owner-test-revoke",who,id,generation,until])))),v=>v.toString(16).padStart(2,"0")).join("");
          const key=[hash.slice(0,8),hash.slice(8,12),hash.slice(12,16),hash.slice(16,20),hash.slice(20,32)].join("-");
          const queue=new DeviceQueue(env.DB,undefined,undefined,"linux-read",until);
          const job=await queue.enqueue(who,id,key,"rdc_system_info");
          if(job.kind==="job"){
            const end=Math.min(Date.now()+8500,job.row.expires,until);
            while(Date.now()<end){
              const row=await queue.get(who,job.row.id);
              if(row?.state==="started"){started=true;break}
              if(!row||["done","cancelled","expired","unknown"].includes(row.state))break;
              await new Promise(r=>setTimeout(r,200));
            }
          }
        }finally{
          // Explicit owner consent includes revocation even if START is absent.
          revoked=await grant.revoke(who,id,digest,generation,until);
        }
        if(!revoked)return error(409);
        return render(id,until,"closed",null,null,null,null,started);
      }
      if(action==="run"){
        if((await grant.active(id,digest,epoch))?.owner!==who)return error(403);
        // The existing worker validates and minimizes the result. This form is
        // a separate owner-only QA path, not a new MCP capability or user input.
        const keyHash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(form.get("csrf")))),v=>v.toString(16).padStart(2,"0")).join("");
        const key=[keyHash.slice(0,8),keyHash.slice(8,12),keyHash.slice(12,16),keyHash.slice(16,20),keyHash.slice(20,32)].join("-");
        const call=new Request(url.origin+"/mcp",{method:"POST",headers:{"Content-Type":"application/json","Idempotency-Key":key,"oai-authenticated-user-id":request.headers.get("oai-authenticated-user-id")},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_system_info",arguments:{device_id:id}}}),signal:request.signal});
        const response=await scopedFetch(call,env,{id,digest,until});
        const payload=await response.json();
        if(response.status!==200||payload.result?.isError||payload.result?.content?.length!==1)return error(409);
        const info=JSON.parse(payload.result.content[0].text);
        if((await grant.active(id,digest,epoch))?.owner!==who)return error(403);
        return render(id,until,"active",await issue(csrfEnv,who,id,actionKey("revoke"),until),await issue(csrfEnv,who,id,actionKey("run"),until),info,await issue(csrfEnv,who,id,actionKey("test-revoke"),until));
      }
      if(!await grant.revoke(who,id,digest,generation,until))return error(409);
      return render(id,until,"closed",null);
    }
    if(!["/mcp","/device-agent/poll","/device-agent/result","/device-agent/blob"].includes(path))return error(404);
    if(Date.now()>=until)return error(403);
    if(!await grant.active(id,digest,epoch))return error(401);
    const reply=await scopedFetch(request,env,{id,digest,until,epoch});
    if(release&&reply.status===200)reply.headers.set("X-IDC-Deadline",String(until));
    return reply;
  }catch{return error(503)}
}};
