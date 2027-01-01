import {exact,check,pending as pendingAccess,pinGuard,scopeNow,settle} from "./permits.js";
// The original deadline stays the immutable queue pin. Only owner routes call decide().
export const extensionTool={
  name:"idc_request_extension",title:"Request a shift extension",
  description:"Ask the owner for a new end measured from now. Repeat within 10 minutes to check pending/approved/denied status. Cannot grant access.",
  annotations:{readOnlyHint:false,destructiveHint:false,openWorldHint:false},
  inputSchema:{type:"object",additionalProperties:false,required:["device_id","minutes","reason"],properties:{
    device_id:{type:"string",pattern:"^[0-9a-f-]{36}$",description:"Device whose access is open: device_id from idc_list_devices."},minutes:{type:"integer",minimum:5,maximum:240,description:"New end of the access, in minutes from now."},reason:{type:"string",maxLength:200,description:"Short reason the owner sees in the request."}}}
};
const clock="CAST(strftime('%s','now') AS INTEGER)*1000+CAST(substr(strftime('%f','now'),4,3) AS INTEGER)";
const running="NOT EXISTS(SELECT 1 FROM idc_owner_safety WHERE owner=? AND stopped=1)";
const live=`FROM idc_extensions r JOIN stage1b_linux_authorized_devices_v3 a
 ON a.device=r.device AND a.generation=r.generation AND a.expires=r.epoch
 WHERE r.owner=? AND r.state='pending' AND r.expires>?`;

export async function pending(db,owner,now){
  return (await db.prepare(`SELECT r.id,r.device AS device_id,r.client,r.minutes,r.reason,r.created,
    min(r.expires,a.deadline) AS expires ${live} ORDER BY r.id`).bind(owner,now).all()).results;
}

export async function ask(db,owner,hash,client,id,args){
  if(!args||Object.keys(args).sort().join()!=="device_id,minutes,reason"||
    typeof args.device_id!=="string"||!/^[0-9a-f-]{36}$/.test(args.device_id)||!Number.isInteger(args.minutes)||args.minutes<5||args.minutes>240||
    typeof args.reason!=="string"||[...args.reason].length>200)return {error:"invalid_arguments"};
  const now=Date.now(),device=args.device_id;
  await db.prepare("DELETE FROM idc_extensions WHERE expires<?").bind(now-86400000).run();
  await db.prepare(`INSERT INTO idc_extensions(id,owner,device,generation,epoch,client,minutes,reason,created,expires)
    SELECT ?,?,device,generation,expires,?,?,?,?,? FROM stage1b_linux_authorized_devices_v3 a
    WHERE owner=? AND device=? AND scope IN ('terminal-session','terminal-session-android','phone-session') AND ${running}
    AND NOT EXISTS(SELECT 1 FROM idc_extensions r WHERE r.device=a.device AND r.generation=a.generation
      AND r.epoch=a.expires AND (r.created>? OR (r.state='pending' AND r.expires>?)))`)
    .bind(id,owner,client,args.minutes,args.reason,now,now+600000,hash,device,owner,now-600000,now).run();
  return await db.prepare(`SELECT r.id,r.state AS status,r.minutes,min(r.expires,a.deadline) AS expires,a.deadline AS until
    FROM idc_extensions r JOIN stage1b_linux_authorized_devices_v3 a
    ON a.device=r.device AND a.generation=r.generation AND a.expires=r.epoch
    WHERE r.owner=? AND a.owner=? AND r.device=? AND ${running} ORDER BY r.created DESC LIMIT 1`)
    .bind(owner,hash,device,owner).first()??{error:"no_active_shift"};
}

// C413: the phone (ADB) gets a time of its own inside an open access. minutes: 0 = take it away, "end" = until the access
// ends (also after an extension), 5..720 = that long from now. The SQL view turns this into the scope every operation checks.
const PHONE_END=8640000000000000;
export const phoneEnd=(cur,now=Date.now())=>["terminal-session-android","phone-session"].includes(cur?.scope)&&cur.deadline>now?Math.min(cur.phone_until??cur.deadline,cur.deadline):null;
export async function setPhone(db,owner,hash,device,body,rid=null){
  const minutes=body?.minutes,epoch=body?.shift_id??null;
  if(minutes!==0&&minutes!=="end"&&!(Number.isInteger(minutes)&&minutes>=5&&minutes<=720)||epoch!==null&&!Number.isSafeInteger(epoch))
    return {error:"invalid_arguments"};
  const cur=await db.prepare("SELECT * FROM stage1b_linux_authorized_devices_v3 WHERE owner=? AND device=?").bind(hash,device).first();
  if(!cur)return {error:"no_shift"};
  // The access end stays fixed. A timed phone end can also be supplied separately by the app.
  const target=body.permit&&body.until===cur.deadline?{until:body.permit.phone_until}:body;
  const until=minutes===0?0:minutes==="end"?PHONE_END:target.until===undefined?Date.now()+minutes*60000:exact(target,Math.min(Date.now()+minutes*60000,cur.deadline));
  if(until===null)return {error:"invalid_arguments"};
  const proof=body.permit?JSON.stringify(body.permit):null;
  const wider=until>(cur.scope==="terminal-session-android"?(cur.phone_until??PHONE_END):0);
  if(wider||body.permit!==undefined){
    const error=await check(db,device,body.permit,cur.deadline,until?"terminal-session-android":"terminal-session");
    if(error)return {error};
    if(body.permit&&body.permit.phone_until!==0&&body.permit.phone_until!==Math.min(until,cur.deadline))return {error:"invalid_arguments"};
  }
  const row=await db.prepare(`UPDATE stage1b_linux_grant_epochs SET phone_until=?,permit=coalesce(?,permit),access_request=?
    WHERE owner=? AND device=? AND revoked=0 AND computer_off=0 AND expires=? AND phone_until IS ?
    AND scope IN ('terminal-session','terminal-session-android') AND ${running} AND ${pendingAccess}
    AND (?=0 OR ${pinGuard})
    AND (generation,expires) IN (SELECT generation,expires FROM stage1b_linux_authorized_devices_v3 WHERE owner=? AND device=? AND expires=? AND deadline=?)
    RETURNING coalesce(extended_until,expires) AS deadline`).bind(until,proof,rid,hash,device,epoch??cur.expires,cur.phone_until,owner,
      rid,rid,owner,device,wider?1:0,proof,device,hash,device,cur.expires,cur.deadline).first();
  if(row&&until)await settle(db,device);
  return row?{phone_until:until?Math.min(until,row.deadline):null}:{error:"no_shift"};
}

// C414: the owner allows an AI request. An access to the phone alone gives way to the asked one (the AI needs the computer),
// and the phone keeps the time it already had.
export async function openAsked(db,grant,owner,hash,d,until,phone,rid,permit){
  const cur=await grant.current(d.device,d.digest),now=Date.now();
  const only=cur?.scope==="phone-session"&&cur.deadline>now;
  if(only&&!await grant.revoke(hash,d.device,d.digest,d.generation,cur.expires))return false;
  if(!await grant.approve(hash,d.device,d.digest,d.generation,until,phone?"terminal-session-android":"terminal-session",null,{owner,rid,permit}))return false;
  const left=only?Math.floor((cur.deadline-now)/60000):0;
  if(only&&!phone&&left>=5)await setPhone(db,owner,hash,d.device,{minutes:Math.min(left,720),shift_id:until});
  return true;
}

export async function decide(db,owner,hash,device,body,rid=null){
  const now=Date.now();
  let minutes=body?.minutes,epoch=body?.shift_id??null;
  if(rid){
    if(!["allow","deny"].includes(body?.decision))return {error:"invalid_arguments"};
    const row=await db.prepare(`SELECT r.device,r.minutes,r.epoch ${live} AND r.id=? AND a.owner=?`)
      .bind(owner,now,rid,hash).first();
    if(!row)return {error:"expired"};
    if(body.decision==="deny"){
      const denied=await db.prepare(`UPDATE idc_extensions SET state='denied' WHERE id=? AND owner=?
        AND state='pending' AND expires>(${clock}) RETURNING id`).bind(rid,owner).first();
      return denied?{state:"denied"}:{error:"expired"};
    }
    ({device,minutes,epoch}=row);
  }
  if(!Number.isInteger(minutes)||minutes<5||minutes>720||epoch!==null&&!Number.isSafeInteger(epoch))
    return {error:"invalid_arguments"};
  const until=exact(body,now+minutes*60000);
  const cur=await db.prepare("SELECT * FROM stage1b_linux_authorized_devices_v3 WHERE owner=? AND device=?").bind(hash,device).first();
  if(!cur)return {error:"no_extension"};
  const error=await check(db,device,body.permit,until,scopeNow(cur));
  if(error)return {error};
  const proof=body.permit?JSON.stringify(body.permit):null;
  // Recheck the live epoch, STOP and decision inside the write. The trigger records the
  // journal and resolves the matching request in the very same SQLite statement.
  const changed=await db.prepare(`UPDATE stage1b_linux_grant_epochs SET extended_until=?,extension_request=?,permit=coalesce(?,permit)
    WHERE owner=? AND device=? AND revoked=0 AND expires=? AND ${pinGuard}
    AND scope IN ('terminal-session','terminal-session-android') AND ${running}
    AND (generation,expires) IN (SELECT generation,expires FROM stage1b_linux_authorized_devices_v3
      WHERE owner=? AND device=? AND scope=? AND deadline<? AND ?<=(${clock})+43200000)
    AND (? IS NULL OR EXISTS(SELECT 1 FROM idc_extensions WHERE id=? AND owner=? AND state='pending'
      AND device=stage1b_linux_grant_epochs.device AND epoch=stage1b_linux_grant_epochs.expires AND expires>(${clock}) AND generation=stage1b_linux_grant_epochs.generation))
    RETURNING expires`).bind(until,rid,proof,hash,device,epoch??cur.expires,proof,device,owner,hash,device,cur.scope,until,until,rid,rid,owner).first();
  if(changed)await db.prepare("UPDATE idc_extensions SET state='approved' WHERE device=? AND owner=? AND state='pending'").bind(device,owner).run();
  return changed?{state:"approved",until}:{error:"no_extension"};
}
