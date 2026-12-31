import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {DeviceRegistry,DeviceQueue,deviceDigest} from "../worker/device-scope.js";
import {LinuxGrant} from "../worker/linux-grant.js";
import {pairingDigest} from "../worker/device-pairing.js";
import {DevicePresence} from "../worker/device-presence.js";
import worker from "../qa/linux-read-entry.js";
const A="11111111-1111-4111-8111-111111111111",token="1".repeat(64),origin="https://fixture.invalid";
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))),v=>v.toString(16).padStart(2,"0")).join("");
const op="rdc_system_info";
async function fixture(t,workspaceMigration=true){
  const sqlite=new DatabaseSync(":memory:");
  for(const f of ["0002_device_scope.sql","0004_device_presence.sql","0005_linux_read.sql","0006_linux_grant.sql","0007_linux_grant_epochs.sql","0008_linux_diagnostics.sql"])sqlite.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8"));
  // Limits that cannot be read allow nothing (C421), so the table exists here as on every migrated server.
  sqlite.exec("CREATE TABLE IF NOT EXISTS idc_device_rules(owner TEXT,device TEXT,readonly INTEGER,workspace_only INTEGER,files_home INTEGER,deny TEXT,folders TEXT,updated INTEGER)");
  if(workspaceMigration)for(const f of ["0009_linux_workspace.sql","0010_linux_terminal.sql","0011_linux_command.sql","0012_linux_session.sql","0013_linux_process_sessions.sql","0014_linux_shift.sql","0015_linux_android.sql","0016_linux_screenshot.sql","0017_linux_journal.sql","0018_linux_epoch_order.sql","0019_device_labels.sql","0003_device_pairing.sql","0032_device_pairing.sql","0020_linux_desktop.sql","0023_system_health.sql","0024_agent_runtime.sql","0025_desktop_windows.sql","0026_a11y.sql","0029_screenshot_retention.sql","0030_desktop_batch.sql"])sqlite.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8"));
  t.after(()=>sqlite.close());
  const db={prepare(sql){return {bind(...args){const s=sqlite.prepare(sql);return {async first(){return s.get(...args)??null},async all(){return {results:s.all(...args)}},async run(){return {meta:s.run(...args)}}}}}}};
  const digest=await deviceDigest(token),owner=await hash("owner"),registry=new DeviceRegistry(db);
  await registry.register(owner,A,digest);
  const until=Date.now()+60000;
  const env={DB:db,KASSENTRA_LINUX_READ_DEVICE:A,KASSENTRA_LINUX_READ_DIGEST:digest,KASSENTRA_LINUX_READ_UNTIL:String(until),KASSENTRA_LINUX_READ_CSRF_KEY:"a".repeat(64)};
  const req=(path,data,who=null,extra={})=>worker.fetch(new Request(origin+path,{method:data===undefined?"GET":"POST",headers:{"Content-Type":typeof data==="string"?"application/x-www-form-urlencoded":"application/json","accept-language":"ru",...(who?{"oai-authenticated-user-id":who}:{}),...extra},...(data===undefined?{}:{body:typeof data==="string"?data:JSON.stringify(data)})}),env);
  const proof=async()=>{
    const r=await req("/owner-linux-read",undefined,"owner");
    assert.equal(r.status,200);
    const m=(await r.text()).match(/name="csrf" value="([^"]+)"/);assert.ok(m);
    return "confirm=yes&csrf="+m[1];
  };
  const post=(action,form,who="owner",extra={})=>req("/owner-linux-read/"+action,form,who,extra);
  const poll=()=>req("/device-agent/poll",{device_id:A,token,grant_until:Number(env.KASSENTRA_LINUX_READ_UNTIL)});
  const result=(data)=>req("/device-agent/result",{device_id:A,token,grant_until:Number(env.KASSENTRA_LINUX_READ_UNTIL),...data});
  const q=new DeviceQueue(db,undefined,undefined,"linux-read");
  return {db,env,owner,digest,registry,sqlite,req,proof,post,poll,result,q,until};
}
test("contact registration and runtime pin alone cannot grant diagnostics",async t=>{
 const {req,poll,q,owner,digest}=await fixture(t);
 assert.equal((await req("/owner-linux-read",undefined)).status,401);
 assert.equal((await req("/owner-linux-read",undefined,"other")).status,403);
 assert.equal((await poll()).status,401);
 assert.equal((await q.enqueue(owner,A,"before",op)).kind,"denied");
 assert.equal(await q.claim(A,digest),null);
 const r=await req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/list"},"owner");
 assert.equal(r.status,200);
 assert.deepEqual((await r.json()).result.tools.map(t=>t.name),["idc_system_info","idc_list_processes","idc_list_devices","idc_list_tasks","idc_list_dir","idc_read_file","idc_get_task_result","idc_cancel_task","idc_get_access_status","idc_run","idc_process_output","idc_process_input","idc_kill","idc_file_read","idc_file_info","idc_write_file","idc_edit_file","idc_move","idc_search","idc_doc_read","idc_android_build","idc_screen_screenshot","idc_screen_input","idc_screen_batch","idc_app_launch","idc_system_health","idc_agent_list","idc_agent_start","idc_window_list","idc_window_activate","idc_clipboard_get","idc_clipboard_set","idc_a11y_tree","idc_a11y_act","idc_read_lines","idc_edit_lines","idc_batch","idc_shell_exec","idc_backup_list","idc_restore","idc_image_read","idc_adb_devices","idc_adb_shell","idc_adb_push","idc_adb_pull","idc_adb_install","idc_adb_connect","idc_adb_pair","idc_adb_screenshot","idc_adb_input","idc_adb_logcat","idc_adb_awake","idc_adb_launch","idc_adb_info","idc_adb_app_stop","idc_adb_record"]);
});
test("explicit signed owner grant, one-time concurrency and independently revoked jobs",async t=>{
 const {proof,post,poll,result,q,owner,digest}=await fixture(t);
 const approve=await proof();
 assert.equal((await post("approve",approve,"other")).status,403);
 assert.equal((await post("approve",approve+"0")).status,403);
 assert.equal((await post("approve",approve,"owner",{origin:"https://wrong.invalid"})).status,403);
 assert.equal((await post("approve",approve,"owner",{"sec-fetch-site":"cross-site"})).status,403);
 const responses=await Promise.all([post("approve",approve),post("approve",approve)]);
 assert.deepEqual(responses.map(r=>r.status).sort(),[200,409]);
 assert.equal((await poll()).status,200);
 const job=(await q.enqueue(owner,A,"leased",op)).row;
 const lease=(await (await poll()).json()).job;assert.equal(lease.id,job.id);
 const revoke=await proof();
 assert.equal((await post("revoke",approve)).status,403);
 assert.equal((await post("revoke",revoke)).status,200);
 assert.equal((await poll()).status,401);
 assert.equal(await q.start(A,digest,lease.id,lease.lease),false);
 assert.equal((await result({id:lease.id,lease:lease.lease,start:true})).status,401);
 assert.equal((await post("approve",approve)).status,409);
 assert.equal((await q.enqueue(owner,A,"new",op)).kind,"denied");
});
test("grant expiry and credential rotation cannot revive capability",async t=>{
 const {proof,post,poll,q,registry,owner,env,sqlite}=await fixture(t);
 assert.equal((await post("approve",await proof())).status,200);
 const original=env.KASSENTRA_LINUX_READ_UNTIL;
 env.KASSENTRA_LINUX_READ_UNTIL=String(Number(original)+1000);
 assert.equal((await poll()).status,401);
 env.KASSENTRA_LINUX_READ_UNTIL=original;
 sqlite.prepare("UPDATE stage1b_linux_grant_epochs SET granted=?,expires=?").run(Date.now()-1000,Date.now()-1);
 assert.equal((await q.enqueue(owner,A,"expired",op)).kind,"denied");
 assert.equal((await poll()).status,401);
 const next=await deviceDigest("2".repeat(64));
 assert.equal(await registry.rotate(owner,A,1,next),true);
 assert.equal((await q.enqueue(owner,A,"rotated",op)).kind,"denied");
});
test("capability-only revoke hides completed data and keeps registration",async t=>{
 const {proof,post,poll,result,q,owner,digest,registry,until}=await fixture(t);
 assert.equal((await post("approve",await proof())).status,200);
 const job=(await q.enqueue(owner,A,"done",op)).row;
 assert.ok(job.expires<=until);
 const lease=(await (await poll()).json()).job;
 const key={id:lease.id,lease:lease.lease};
 assert.deepEqual(await (await result({...key,start:true})).json(),{execute:true});
 const info={os:"linux",arch:"x86_64",cpu_count:4,memory_total_bytes:1024,memory_available_bytes:512,uptime_secs:4};
 assert.deepEqual(await (await result({...key,outcome:info})).json(),{accepted:true});
 assert.equal((await q.get(owner,job.id)).state,"done");
 assert.equal((await post("revoke",await proof())).status,200);
 assert.ok(await registry.auth(A,digest));
 assert.equal(await q.get(owner,job.id),null);
 assert.equal((await q.enqueue(owner,A,"done",op)).kind,"denied");
 assert.equal((await result({...key,outcome:info})).status,401);
});
test("owner run form dispatches only the fixed read and duplicate click replays result",async t=>{
 const {proof,post,poll,result}=await fixture(t);
 const response=await post("approve",await proof());
 const html=await response.text();
 const m=html.match(/action="\/owner-linux-read\/run"><input type="hidden" name="csrf" value="([^"]+)"/);
 assert.ok(m);
 const form="confirm=yes&csrf="+m[1];
 assert.equal((await post("revoke",form)).status,403);
 const waiting=post("run",form);
 let lease;
 for(let i=0;i<30;i++){lease=(await (await poll()).json()).job;if(lease)break;await new Promise(r=>setTimeout(r,10))}
 assert.equal(lease.op,op);
 const key={id:lease.id,lease:lease.lease};
 assert.deepEqual(await (await result({...key,start:true})).json(),{execute:true});
 const info={os:"linux",arch:"x86_64",cpu_count:4,memory_total_bytes:1024,memory_available_bytes:512,uptime_secs:4};
 assert.deepEqual(await (await result({...key,outcome:info})).json(),{accepted:true});
 assert.match(await (await waiting).text(),/Логических процессоров: 4/);
 assert.match(await (await post("run",form)).text(),/Логических процессоров: 4/);
 assert.equal((await (await poll()).json()).job,null);
});
test("renewal after capability revoke does not revive old jobs or allow old runner",async t=>{
 const {db,proof,post,poll,result,q,owner,digest,registry,env,req,until}=await fixture(t);
 assert.equal((await post("approve",await proof())).status,200);
 const oldQueue=new DeviceQueue(db,undefined,undefined,"linux-read",until);
 const first=(await oldQueue.enqueue(owner,A,"old",op)).row;
 const lease=(await (await poll()).json()).job;
 assert.equal(lease.id,first.id);
 const oldProof=await proof();
 assert.equal((await post("revoke",oldProof)).status,200);
 env.KASSENTRA_LINUX_READ_UNTIL=String(until+1000);
 const next=await proof();
 assert.equal((await post("approve",next)).status,200);
 assert.ok(await registry.auth(A,digest));
 assert.equal(await q.start(A,digest,lease.id,lease.lease),false);
 assert.equal(await q.get(owner,first.id),null);
 assert.equal(await oldQueue.claim(A,digest),null);
 assert.equal((await oldQueue.enqueue(owner,A,"old-runner-new",op)).kind,"denied");
 assert.equal((await req("/device-agent/poll",{device_id:A,token,grant_until:until})).status,401);
 const current=(await q.enqueue(owner,A,"new",op)).row;
 const nextLease=(await (await req("/device-agent/poll",{device_id:A,token,grant_until:until+1000})).json()).job;
 assert.equal(nextLease.id,current.id);
 assert.equal((await post("revoke",oldProof)).status,403);
 assert.equal(await oldQueue.cancel(owner,A,"new"),false);
});
test("diagnostic contact updates inventory only under the exact active grant",async t=>{
 const {db,owner,proof,post,poll,req,sqlite,until}=await fixture(t);
 const presence=new DevicePresence(db);
 assert.equal((await presence.list(owner))[0].recent_contact,false);
 assert.equal((await poll()).status,401);
 assert.equal((await presence.list(owner))[0].recent_contact,false);
 assert.equal((await post("approve",await proof())).status,200);
 assert.equal((await req("/device-agent/poll",{device_id:A,token})).status,401);
 assert.equal((await req("/device-agent/poll",{device_id:A,token,grant_until:until+1})).status,401);
 assert.equal((await poll()).status,200);
 assert.equal((await presence.list(owner))[0].recent_contact,true);
 assert.equal((await post("revoke",await proof())).status,200);
 const old=Date.now()-16000;
 sqlite.prepare("UPDATE stage1b_device_presence SET last_contact_ms=?").run(old);
 assert.equal((await poll()).status,401);
 assert.equal((await presence.list(owner))[0].last_contact_ms,old);
 assert.equal((await presence.list(owner))[0].recent_contact,false);
});
test("old schema grants and jobs cannot be promoted by migration or new consent",async t=>{
 const {sqlite,owner,q,poll,proof,post}=await fixture(t);
 const now=Date.now(),id="33333333-3333-4333-8333-333333333333";
 sqlite.prepare("INSERT INTO stage1b_linux_grants(device,owner,generation,granted,expires) VALUES(?,?,1,?,?)").run(A,owner,now,now+30000);
 sqlite.prepare("INSERT INTO stage1b_linux_jobs(id,owner,device,generation,idem,op,created,expires,purge,state) VALUES(?,?,?,1,'legacy',?,?,?,?, 'pending')").run(id,owner,A,op,now,now+30000,now+60000);
 assert.equal((await poll()).status,401);
 assert.equal((await post("approve",await proof())).status,200);
 assert.equal((await (await poll()).json()).job,null);
 assert.equal(await q.get(owner,id),null);
});

test("MCP discovery is static before consent, but every runtime call is owner and epoch fenced",async t=>{
 const {req,env,proof,post,poll,sqlite}=await fixture(t);
 const rpc=(method,params,who=null)=>req("/mcp",{jsonrpc:"2.0",id:1,method,...(params?{params}:{})},who);
 const args={name:op,arguments:{device_id:A}};
 for(const who of [null,"other","owner"]){
   const d=await rpc("server/discover",null,who);
   assert.deepEqual((await d.json()).result.supportedVersions,["2026-07-28"]);
   const l=await rpc("tools/list",null,who);
   const tools=(await l.json()).result.tools;
   assert.deepEqual(tools.map(x=>x.name),["idc_system_info","idc_list_processes","idc_list_devices","idc_list_tasks","idc_list_dir","idc_read_file","idc_get_task_result","idc_cancel_task","idc_get_access_status","idc_run","idc_process_output","idc_process_input","idc_kill","idc_file_read","idc_file_info","idc_write_file","idc_edit_file","idc_move","idc_search","idc_doc_read","idc_android_build","idc_screen_screenshot","idc_screen_input","idc_screen_batch","idc_app_launch","idc_system_health","idc_agent_list","idc_agent_start","idc_window_list","idc_window_activate","idc_clipboard_get","idc_clipboard_set","idc_a11y_tree","idc_a11y_act","idc_read_lines","idc_edit_lines","idc_batch","idc_shell_exec","idc_backup_list","idc_restore","idc_image_read","idc_adb_devices","idc_adb_shell","idc_adb_push","idc_adb_pull","idc_adb_install","idc_adb_connect","idc_adb_pair","idc_adb_screenshot","idc_adb_input","idc_adb_logcat","idc_adb_awake","idc_adb_launch","idc_adb_info","idc_adb_app_stop","idc_adb_record"]);
   assert.ok(!JSON.stringify(tools).includes(A));
 }
 assert.equal((await rpc("tools/call",args)).status,401);
 assert.equal((await rpc("tools/call",args,"owner")).status,403);
 assert.equal((await post("approve",await proof())).status,200);
 assert.equal((await rpc("tools/call",args,"other")).status,403);
 const bad=await rpc("tools/call",{name:"rdc_start_process",arguments:{device_id:A}},"owner");
 assert.equal((await bad.json()).result.isError,true);
 assert.equal((await poll()).status,200);
 assert.equal((await post("revoke",await proof())).status,200);
 assert.equal((await rpc("tools/call",args,"owner")).status,403);
 env.KASSENTRA_LINUX_READ_UNTIL=String(Date.now()-1);
 assert.equal((await rpc("tools/list")).status,200);
 assert.equal((await rpc("tools/call",args,"owner")).status,403);
 assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,0);
});

test("hosted discovery is independent of runtime pin and database, calls fail closed",async()=>{
 const hosted=(await import("../qa/linux-read-hosted-entry.js")).default;
 const req=(method,env,params={})=>hosted.fetch(new Request(origin+"/mcp",{
   method:"POST",headers:{"Content-Type":"application/json","oai-authenticated-user-id":"owner"},
   body:JSON.stringify({jsonrpc:"2.0",id:1,method,params})
 }),env);
 for(const env of [{},{DB:{prepare(){throw Error("metadata must not touch DB")}}}]){
   const discover=await req("server/discover",env);
   assert.equal(discover.status,200);
   assert.deepEqual((await discover.json()).result.supportedVersions,["2026-07-28"]);
   const list=await req("tools/list",env);
   assert.equal(list.status,200);
   assert.deepEqual((await list.json()).result.tools.map(t=>t.name),["idc_system_info","idc_list_processes","idc_list_devices","idc_list_tasks","idc_list_dir","idc_read_file","idc_get_task_result","idc_cancel_task","idc_get_access_status","idc_run","idc_process_output","idc_process_input","idc_kill","idc_file_read","idc_file_info","idc_write_file","idc_edit_file","idc_move","idc_search","idc_doc_read","idc_android_build","idc_screen_screenshot","idc_screen_input","idc_screen_batch","idc_app_launch","idc_system_health","idc_agent_list","idc_agent_start","idc_window_list","idc_window_activate","idc_clipboard_get","idc_clipboard_set","idc_a11y_tree","idc_a11y_act","idc_read_lines","idc_edit_lines","idc_batch","idc_shell_exec","idc_backup_list","idc_restore","idc_image_read","idc_adb_devices","idc_adb_shell","idc_adb_push","idc_adb_pull","idc_adb_install","idc_adb_connect","idc_adb_pair","idc_adb_screenshot","idc_adb_input","idc_adb_logcat","idc_adb_awake","idc_adb_launch","idc_adb_info","idc_adb_app_stop","idc_adb_record"]);
   assert.equal((await req("tools/call",env,{name:op,arguments:{device_id:A}})).status,503);
 }
});

test("native owner inventory is contact-only, isolated and independent of diagnostics grant",async t=>{
 const {req,env,db,owner,digest,registry,sqlite}=await fixture(t);
 const B="22222222-2222-4222-8222-222222222222", other=await hash("other");
 assert.equal(await registry.register(other,B,await deviceDigest("2".repeat(64))),true);
 assert.equal(await new DevicePresence(db).touch(A,digest),true);
 const call=(who,args={})=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"rdc_list_devices",arguments:args}},who);
 const read=async who=>{
   const r=await call(who);assert.equal(r.status,200);
   return JSON.parse((await r.json()).result.content[0].text).devices;
 };
 const list=await req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/list"});
 const spec=(await list.json()).result.tools.find(x=>x.name==="idc_list_devices");
 assert.deepEqual(spec?.inputSchema,{type:"object",properties:{},additionalProperties:false});
 assert.equal((await call(null)).status,401);
 const a=await read("owner");
 assert.deepEqual(a.map(x=>x.device_id),[A]);
 assert.deepEqual(Object.keys(a[0]).sort(),["device_id","generation","last_contact_ms","recent_contact"]);
 assert.equal(a[0].recent_contact,true);
 assert.deepEqual((await read("other")).map(x=>x.device_id),[B]);
 assert.deepEqual(await read("unknown"),[]);
 assert.equal((await (await call("owner",{device_id:B})).json()).result.isError,true);
 env.KASSENTRA_LINUX_READ_UNTIL=String(Date.now()-1);
 assert.deepEqual((await read("owner")).map(x=>x.device_id),[A]);
 assert.equal(await registry.revoke(owner,A,1),true);
 assert.deepEqual(await read("owner"),[]);
 assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,0);
});

test("native task list shows only own unpurged effective states without results or writes",async t=>{
 const {req,env,owner,sqlite,proof,post,until}=await fixture(t);
 assert.equal((await post("approve",await proof())).status,200);
 const now=Date.now(), other=await hash("other");
 const put=(who,state,expires,purge)=>{
   const id=crypto.randomUUID();
   sqlite.prepare("INSERT INTO stage1b_linux_jobs(id,owner,device,generation,idem,op,created,expires,purge,state,lease,outcome,grant_until) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
     .run(id,who,A,1,crypto.randomUUID(),op,now,expires,purge,state,"private-lease","private-outcome",until);
   return id;
 };
 const done=put(owner,"done",now+5000,now+60000);
 const started=put(owner,"started",now+5000,now+60000);
 const pending=put(owner,"pending",now+5000,now+60000);
 const expired=put(owner,"pending",now-1,now+60000);
 put(owner,"done",now-5000,now-1);
 const foreign=put(other,"done",now+5000,now+60000);
 const list=await req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/list"});
 const spec=(await list.json()).result.tools.find(x=>x.name==="idc_list_tasks");
 assert.deepEqual(spec?.inputSchema,{type:"object",properties:{},additionalProperties:false});
 const call=(who,args={})=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"rdc_list_tasks",arguments:args}},who);
 const read=async who=>{
   const r=await call(who);assert.equal(r.status,200);
   const tasks=JSON.parse((await r.json()).result.content[0].text).tasks;
   for(const task of tasks)assert.deepEqual(Object.keys(task).sort(),["created_ms","device_id","expires_ms","job_id","operation","state"]);
   return Object.fromEntries(tasks.map(task=>[task.job_id,task.state]));
 };
 assert.equal((await call(null)).status,401);
 assert.deepEqual(await read("owner"),{[done]:"done",[started]:"started",[pending]:"pending",[expired]:"expired"});
 assert.deepEqual(await read("other"),{[foreign]:"done"});
 assert.deepEqual(await read("unknown"),{});
 assert.equal((await (await call("owner",{device_id:A})).json()).result.isError,true);
 assert.equal((await post("revoke",await proof())).status,200);
 env.KASSENTRA_LINUX_READ_UNTIL=String(Date.now()-1);
 assert.deepEqual(await read("owner"),{[done]:"done",[started]:"unknown",[pending]:"cancelled",[expired]:"cancelled"});
 assert.equal(sqlite.prepare("SELECT state FROM stage1b_linux_jobs WHERE id=?").get(started).state,"started");
 assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,6);
 for(let i=0;i<20;i++)put(owner,"done",now+5000,now+60000);
 const capped=await read("owner");
 assert.equal(Object.keys(capped).length,16);
 assert.equal(Object.hasOwn(capped,foreign),false);
});

test("workspace listing requires separate signed consent and preserves diagnostic epoch",async t=>{
 const {req,env,db,owner,digest,sqlite,q,poll,result,proof,post,until}=await fixture(t,false);
 const oldId=crypto.randomUUID(), now=Date.now();
 sqlite.prepare("INSERT INTO stage1b_linux_grant_epochs(device,owner,generation,granted,expires,scope) VALUES(?,?,?,?,?,?)").run(A,owner,1,now,until,"diagnostics");
 sqlite.prepare("INSERT INTO stage1b_linux_jobs(id,owner,device,generation,idem,op,created,expires,purge,state,grant_until) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
   .run(oldId,owner,A,1,"migration-old",op,now,now+1000,now+60000,"done",until);
 sqlite.exec(readFileSync(new URL("../drizzle/0009_linux_workspace.sql",import.meta.url),"utf8"));
 const oldArgs=JSON.stringify({path:"README.md",offset_bytes:1024}),oldFile=crypto.randomUUID();
 sqlite.prepare("INSERT INTO stage1b_linux_jobs(id,owner,device,generation,idem,op,created,expires,purge,state,grant_until,request_args) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
   .run(oldFile,owner,A,1,"migration-old-file","rdc_read_file",now,now+1000,now+60000,"done",until,oldArgs);
 const oldRows=sqlite.prepare("SELECT * FROM stage1b_linux_jobs ORDER BY id").all();
 const oldEpochs=sqlite.prepare("SELECT * FROM stage1b_linux_grant_epochs ORDER BY expires").all();
 sqlite.exec(readFileSync(new URL("../drizzle/0010_linux_terminal.sql",import.meta.url),"utf8"));
 assert.deepEqual(sqlite.prepare("SELECT * FROM stage1b_linux_jobs ORDER BY id").all(),oldRows);
 assert.deepEqual(sqlite.prepare("SELECT * FROM stage1b_linux_grant_epochs ORDER BY expires").all(),oldEpochs);
 sqlite.exec(readFileSync(new URL("../drizzle/0011_linux_command.sql",import.meta.url),"utf8"));
 assert.deepEqual(sqlite.prepare("SELECT * FROM stage1b_linux_jobs ORDER BY id").all(),oldRows);
 assert.deepEqual(sqlite.prepare("SELECT device,owner,generation,granted,expires,revoked,scope FROM stage1b_linux_grant_epochs ORDER BY expires").all(),oldEpochs);
 const fullEpochs=sqlite.prepare("SELECT * FROM stage1b_linux_grant_epochs ORDER BY expires").all();
 sqlite.exec(readFileSync(new URL("../drizzle/0012_linux_session.sql",import.meta.url),"utf8"));
 assert.deepEqual(sqlite.prepare("SELECT * FROM stage1b_linux_jobs ORDER BY id").all(),oldRows);
 assert.deepEqual(sqlite.prepare("SELECT * FROM stage1b_linux_grant_epochs ORDER BY expires").all(),fullEpochs);
 sqlite.exec(readFileSync(new URL("../drizzle/0013_linux_process_sessions.sql",import.meta.url),"utf8"));
 assert.deepEqual(sqlite.prepare("SELECT * FROM stage1b_linux_jobs ORDER BY id").all(),oldRows);
 assert.deepEqual(sqlite.prepare("SELECT * FROM stage1b_linux_grant_epochs ORDER BY expires").all(),fullEpochs);
 for(const m of ["0014_linux_shift.sql","0015_linux_android.sql","0016_linux_screenshot.sql","0017_linux_journal.sql","0018_linux_epoch_order.sql","0019_device_labels.sql","0003_device_pairing.sql","0020_linux_desktop.sql","0023_system_health.sql","0024_agent_runtime.sql","0025_desktop_windows.sql","0026_a11y.sql"]){
  sqlite.exec(readFileSync(new URL("../drizzle/"+m,import.meta.url),"utf8"));
  assert.deepEqual(sqlite.prepare("SELECT * FROM stage1b_linux_jobs ORDER BY id").all(),oldRows,m);
  assert.deepEqual(sqlite.prepare("SELECT * FROM stage1b_linux_grant_epochs ORDER BY expires").all(),fullEpochs,m);
 }
 assert.ok(sqlite.prepare("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='stage1b_linux_command_consume'").get());
 assert.ok(sqlite.prepare("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='stage1b_linux_command_consume'").get());
 assert.equal((await new LinuxGrant(db).active(A,digest,until)).scope,"diagnostics");
 assert.equal(sqlite.prepare("SELECT state FROM stage1b_linux_jobs WHERE id=?").get(oldId).state,"done");
 const args={device_id:A}, call=(name= "rdc_list_dir",who="owner",arguments_=args)=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:arguments_}},who);
 assert.equal((await (await call()).json()).result.isError,true);
 assert.equal((await q.enqueue(owner,A,"diag", "rdc_list_dir")).kind,"full");
 assert.equal((await post("revoke",await proof())).status,200);
 env.KASSENTRA_LINUX_READ_UNTIL=String(until+1000);
 const page=await req("/owner-linux-read/workspace",undefined,"owner");
 assert.equal(page.status,200);
 const html=await page.text();
 assert.match(html,/~\/idc-workspace/);
 const form="confirm=yes&csrf="+html.match(/name="csrf" value="([^"]+)"/)[1];
 assert.equal((await post("approve-workspace",form,"other")).status,403);
 assert.equal((await post("approve-workspace",form)).status,200);
 assert.equal((await new LinuxGrant(db).active(A,digest,until+1000)).scope,"workspace-list");
 assert.equal((await post("approve-workspace",form)).status,409);
 assert.equal((await (await call("rdc_system_info")).json()).result.isError,true);
 assert.equal((await (await call("rdc_list_processes")).json()).result.isError,true);
 assert.equal((await (await call("rdc_list_dir","owner",{...args,path:"/etc"})).json()).result.isError,true);
 const waiting=call();
 let job;
 for(let i=0;i<30;i++){job=(await (await poll()).json()).job;if(job)break;await new Promise(r=>setTimeout(r,10))}
 assert.equal(job.op,"rdc_list_dir");
 const lease={id:job.id,lease:job.lease};
 assert.equal((await (await result({...lease,start:true})).json()).execute,true);
 assert.equal((await result({...lease,outcome:{entries:[{name:"../secret",type:"file"}],truncated:false}})).status,400);
 const safe={entries:[{name:"src",type:"dir"}],truncated:false};
 assert.equal((await (await result({...lease,outcome:safe})).json()).accepted,true);
 assert.deepEqual(JSON.parse((await (await waiting).json()).result.content[0].text),safe);
 assert.equal(sqlite.prepare("SELECT scope FROM stage1b_linux_grant_epochs WHERE expires=?").get(until).scope,"diagnostics");

});

test("document scope binds read parameters to the task and rejects different arguments",async t=>{
 const {req,env,db,owner,digest,q,poll,result,proof,post,until}=await fixture(t);
 assert.equal(await new LinuxGrant(db).approve(owner,A,digest,1,until,"workspace-list"),true);
 const key=crypto.randomUUID(), args={device_id:A,path:"README.md",offset_bytes:0};
 const call=(arguments_=args)=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"rdc_read_file",arguments:arguments_}},"owner",{"Idempotency-Key":key});
 assert.equal((await (await call()).json()).result.isError,true);
 assert.equal((await post("revoke",await proof())).status,200);
 env.KASSENTRA_LINUX_READ_UNTIL=String(until+1000);
 const page=await req("/owner-linux-read/workspace-read",undefined,"owner");
 assert.equal(page.status,200);
 const html=await page.text();assert.match(html,/README.md/);
 const form="confirm=yes&csrf="+html.match(/name="csrf" value="([^"]+)"/)[1];
 assert.equal((await post("approve-workspace-read",form)).status,200);
 assert.equal((await new LinuxGrant(db).active(A,digest,until+1000)).scope,"workspace-read");
 for(const path of ["../README.md","/etc/passwd","private.txt"])assert.equal((await (await call({...args,path})).json()).result.isError,true);
 const waiting=call();
 let job;
 for(let i=0;i<30;i++){job=(await (await poll()).json()).job;if(job)break;await new Promise(r=>setTimeout(r,10))}
 assert.equal(job.op,"rdc_read_file");assert.deepEqual(job.args,{path:"README.md",offset_bytes:0});
 assert.equal((await (await call({...args,offset_bytes:1})).json()).result.isError,true);
 assert.equal((await (await call({...args,path:"canonical.md"})).json()).result.isError,true);
 const lease={id:job.id,lease:job.lease};
 assert.equal((await (await result({...lease,start:true})).json()).execute,true);
 assert.equal((await result({...lease,outcome:{data:"YQ==",next_offset:2,total_bytes:1}})).status,400);
 const safe={data:"YQ==",next_offset:1,total_bytes:1};
 assert.equal((await (await result({...lease,outcome:safe})).json()).accepted,true);
 const projected={...safe,text:"a",text_next_offset:1};
 assert.deepEqual(JSON.parse((await (await waiting).json()).result.content[0].text),projected);
 assert.deepEqual(JSON.parse((await (await call()).json()).result.content[0].text),projected);
 const recovered=await req("/mcp",{jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"idc_get_task_result",arguments:{job_id:job.id}}},"owner");
 assert.deepEqual(JSON.parse((await recovered.json()).result.content[0].text).result,projected);
 assert.equal((await (await poll()).json()).job,null);
});

test("native task result recovery is bound to the exact live grant and pinned device",async t=>{
 const {req,env,db,owner,digest,registry,q,poll,result,proof,post,sqlite,until}=await fixture(t);
 const call=(id,who="owner")=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_get_task_result",arguments:{job_id:id}}},who);
 const ls=await req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/list"});
 const spec=(await ls.json()).result.tools.find(x=>x.name==="idc_get_task_result");
 assert.deepEqual(spec.inputSchema.required,["job_id"]);
 assert.equal(spec.annotations.readOnlyHint,true);
 assert.equal((await call(crypto.randomUUID())).status,403);
 assert.equal((await post("approve",await proof())).status,200);
 const job=(await q.enqueue(owner,A,"recover",op)).row;
 const read=async id=>JSON.parse((await (await call(id)).json()).result.content[0].text);
 assert.deepEqual(await read(job.id),{job_id:job.id,state:"pending"});
 assert.equal((await call(job.id,"other")).status,403);
 assert.equal((await call(job.id,null)).status,401);
 assert.equal((await (await call("bad")).json()).result.isError,true);
 const B="22222222-2222-4222-8222-222222222222",otherDigest=await deviceDigest("2".repeat(64));
 assert.equal(await registry.register(owner,B,otherDigest),true);
 assert.equal(await new LinuxGrant(db).approve(owner,B,otherDigest,1,until),true);
 const foreign=(await q.enqueue(owner,B,"different-device",op)).row;
 assert.equal((await (await call(foreign.id)).json()).result.isError,true);
 const lease=(await (await poll()).json()).job;
 assert.equal(lease.id,job.id);
 const k={id:lease.id,lease:lease.lease};
 assert.equal((await (await result({...k,start:true})).json()).execute,true);
 const info={os:"linux",arch:"x86_64",cpu_count:4,memory_total_bytes:1024,memory_available_bytes:512,uptime_secs:4};
 assert.equal((await (await result({...k,outcome:info})).json()).accepted,true);
 assert.deepEqual(await read(job.id),{job_id:job.id,state:"done",result:info});
 assert.equal((await (await poll()).json()).job,null);
 assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,2);
 assert.equal((await post("revoke",await proof())).status,200);
 assert.equal((await call(job.id)).status,403);
 env.KASSENTRA_LINUX_READ_UNTIL=String(until+1000);
 assert.equal((await post("approve",await proof())).status,200);
 assert.equal((await (await call(job.id)).json()).result.isError,true);
});

test("native cancel by task ID is owner and epoch fenced without claiming running stopped",async t=>{
 const {req,env,db,owner,digest,registry,q,poll,result,proof,post,sqlite,until}=await fixture(t);
 const call=(id,who="owner")=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"rdc_cancel_task",arguments:{job_id:id}}},who);
 const cancel=async id=>JSON.parse((await (await call(id)).json()).result.content[0].text);
 assert.equal((await call(crypto.randomUUID())).status,403);
 assert.equal((await post("approve",await proof())).status,200);
 const ls=await req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/list"});
 const spec=(await ls.json()).result.tools.find(x=>x.name==="idc_cancel_task");
 assert.equal(spec?.annotations.readOnlyHint,false);assert.equal(spec.annotations.destructiveHint,true);
 const pending=(await q.enqueue(owner,A,"cancel-pending",op)).row;
 assert.equal((await call(pending.id,"other")).status,403);
 assert.deepEqual(await cancel(pending.id),{job_id:pending.id,state:"cancelled"});
 assert.deepEqual(await cancel(pending.id),{job_id:pending.id,state:"cancelled"});
 const leased=(await q.enqueue(owner,A,"cancel-leased",op)).row;
 const l=(await (await poll()).json()).job;assert.equal(l.id,leased.id);
 assert.deepEqual(await cancel(leased.id),{job_id:leased.id,state:"cancelled"});
 assert.equal((await (await result({id:l.id,lease:l.lease,start:true})).json()).execute,false);
 const started=(await q.enqueue(owner,A,"cancel-started",op)).row;
 const st=(await (await poll()).json()).job;assert.equal(st.id,started.id);
 assert.equal((await (await result({id:st.id,lease:st.lease,start:true})).json()).execute,true);
 assert.deepEqual(await cancel(started.id),{job_id:started.id,state:"unknown"});
 const info={os:"linux",arch:"x86_64",cpu_count:4,memory_total_bytes:1024,memory_available_bytes:512,uptime_secs:4};
 assert.equal((await (await result({id:st.id,lease:st.lease,outcome:info})).json()).accepted,false);
 const done=(await q.enqueue(owner,A,"cancel-done",op)).row;
 const d=(await (await poll()).json()).job;assert.equal(d.id,done.id);
 assert.equal((await (await result({id:d.id,lease:d.lease,start:true})).json()).execute,true);
 assert.equal((await (await result({id:d.id,lease:d.lease,outcome:info})).json()).accepted,true);
 assert.deepEqual(await cancel(done.id),{job_id:done.id,state:"done"});
 const B="22222222-2222-4222-8222-222222222222",otherDigest=await deviceDigest("2".repeat(64));
 assert.ok(await registry.register(owner,B,otherDigest));
 assert.ok(await new LinuxGrant(db).approve(owner,B,otherDigest,1,until));
 const foreign=(await q.enqueue(owner,B,"cancel-foreign",op)).row;
 assert.equal((await (await call(foreign.id)).json()).result.isError,true);
 assert.equal((await q.get(owner,foreign.id)).state,"pending");
 assert.equal((await (await poll()).json()).job,null);
 assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,5);
 assert.equal((await post("revoke",await proof())).status,200);
 assert.equal((await call(done.id)).status,403);
 env.KASSENTRA_LINUX_READ_UNTIL=String(until+1000);
 assert.equal((await post("approve",await proof())).status,200);
 assert.equal((await (await call(done.id)).json()).result.isError,true);
});

test("file result preserves bytes and UTF-8 continuation at a split character",async t=>{
 const {req,db,owner,digest,q,poll,result,until}=await fixture(t);
 assert.ok(await new LinuxGrant(db).approve(owner,A,digest,1,until,"workspace-read"));
 const invoke=(name,args)=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:args}},"owner");
 const read=async(id)=>JSON.parse((await (await invoke("idc_get_task_result",{job_id:id})).json()).result.content[0].text).result;
 const text="x".repeat(1023), firstBytes=Buffer.concat([Buffer.from(text),Buffer.from([0xd0])]);
 const first=(await q.enqueue(owner,A,"utf8-one","rdc_read_file",{path:"README.md",offset_bytes:0})).row;
 const a=(await (await poll()).json()).job;assert.equal(a.id,first.id);
 const k={id:a.id,lease:a.lease};assert.equal((await (await result({...k,start:true})).json()).execute,true);
 const raw={data:firstBytes.toString("base64"),next_offset:1024,total_bytes:1025};
 assert.equal((await (await result({...k,outcome:raw})).json()).accepted,true);
 assert.deepEqual(await read(first.id),{...raw,text,text_next_offset:1023});
 const next=(await q.enqueue(owner,A,"utf8-two","rdc_read_file",{path:"README.md",offset_bytes:1023})).row;
 const b=(await (await poll()).json()).job;assert.equal(b.id,next.id);
 const m={id:b.id,lease:b.lease};assert.equal((await (await result({...m,start:true})).json()).execute,true);
 const tail={data:Buffer.from("Я").toString("base64"),next_offset:1025,total_bytes:1025};
 assert.equal((await (await result({...m,outcome:tail})).json()).accepted,true);
 assert.deepEqual(await read(next.id),{...tail,text:"Я",text_next_offset:1025});
 const invalid=(await q.enqueue(owner,A,"utf8-invalid","rdc_read_file",{path:"README.md",offset_bytes:0})).row;
 const c=(await (await poll()).json()).job;assert.equal(c.id,invalid.id);
 const z={id:c.id,lease:c.lease};assert.equal((await (await result({...z,start:true})).json()).execute,true);
 const binary={data:"/w==",next_offset:1,total_bytes:1};
 assert.equal((await (await result({...z,outcome:binary})).json()).accepted,true);
 assert.deepEqual(await read(invalid.id),binary);
});

test("native grant status is owner-only and reflects exact active scope without dispatch",async t=>{
 const {req,env,db,owner,digest,proof,post,sqlite,until}=await fixture(t);
 const call=(who="owner",args={})=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"rdc_get_access_status",arguments:args}},who);
 const read=async()=>{const r=await call();assert.equal(r.status,200);return JSON.parse((await r.json()).result.content[0].text)};
 const r=await read();
 assert.deepEqual(r,{device_id:A,generation:1,grant_state:"pending",scope:null,window_until_ms:until,grant_expires_ms:null,device_operations:[]});
 assert.equal((await call(null)).status,401);
 assert.equal((await (await call("other")).json()).result.isError,true);
 assert.equal(JSON.parse((await (await call("owner",{device_id:A})).json()).result.content[0].text).device_id,A,"explicit own device_id accepted");
 assert.equal((await (await call("owner",{device_id:"22222222-2222-4222-8222-222222222222"})).json()).result.isError,true,"unknown device_id denied");
 assert.equal((await post("approve",await proof())).status,200);
 assert.deepEqual(await read(),{...r,grant_state:"active",scope:"system-info",grant_expires_ms:until,device_operations:["idc_system_info"]});
 assert.equal((await post("revoke",await proof())).status,200);
 assert.deepEqual(await read(),{...r,grant_state:"revoked",scope:"system-info",grant_expires_ms:until});
 env.KASSENTRA_LINUX_READ_UNTIL=String(until+1000);
 assert.equal((await read()).grant_state,"pending");
 assert.ok(await new LinuxGrant(db).approve(owner,A,digest,1,until+1000,"workspace-read"));
 const file=await read();assert.equal(file.grant_state,"active");assert.equal(file.scope,"workspace-read");
 assert.deepEqual(file.device_operations,["idc_list_dir","idc_read_file","idc_system_info","idc_list_processes","idc_file_read","idc_file_info","idc_search","idc_doc_read","idc_read_lines","idc_image_read","idc_backup_list","idc_system_health"]);
 env.KASSENTRA_LINUX_READ_UNTIL=String(until+2000);
 assert.equal((await read()).grant_state,"previous-active");
 assert.deepEqual((await read()).device_operations,[]);
 env.KASSENTRA_LINUX_READ_UNTIL=String(Date.now()-1);
 assert.equal((await read()).grant_state,"expired");
 assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,0);
});

test("signed terminal scope permits only fixed git status and retains exact terminal result",async t=>{
 const {req,db,owner,digest,q,poll,result,post,until,sqlite}=await fixture(t);
 const key=crypto.randomUUID(),args={device_id:A,command:"git status"};
 const call=(name="rdc_run",arguments_=args)=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:arguments_}},"owner",{"Idempotency-Key":key});
 assert.equal((await call()).status,403);
 const page=await req("/owner-linux-read/terminal",undefined,"owner");assert.equal(page.status,200);
 const html=await page.text();assert.match(html,/git status/);
 const form="confirm=yes&csrf="+html.match(/name="csrf" value="([^"]+)"/)[1];
 assert.equal((await post("approve-terminal",form,"other")).status,403);
 assert.equal((await post("approve-terminal",form)).status,200);
 assert.equal((await new LinuxGrant(db).active(A,digest,until)).scope,"terminal-status");
 for(const a of [{...args,command:"git status; id"},{...args,cwd:"/tmp"},{device_id:A}])
   assert.equal((await (await call("rdc_run",a)).json()).result.isError,true);
 assert.equal((await (await call(op,{device_id:A})).json()).result.isError,true);
 assert.notEqual((await q.enqueue(owner,A,"deny-file","rdc_read_file",{path:"README.md",offset_bytes:0})).kind,"job");
 const waiting=call();let job;
 for(let i=0;i<30;i++){job=(await (await poll()).json()).job;if(job)break;await new Promise(r=>setTimeout(r,10))}
 assert.equal(job.op,"rdc_run");assert.deepEqual(job.args,{command:"git status"});
 const lease={id:job.id,lease:job.lease};assert.equal((await (await result({...lease,start:true})).json()).execute,true);
 assert.equal((await (await result({...lease,start:true})).json()).execute,false);
 assert.equal((await result({...lease,outcome:{exit_code:0,output:"x".repeat(131073),stderr:"",truncated:false}})).status,400);
 const safe={exit_code:0,output:"## main",stderr:"",truncated:false};
 assert.equal((await (await result({...lease,outcome:safe})).json()).accepted,true);
 assert.deepEqual(JSON.parse((await (await waiting).json()).result.content[0].text),safe);
 assert.deepEqual(JSON.parse((await (await call()).json()).result.content[0].text),safe);
 assert.equal((await (await poll()).json()).job,null);
 assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,1);
 const status=JSON.parse((await (await call("rdc_get_access_status",{})).json()).result.content[0].text);
 assert.deepEqual(status.device_operations,["idc_run"]);
 const active=await req("/owner-linux-read/terminal",undefined,"owner");
 const revoke="confirm=yes&csrf="+(await active.text()).match(/name="csrf" value="([^"]+)"/)[1];
 assert.equal((await post("revoke",revoke)).status,200);
 assert.equal((await call()).status,403);
});

test("owner command is bound to one durable job, even after queue retention",async t=>{
 const {req,db,digest,owner,q,poll,result,post,until,sqlite}=await fixture(t);
 const command="printf '%s' 'fixture'; exit 7", key=crypto.randomUUID(),args={device_id:A,command};
 const call=(arguments_=args,k=key)=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"rdc_run",arguments:arguments_}},"owner",{"Idempotency-Key":k});
 assert.equal((await call()).status,403);
 const page=await req("/owner-linux-read/terminal-command",undefined,"owner");
 assert.equal(page.status,200);
 const html=await page.text();assert.match(html,/name="command"/);
 const form="confirm=yes&csrf="+html.match(/name="csrf" value="([^"]+)"/)[1]+"&command="+encodeURIComponent(command);
 assert.equal((await post("approve-terminal-command",form,"other")).status,403);
 assert.equal((await post("approve-terminal-command",form)).status,200);
 assert.equal((await post("approve-terminal-command",form)).status,409);
 const grant=await new LinuxGrant(db).active(A,digest,until);
 assert.equal(grant.scope,"terminal-command");
 assert.equal(grant.command_hash,await hash(command));assert.equal(grant.command_job_id,null);
 assert.equal((await (await call({...args,command:command+" "})).json()).result.isError,true);
 assert.equal((await (await call({...args,cwd:"/tmp"})).json()).result.isError,true);
 const waiting=call();let reply;
 for(let i=0;i<30;i++){reply=await (await poll()).json();if(reply.job)break;await new Promise(r=>setTimeout(r,10))}
 const job=reply.job;assert.deepEqual(job.args,{command});
 assert.equal(reply.command_hash,await hash(command));
 assert.equal((await (await call(args,crypto.randomUUID())).json()).result.isError,true);
 const lease={id:job.id,lease:job.lease};assert.equal((await (await result({...lease,start:true})).json()).execute,true);
 assert.equal((await (await result({...lease,start:true})).json()).execute,false);
 const safe={exit_code:7,output:"fixture",stderr:"",truncated:false};
 assert.equal((await (await result({...lease,outcome:safe})).json()).accepted,true);
 assert.deepEqual(JSON.parse((await (await waiting).json()).result.content[0].text),safe);
 assert.deepEqual(JSON.parse((await (await call()).json()).result.content[0].text),safe);
 assert.equal((await new LinuxGrant(db).active(A,digest,until)).command_job_id,job.id);
 sqlite.prepare("DELETE FROM stage1b_linux_jobs WHERE id=?").run(job.id);
 assert.equal((await (await call(args,crypto.randomUUID())).json()).result.isError,true);
 assert.equal((await (await poll()).json()).job,null);
 assert.equal((await new LinuxGrant(db).active(A,digest,until)).command_job_id,job.id);
});

test("one signed time-bounded session runs several distinct exact commands and closes on revoke",async t=>{
 const {req,db,digest,poll,result,post,until,sqlite}=await fixture(t);
 const run=(command,k=crypto.randomUUID())=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"rdc_run",arguments:{device_id:A,command}}},"owner",{"Idempotency-Key":k});
 assert.equal((await run("pwd")).status,403);
 const page=await req("/owner-linux-read/terminal-session",undefined,"owner");
 assert.equal(page.status,200);
 const form="confirm=yes&csrf="+(await page.text()).match(/name="csrf" value="([^"]+)"/)[1];
 assert.equal((await post("approve-terminal-session",form,"other")).status,403);
 assert.equal((await post("approve-terminal-session",form)).status,200);
 assert.equal((await post("approve-terminal-session",form)).status,409);
 assert.equal((await new LinuxGrant(db).active(A,digest,until)).scope,"terminal-session");
 for(const [i,command] of ["pwd","printf '%s' second; exit 3","ls -1 | head -n 2"].entries()){
  const waiting=run(command);let reply;
  for(let n=0;n<50;n++){reply=await (await poll()).json();if(reply.job)break;await new Promise(r=>setTimeout(r,10))}
  assert.deepEqual(reply.job.args,{command});assert.equal(reply.command_hash,await hash(command));
  const lease={id:reply.job.id,lease:reply.job.lease};
  assert.equal((await (await result({...lease,start:true})).json()).execute,true);
  assert.equal((await (await result({...lease,start:true})).json()).execute,false);
  const safe={exit_code:i,output:String(i),stderr:"",truncated:false};
  assert.equal((await (await result({...lease,outcome:safe})).json()).accepted,true);
  assert.deepEqual(JSON.parse((await (await waiting).json()).result.content[0].text),safe);
 }
 assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs WHERE op='rdc_run' AND state='done'").get().n,3);
 const status=JSON.parse((await (await req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"rdc_get_access_status",arguments:{}}},"owner")).json()).result.content[0].text);
 assert.equal(status.scope,"terminal-session");assert.deepEqual(status.device_operations,["idc_run","idc_process_output","idc_process_input","idc_kill","idc_file_read","idc_file_info","idc_write_file","idc_edit_file","idc_move","idc_search","idc_doc_read","idc_android_build","idc_screen_screenshot","idc_screen_input","idc_screen_batch","idc_app_launch","idc_system_health","idc_agent_list","idc_agent_start","idc_window_list","idc_window_activate","idc_clipboard_get","idc_clipboard_set","idc_a11y_tree","idc_a11y_act","idc_read_lines","idc_edit_lines","idc_batch","idc_shell_exec","idc_backup_list","idc_restore","idc_image_read"]);
 const pending=run("sleep 1");
 for(let n=0;n<50&&!sqlite.prepare("SELECT 1 FROM stage1b_linux_jobs WHERE state='pending'").get();n++)await new Promise(r=>setTimeout(r,10));
 const active=await req("/owner-linux-read/terminal-session",undefined,"owner");
 assert.equal((await post("revoke","confirm=yes&csrf="+(await active.text()).match(/name="csrf" value="([^"]+)"/)[1])).status,200);
 assert.equal((await poll()).status,401);
 assert.equal((await run("pwd")).status,403);
 assert.equal((await (await pending).json()).result.isError,true);
 assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs WHERE op='rdc_run' AND state='done'").get().n,3);
});

test("background session operations are terminal-session only, exact-shaped and revoke fenced",async t=>{
 const sid="s-"+"a".repeat(32),form=async(f,path)=>"confirm=yes&csrf="+(await (await f.req(path,undefined,"owner")).text()).match(/name="csrf" value="([^"]+)"/)[1];
 const ops=[["rdc_process_output",{session_id:sid,stream:"stdout",offset_bytes:0}],["rdc_process_input",{session_id:sid,data:"y",add_newline:true}],["rdc_kill",{session_id:sid}],["rdc_run",{command:"sleep 30",background:true}]];
 const other=await fixture(t);
 assert.equal((await other.post("approve-terminal",await form(other,"/owner-linux-read/terminal"))).status,200);
 const narrow=new DeviceQueue(other.db,undefined,undefined,"linux-read",other.until);
 for(const [op,a] of ops)assert.notEqual((await narrow.enqueue(other.owner,A,crypto.randomUUID(),op,a)).kind,"job",op+" outside terminal-session");
 assert.equal(other.sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,0);
 const f=await fixture(t);
 const call=(name,a)=>f.req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:{device_id:A,...a}}},"owner",{"Idempotency-Key":crypto.randomUUID()});
 assert.equal((await f.post("approve-terminal-session",await form(f,"/owner-linux-read/terminal-session"))).status,200);
 for(const [name,a] of [["rdc_process_output",{session_id:"s-1",stream:"stdout",offset_bytes:0}],["rdc_process_output",{session_id:sid,stream:"both",offset_bytes:0}],["rdc_process_input",{session_id:sid,data:"\u0003",add_newline:false}],["rdc_kill",{session_id:sid,grace_ms:1}],["rdc_run",{command:"x",background:false}]])
  assert.equal((await (await call(name,a)).json()).result.isError,true,name);
 const q=new DeviceQueue(f.db,undefined,undefined,"linux-read",f.until);
 for(const [op,a] of ops){
  assert.equal((await q.enqueue(f.owner,A,crypto.randomUUID(),op,a)).kind,"job");
  const reply=await (await f.poll()).json();
  assert.equal(reply.job.op,op);assert.deepEqual(reply.job.args,a);
  assert.equal(reply.command_hash,op==="rdc_run"?await hash(a.command):undefined);
 }
 assert.equal((await q.enqueue(f.owner,A,crypto.randomUUID(),...ops[0])).kind,"job");
 assert.equal((await f.post("revoke",await form(f,"/owner-linux-read/terminal-session"))).status,200);
 assert.equal((await f.poll()).status,401);
 assert.notEqual((await q.enqueue(f.owner,A,crypto.randomUUID(),...ops[2])).kind,"job");
});

test("workspace file operations are terminal-session only with exact relative paths",async t=>{
 const form=async(f,path)=>"confirm=yes&csrf="+(await (await f.req(path,undefined,"owner")).text()).match(/name="csrf" value="([^"]+)"/)[1];
 const ops=[["rdc_file_read",{path:"src/a.txt",offset_bytes:0}],["rdc_file_info",{path:"src"}],["rdc_write_file",{path:"src/a.txt",content:"x",create_dirs:true}],["rdc_edit_file",{path:"src/a.txt",old_string:"x",new_string:"y",expected_replacements:1}],["rdc_move",{from:"src/a.txt",to:"src/b.txt",overwrite:false}]];
 const other=await fixture(t);
 assert.equal((await other.post("approve-terminal",await form(other,"/owner-linux-read/terminal"))).status,200);
 const narrow=new DeviceQueue(other.db,undefined,undefined,"linux-read",other.until);
 for(const [op,a] of ops)assert.notEqual((await narrow.enqueue(other.owner,A,crypto.randomUUID(),op,a)).kind,"job",op);
 assert.equal(other.sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,0);
 const f=await fixture(t);
 assert.equal((await f.post("approve-terminal-session",await form(f,"/owner-linux-read/terminal-session"))).status,200);
 const call=(name,a)=>f.req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:{device_id:A,...a}}},"owner",{"Idempotency-Key":crypto.randomUUID()});
 for(const path of ["/etc/passwd","../x","a/../b","a//b","./a","a\nb",""])
  assert.equal((await (await call("rdc_file_info",{path})).json()).result.isError,true,JSON.stringify(path));
 assert.equal((await (await call("rdc_write_file",{path:"a",content:"x".repeat(131073),create_dirs:false})).json()).result.isError,true);
 assert.equal((await (await call("rdc_edit_file",{path:"a",old_string:"",new_string:"y",expected_replacements:1})).json()).result.isError,true);
 const q=new DeviceQueue(f.db,undefined,undefined,"linux-read",f.until);
 for(const [op,a] of ops){
  assert.equal((await q.enqueue(f.owner,A,crypto.randomUUID(),op,a)).kind,"job",op);
  const reply=await (await f.poll()).json();
  assert.deepEqual([reply.job.op,reply.job.args,reply.command_hash],[op,a,undefined]);
 }
});

test("release mode: owner opens a 1/8/12 h shift without redeploy, device discovers it, revoke closes it",async t=>{
 const f=await fixture(t);f.env.KASSENTRA_LINUX_READ_MODE="release";
 const grantReq=(token_="1".repeat(64))=>f.req("/device-agent/grant",{device_id:A,token:token_});
 assert.equal((await (await grantReq()).json()).grant_until,null);
 assert.equal((await grantReq("2".repeat(64))).status,401);
 assert.equal((await f.req("/owner-linux-read/terminal-session",undefined,"owner")).status,404);
 const page=await f.req("/owner",undefined,"owner");assert.equal(page.status,200);
 const html=await page.text();assert.equal((html.match(/name="hours" value="(1|8|12)"/g)||[]).length,3);
 const csrf=html.match(/name="csrf" value="([^"]+)"/)[1],form=h=>"confirm=yes&csrf="+csrf+"&hours="+h;
 assert.equal((await f.req("/owner",undefined,"other")).status,403);
 assert.equal((await f.req("/owner/approve",form(13),"owner")).status,400);
 assert.equal((await f.req("/owner/approve",form(8),"other")).status,403);
 const before=Date.now();
 assert.equal((await f.req("/owner/approve",form(8),"owner")).status,200);
 const until=(await (await grantReq()).json()).grant_until;
 assert.ok(until>=before+8*3600000&&until<=Date.now()+8*3600000);
 assert.equal((await new LinuxGrant(f.db).current(A,f.digest)).scope,"terminal-session");
 const poll=await f.req("/device-agent/poll",{device_id:A,token:"1".repeat(64),grant_until:until});
 assert.equal(poll.status,200);
 const run=await f.req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_kill",arguments:{device_id:A,session_id:"s-"+"b".repeat(32)}}},"owner",{"Idempotency-Key":crypto.randomUUID()});
 assert.equal(run.status,200);
 assert.equal(await new LinuxGrant(f.db).approve(f.owner,A,f.digest,1,Date.now()+13*3600000,"terminal-session"),false);
 const active=await (await f.req("/owner",undefined,"owner")).text();
 assert.match(active,/Закрыть доступ сейчас/);
 assert.equal((await f.req("/owner/revoke","confirm=yes&csrf="+active.match(/name="csrf" value="([^"]+)"/)[1],"owner")).status,200);
 assert.equal((await (await grantReq()).json()).grant_until,null);
 assert.equal((await f.req("/device-agent/poll",{device_id:A,token:"1".repeat(64),grant_until:until})).status,403);
});

test("phone option: adb operations only in a shift opened with the phone checkbox, strictly shaped",async t=>{
 const open=async(f,phone)=>{f.env.KASSENTRA_LINUX_READ_MODE="release";
  const html=await (await f.req("/owner",undefined,"owner")).text();
  assert.match(html,/name="android" value="1"/);
  const csrf=html.match(/name="csrf" value="([^"]+)"/)[1];
  assert.equal((await f.req("/owner/approve","confirm=yes&csrf="+csrf+"&hours=1"+(phone?"&android=1":""),"owner")).status,200);
  return (await new LinuxGrant(f.db).current(A,f.digest)).expires;};
 const ops=[["rdc_adb_devices",{}],["rdc_adb_shell",{serial:"emulator-5554",command:"getprop ro.product.model"}],["rdc_adb_push",{serial:"R58M1234",local:"app/a.txt",remote:"/sdcard/Download/a.txt"}],["rdc_adb_pull",{serial:"R58M1234",remote:"/sdcard/x.jpg",local:"pulled/x.jpg"}],["rdc_adb_install",{serial:"R58M1234",apk:"build/app.apk"}],["rdc_adb_connect",{}],["rdc_adb_connect",{address:"192.168.1.20:41234"}],["rdc_adb_pair",{address:"10.0.0.31:37000",code:"482913"}],["rdc_adb_screenshot",{serial:"R58M1234"}],["rdc_adb_input",{serial:"R58M1234",action:"tap",x:360,y:800}],["rdc_adb_logcat",{serial:"R58M1234",level:"W",package:"com.nova.terminal"}],["rdc_adb_awake",{serial:"2cb6537f",on:true}],["rdc_adb_awake",{serial:"2cb6537f",on:false}],["rdc_adb_launch",{serial:"2cb6537f",package:"com.android.settings"}]];
 const plain=await fixture(t),pu=await open(plain,false);
 const qp=new DeviceQueue(plain.db,undefined,undefined,"linux-read",pu);
 for(const [op,a] of ops)assert.notEqual((await qp.enqueue(plain.owner,A,crypto.randomUUID(),op,a)).kind,"job",op);
 assert.equal(plain.sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,0);
 const f=await fixture(t),until=await open(f,true);
 assert.match(await (await f.req("/owner",undefined,"owner")).text(),/Телефон \(ADB\) включён/);
 const call=(name,a)=>f.req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:{device_id:A,...a}}},"owner",{"Idempotency-Key":crypto.randomUUID()});
 const status=JSON.parse((await (await f.req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_get_access_status",arguments:{}}},"owner")).json()).result.content[0].text);
 assert.equal(status.scope,"terminal-session-android");assert.ok(status.device_operations.includes("idc_adb_shell"));
 for(const [name,a] of [["idc_adb_shell",{serial:"bad serial",command:"id"}],["idc_adb_push",{serial:"S1",local:"../x",remote:"/sdcard/x"}],["idc_adb_pull",{serial:"S1",remote:"sdcard/x",local:"x"}],["idc_adb_pull",{serial:"S1",remote:"/sdcard/../data/x",local:"x"}],["idc_adb_install",{serial:"S1",apk:"build/app.zip"}],["idc_adb_devices",{extra:1}],["idc_adb_connect",{address:"8.8.8.8:5555"}],["idc_adb_connect",{address:"192.168.1.300:5555"}],["idc_adb_pair",{address:"192.168.1.20:37000",code:"12345"}],["idc_adb_pair",{address:"192.168.1.20:37000"}]])
  assert.equal((await (await call(name,a)).json()).result.isError,true,name+JSON.stringify(a));
 const q=new DeviceQueue(f.db,undefined,undefined,"linux-read",until);
 for(const [op,a] of ops){
  assert.equal((await q.enqueue(f.owner,A,crypto.randomUUID(),op,a)).kind,"job",op);
  const reply=await (await f.req("/device-agent/poll",{device_id:A,token:"1".repeat(64),grant_until:until})).json();
  assert.deepEqual([reply.job.op,reply.job.args,reply.command_hash],[op,a,undefined]);
  await q.cancelById(f.owner,A,reply.job.id);
 }
});

test("phone screenshot: chunks bound to the started screenshot lease, digest-checked, returned as MCP image",async t=>{
 const f=await fixture(t);f.env.KASSENTRA_LINUX_READ_MODE="release";
 const html=await (await f.req("/owner",undefined,"owner")).text();
 assert.equal((await f.req("/owner/approve","confirm=yes&csrf="+html.match(/name="csrf" value="([^"]+)"/)[1]+"&hours=1&android=1","owner")).status,200);
 const until=(await new LinuxGrant(f.db).current(A,f.digest)).expires;
 const dev=b=>({device_id:A,token:"1".repeat(64),grant_until:until,...b});
 const img=new Uint8Array(70000).map((_,i)=>(i*31)%251),b64=Buffer.from(img).toString("base64");
 const sha=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",img)),x=>x.toString(16).padStart(2,"0")).join("");
 const waiting=f.req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_adb_screenshot",arguments:{device_id:A,serial:"emulator-5554"}}},"owner",{"Idempotency-Key":crypto.randomUUID()});
 let reply;for(let i=0;i<50;i++){reply=await (await f.req("/device-agent/poll",dev({}))).json();if(reply.job)break;await new Promise(r=>setTimeout(r,10))}
 const lease={id:reply.job.id,lease:reply.job.lease};assert.equal(reply.job.op,"rdc_adb_screenshot");
 const blob=(seq,data,l=lease)=>f.req("/device-agent/blob",dev({...l,seq,data}));
 assert.equal((await (await blob(0,b64.slice(0,49152))).json()).stored,false,"before START");
 assert.equal((await (await f.req("/device-agent/result",dev({...lease,start:true}))).json()).execute,true);
 assert.equal((await (await blob(0,b64.slice(0,49152),{...lease,lease:crypto.randomUUID()})).json()).stored,false,"foreign lease");
 assert.equal((await (await blob(0,b64.slice(0,49153))).json()).stored,false,"oversize chunk");
 assert.equal((await (await blob(64,"QUJD")).json()).stored,false,"seq cap");
 const chunks=[b64.slice(0,49152),b64.slice(49152)];
 for(const [i,c] of chunks.entries())assert.equal((await (await blob(i,c)).json()).stored,true);
 const meta={mime:"image/jpeg",bytes:img.length,sha256:sha,chunks:2,width:720,height:1600};
 assert.equal((await f.req("/device-agent/result",dev({...lease,outcome:{image:{...meta,sha256:"0".repeat(64)}}}))).status,400,"digest mismatch");
 assert.equal((await (await f.req("/device-agent/result",dev({...lease,outcome:{image:meta}}))).json()).accepted,true);
 const res=(await (await waiting).json()).result;
 assert.equal(res.content[0].type,"image");assert.equal(res.content[0].mimeType,"image/jpeg");assert.equal(res.content[0].data,b64);
 assert.deepEqual(JSON.parse(res.content[1].text).image,meta);
 const shell=await f.req("/mcp",{jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"idc_adb_shell",arguments:{device_id:A,serial:"emulator-5554",command:"id"}}},"owner",{"Idempotency-Key":crypto.randomUUID()});
 let r2;for(let i=0;i<50;i++){r2=await (await f.req("/device-agent/poll",dev({}))).json();if(r2.job)break;await new Promise(r=>setTimeout(r,10))}
 const l2={id:r2.job.id,lease:r2.job.lease};await f.req("/device-agent/result",dev({...l2,start:true}));
 assert.equal((await (await blob(0,"QUJD",l2)).json()).stored,false,"blob for non-screenshot task");
 await f.req("/device-agent/result",dev({...l2,outcome:{exit_code:0,output:"",stderr:"",truncated:false}}));await shell;
});

test("phone input/logcat need the phone option; android build needs only a terminal shift; all strictly shaped",async t=>{
 const f=await fixture(t);f.env.KASSENTRA_LINUX_READ_MODE="release";
 const html=await (await f.req("/owner",undefined,"owner")).text();
 assert.equal((await f.req("/owner/approve","confirm=yes&csrf="+html.match(/name="csrf" value="([^"]+)"/)[1]+"&hours=1","owner")).status,200);
 const until=(await new LinuxGrant(f.db).current(A,f.digest)).expires,q=new DeviceQueue(f.db,undefined,undefined,"linux-read",until);
 assert.notEqual((await q.enqueue(f.owner,A,crypto.randomUUID(),"rdc_adb_input",{serial:"S1",action:"key",key:"HOME"})).kind,"job","input without phone");
 assert.notEqual((await q.enqueue(f.owner,A,crypto.randomUUID(),"rdc_adb_logcat",{serial:"S1"})).kind,"job","logcat without phone");
 const build={project:"apps/kassentra-idc-android/android",task:"assembleDebug"};
 assert.equal((await q.enqueue(f.owner,A,crypto.randomUUID(),"rdc_android_build",build)).kind,"job","build in plain shift");
 const call=(name,a)=>f.req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:{device_id:A,...a}}},"owner",{"Idempotency-Key":crypto.randomUUID()});
 for(const [name,a] of [["idc_screen_batch",{actions:[],screenshot:true}],["idc_app_launch",{app:"kate",args:[]}],["idc_android_build",{project:"../x",task:"assembleDebug"}],["idc_android_build",{project:"app",task:"publish"}],
   ["idc_adb_input",{serial:"S1",action:"tap",x:5000,y:1}],["idc_adb_input",{serial:"S1",action:"tap",x:1}],["idc_adb_input",{serial:"S1",action:"text",text:"привет"}],
   ["idc_adb_input",{serial:"S1",action:"key",key:"REBOOT"}],["idc_adb_input",{serial:"S1",action:"swipe",x:1,y:1,x2:2,y2:2,duration_ms:10}],
   ["idc_adb_logcat",{serial:"S1",level:"X"}],["idc_adb_logcat",{serial:"S1",package:"$(id)"}]])
  assert.equal((await (await call(name,a)).json()).result.isError,true,name+JSON.stringify(a));
 const reply=await (await f.req("/device-agent/poll",{device_id:A,token:"1".repeat(64),grant_until:until})).json();
 assert.deepEqual([reply.job.op,reply.job.args,reply.command_hash],["rdc_android_build",build,undefined]);
 await q.cancelById(f.owner,A,reply.job.id);
 for(const [op,a] of [["rdc_app_launch",{app:"kate"}],["rdc_screen_batch",{actions:[{action:"wait",ms:2000}],screenshot:true}],["rdc_screen_screenshot",{}],["rdc_screen_input",{action:"click",x:640,y:360}],["rdc_screen_input",{action:"keys",keys:"ctrl+alt+t"}],["rdc_screen_input",{action:"text",text:"Привет"}],["rdc_system_health",{}],["rdc_agent_list",{}],["rdc_agent_start",{agent:"codex",prompt:"explain",mode:"read"}],["rdc_window_list",{}],["rdc_window_activate",{window_id:"{04334360-c28a-4460-97a1-4558dc3c8569}"}],["rdc_clipboard_get",{}],["rdc_clipboard_set",{text:"привет"}],["rdc_a11y_tree",{}],["rdc_a11y_tree",{app:""}],["rdc_a11y_act",{app:"konsole",path:"0/1/3/0",action:"press",name:"~ : claude",text:""}],["rdc_a11y_act",{app:"konsole",path:"0/1",action:"focus",name:null,text:null}],["rdc_a11y_tree",{app:"konsole"}],["rdc_a11y_act",{app:"konsole",path:"0/1/3/0",action:"press",name:"~ : claude"}],["rdc_a11y_act",{app:"kate",path:"0/2",action:"set_text",text:"Привет"}]]){
  assert.equal((await q.enqueue(f.owner,A,crypto.randomUUID(),op,a)).kind,"job",op);
  const r=await (await f.req("/device-agent/poll",{device_id:A,token:"1".repeat(64),grant_until:until})).json();
  assert.deepEqual([r.job?.op,r.job?.args],[op,op.startsWith("rdc_a11y")?Object.fromEntries(Object.entries(a).filter(([,v])=>v!==null&&v!=="")):a],op);
  await q.cancelById(f.owner,A,r.job.id);
 }
});

test("owner journal: actions with escaped summaries and results, owner-only, 7-day retention",async t=>{
 const f=await fixture(t);f.env.KASSENTRA_LINUX_READ_MODE="release";
 const html=await (await f.req("/owner",undefined,"owner")).text();
 assert.match(html,/Действий пока нет/);
 assert.equal((await f.req("/owner/approve","confirm=yes&csrf="+html.match(/name="csrf" value="([^"]+)"/)[1]+"&hours=1","owner")).status,200);
 const until=(await new LinuxGrant(f.db).current(A,f.digest)).expires,dev=b=>({device_id:A,token:"1".repeat(64),grant_until:until,...b});
 const command="echo '<script>alert(1)</script>' && exit 3";
 const waiting=f.req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_run",arguments:{device_id:A,command}}},"owner",{"Idempotency-Key":crypto.randomUUID()});
 let reply;for(let i=0;i<50;i++){reply=await (await f.req("/device-agent/poll",dev({}))).json();if(reply.job)break;await new Promise(r=>setTimeout(r,10))}
 const lease={id:reply.job.id,lease:reply.job.lease};
 let page=await (await f.req("/owner",undefined,"owner")).text();
 assert.match(page,/idc_run/);assert.match(page,/выполняется/);
 await f.req("/device-agent/result",dev({...lease,start:true}));
 assert.equal((await (await f.req("/device-agent/result",dev({...lease,outcome:{exit_code:3,output:"",stderr:"",truncated:false}}))).json()).accepted,true);
 await waiting;
 page=await (await f.req("/owner",undefined,"owner")).text();
 assert.ok(!page.includes("<script>alert(1)</script>"),"command arguments stay out of the journal");
 assert.match(page,/команда echo; 42 симв\./);assert.match(page,/код 3/);
 f.sqlite.prepare("UPDATE stage1b_linux_journal SET summary=? WHERE op='rdc_run'").run("<script>alert(1)</script>");
 page=await (await f.req("/owner",undefined,"owner")).text();
 assert.ok(!page.includes("<script>alert(1)</script>"),"summary must be escaped");
 assert.match(page,/&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
 assert.equal((await f.req("/owner",undefined,"other")).status,403);
 f.sqlite.prepare("INSERT INTO stage1b_linux_journal(id,owner,device,epoch,created,op,summary,state,result) VALUES(?,?,?,?,?,?,?,?,?)").run(crypto.randomUUID(),f.owner,A,until,Date.now()-8*86400000,"rdc_run","old","done","код 0");
 assert.equal(f.sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_journal").get().n,2);
 await new DeviceQueue(f.db,undefined,undefined,"linux-read",until).sweep(true);
 assert.equal(f.sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_journal").get().n,1);
 // C399: the journal cleanup runs at most once per 10 minutes unless forced (D1 free tier reads).
 f.sqlite.prepare("INSERT INTO stage1b_linux_journal(id,owner,device,epoch,created,op,summary,state,result) VALUES(?,?,?,?,?,?,?,?,?)").run(crypto.randomUUID(),f.owner,A,until,Date.now()-8*86400000,"rdc_run","old","done","x");
 await new DeviceQueue(f.db,undefined,undefined,"linux-read",until).sweep();
 assert.equal(f.sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_journal").get().n,2,"cleanup throttled");
 await new DeviceQueue(f.db,undefined,undefined,"linux-read",until).sweep(true);
 assert.equal(f.sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_journal").get().n,1);
});

test("C125: a shorter shift opens after revoking a longer one; old epoch stays dead and history is kept",async t=>{
 const f=await fixture(t);f.env.KASSENTRA_LINUX_READ_MODE="release";
 const open=async h=>{const html=await (await f.req("/owner",undefined,"owner")).text();return f.req("/owner/approve","confirm=yes&csrf="+html.match(/name="csrf" value="([^"]+)"/)[1]+"&hours="+h,"owner")};
 const close=async()=>{const html=await (await f.req("/owner",undefined,"owner")).text();return f.req("/owner/revoke","confirm=yes&csrf="+html.match(/name="csrf" value="([^"]+)"/)[1],"owner")};
 const grant=async()=>(await (await f.req("/device-agent/grant",{device_id:A,token:"1".repeat(64)})).json()).grant_until;
 assert.equal((await open(8)).status,200);const long=await grant();
 const dev=(u,b)=>({device_id:A,token:"1".repeat(64),grant_until:u,...b});
 const q8=new DeviceQueue(f.db,undefined,undefined,"linux-read",long);
 assert.equal((await q8.enqueue(f.owner,A,crypto.randomUUID(),"rdc_run",{command:"pwd"})).kind,"job");
 const old=(await (await f.req("/device-agent/poll",dev(long,{}))).json()).job;assert.ok(old);
 assert.notEqual((await open(1)).status,200,"no second shift while one is active (page offers only revoke)");
 assert.equal(await new LinuxGrant(f.db).approve(f.owner,A,f.digest,1,Date.now()+3600000,"terminal-session"),false,"database refuses a second active shift");
 assert.equal((await close()).status,200);
 await new Promise(r=>setTimeout(r,5));
 assert.equal((await open(1)).status,200,"shorter shift after revoking the longer one");
 const short=await grant();assert.ok(short<long);
 assert.equal((await new LinuxGrant(f.db).current(A,f.digest)).expires,short);
 assert.equal((await f.req("/device-agent/poll",dev(long,{}))).status,401,"old epoch cannot poll");
 assert.equal((await (await f.req("/device-agent/result",dev(short,{id:old.id,lease:old.lease,start:true}))).json()).execute,false,"old lease cannot START in new epoch");
 assert.equal((await f.req("/device-agent/poll",dev(short,{}))).status,200);
 const rows=f.sqlite.prepare("SELECT expires,revoked,scope FROM stage1b_linux_grant_epochs ORDER BY granted").all();
 assert.deepEqual(rows.map(r=>[r.expires,r.revoked]),[[long,1],[short,0]]);
 assert.match(await (await f.req("/owner",undefined,"owner")).text(),/Закрыть доступ сейчас/);
 assert.equal((await close()).status,200);
 await new Promise(r=>setTimeout(r,5));
 assert.equal((await open(12)).status,200,"longer shift after a shorter revoked one");
});

test("multi-device release: per-device shifts, MCP routing by device_id/job, code pairing with label, rename",async t=>{
 const f=await fixture(t);f.env.KASSENTRA_LINUX_READ_MODE="release";
 const B="22222222-2222-4222-8222-222222222222",tokB="2".repeat(64);
 assert.ok(await f.registry.register(f.owner,B,await deviceDigest(tokB)));
 const X="33333333-3333-4333-8333-333333333333";
 assert.ok(await f.registry.register(await hash("stranger"),X,await deviceDigest("3".repeat(64))));
 let page=await (await f.req("/owner",undefined,"owner")).text();
 assert.match(page,/Устройство 11111111/);assert.match(page,/Устройство 22222222/);assert.ok(!page.includes(X));
 const proofFor=(html,dev,action)=>{const re=new RegExp('action="/owner/'+action+'"><input type="hidden" name="csrf" value="([^"]+)"><input type="hidden" name="device" value="'+dev+'"');return html.match(re)[1]};
 assert.equal((await f.req("/owner/approve","confirm=yes&device="+B+"&csrf="+proofFor(page,A,"approve")+"&hours=1","owner")).status,403,"proof of A cannot open B");
 assert.equal((await f.req("/owner/approve","confirm=yes&device="+B+"&csrf="+proofFor(page,B,"approve")+"&hours=1","owner")).status,200);
 const g=async(dev,tok)=>(await (await f.req("/device-agent/grant",{device_id:dev,token:tok})).json()).grant_until;
 const untilB=await g(B,tokB);assert.ok(untilB>Date.now());assert.equal(await g(A,"1".repeat(64)),null,"A unaffected");
 assert.equal((await f.req("/device-agent/grant",{device_id:B,token:"1".repeat(64)})).status,401,"A's token cannot speak for B");
 const call=(name,a)=>f.req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:a}},"owner",{"Idempotency-Key":crypto.randomUUID()});
 const status=JSON.parse((await (await call("idc_get_access_status",{device_id:B})).json()).result.content[0].text);
 assert.deepEqual([status.device_id,status.grant_state,status.scope],[B,"active","terminal-session"]);
 assert.equal(JSON.parse((await (await call("idc_get_access_status",{})).json()).result.content[0].text).device_id,A,"default is primary");
 assert.equal((await (await call("idc_run",{device_id:A,command:"pwd"})).json()).result?.isError??true,true,"A has no shift");
 {const r=await call("idc_run",{device_id:X,command:"pwd"});assert.ok(r.status!==200||(await r.json()).result.isError,"foreign device")}
 const waiting=call("idc_run",{device_id:B,command:"uname -a"});
 let reply;for(let i=0;i<50;i++){reply=await (await f.req("/device-agent/poll",{device_id:B,token:tokB,grant_until:untilB})).json();if(reply.job)break;await new Promise(r=>setTimeout(r,10))}
 assert.deepEqual(reply.job.args,{command:"uname -a"});
 const lease={device_id:B,token:tokB,grant_until:untilB,id:reply.job.id,lease:reply.job.lease};
 await f.req("/device-agent/result",{...lease,start:true});
 assert.equal((await (await f.req("/device-agent/result",{...lease,outcome:{exit_code:0,output:"Linux steamdeck",stderr:"",truncated:false}})).json()).accepted,true);
 await waiting;
 const res=JSON.parse((await (await call("idc_get_task_result",{job_id:reply.job.id})).json()).result.content[0].text);
 assert.equal(res.result.output,"Linux steamdeck");
 const list=JSON.parse((await (await call("idc_list_devices",{})).json()).result.content[0].text).devices;
 assert.deepEqual(list.map(d=>d.device_id).sort(),[A,B]);
 // pairing a new device by code
 const C="44444444-4444-4444-8444-444444444444",code="ab".repeat(16),cred="5".repeat(64);
 assert.equal((await f.req("/device-pair/request",{device_id:C,credential_digest:await deviceDigest(cred),code_digest:await pairingDigest(code)})).status,202);
 page=await (await f.req("/owner",undefined,"owner")).text();assert.match(page,/Новые устройства/);
 assert.match(page,/<code>[0-9A-Z]{4}-[0-9A-Z]{4}<\/code>/);
 const pp=page.match(new RegExp('<input type="hidden" name="csrf" value="([^"]+)"><input type="hidden" name="device" value="'+C+'"'))[1];
 assert.equal((await f.req("/owner/pair","confirm=yes&device="+C+"&csrf="+pp+"&code="+"cd".repeat(16)+"&label=SteamOS","owner")).status,409,"wrong code");
 assert.equal((await f.req("/owner/pair","confirm=yes&device="+C+"&csrf="+pp+"&code="+code+"&label=%3Cb%3E","owner")).status,400,"label charset");
 assert.equal((await f.req("/owner/pair","confirm=yes&device="+C+"&csrf="+pp+"&code="+code+"&label=SteamOS","owner")).status,200);
 page=await (await f.req("/owner",undefined,"owner")).text();
 assert.match(page,/<h2>SteamOS<\/h2>/);assert.ok(!page.includes("Новые устройства"));
 assert.equal((await f.req("/device-agent/grant",{device_id:C,token:cred})).status,200,"paired device authenticates");
 const lp=page.match(new RegExp('action="/owner/label"[^>]*><input type="hidden" name="csrf" value="([^"]+)"><input type="hidden" name="device" value="'+A+'"'))[1];
 assert.equal((await f.req("/owner/label","confirm=yes&device="+A+"&csrf="+lp+"&label=Home server","owner")).status,200);
 assert.match(await (await f.req("/owner",undefined,"owner")).text(),/<h2>Home server<\/h2>/);
 const other=await (await f.req("/owner",undefined,"stranger")).text();
 assert.ok(other.includes(X)&&!other.includes(A)&&!other.includes(B)&&!other.includes(C),"each owner sees only own devices");
});

async function screenshotStore(t){
 const {sqlite,db,owner}=await fixture(t);
 const now=Date.now(),q=new DeviceQueue(db,()=>now,undefined,"linux-read");
 function add(id,age,device=A,who=owner){
  const created=now-age;
  sqlite.prepare(`INSERT INTO stage1b_linux_jobs(id,owner,device,generation,idem,op,created,expires,purge,state,request_args)
    VALUES(?,?,?,1,?,'rdc_screen_screenshot',?,?,?,'done','{}')`).run(id,who,device,id,created,created+30000,created+330000);
  sqlite.prepare("INSERT INTO stage1b_linux_blobs VALUES(?,0,'AAAA'),(?,1,'BBBB')").run(id,id);
 }
 return {add,q,owner,sqlite};
}

test("screenshot fetch sweeps hour-old images but retains jobs and chunks past the normal queue TTL",async t=>{
 const {add,q,owner,sqlite}=await screenshotStore(t);
 add("recent",9*60000);add("older",59*60000);add("expired",61*60000);
 await q.get(owner,"recent");
 assert.deepEqual(sqlite.prepare("SELECT id FROM stage1b_linux_jobs ORDER BY id").all().map(r=>r.id),["older","recent"]);
 assert.equal((await q.blobData("recent")).length,2);
 assert.equal((await q.blobData("expired")).length,0);
});

test("screenshot cap counts whole images per owner/device and protects fresh bursts",async t=>{
 const {add,q,owner}=await screenshotStore(t);
 for(let i=0;i<201;i++)add("img"+i,60000+i);
 add("excess",12*60000);add("device",13*60000,"other");add("owner",13*60000,A,"other");
 await q.get(owner,"img0");
 for(const id of ["img200","device","owner"])assert.equal((await q.blobData(id)).length,2,id);
 assert.equal((await q.blobData("excess")).length,0);
 q.clock=()=>Date.now()+11*60000;
 await q.get(owner,"img0");
 assert.equal((await q.blobData("img200")).length,0);
 assert.equal((await q.blobData("img199")).length,2);
});
