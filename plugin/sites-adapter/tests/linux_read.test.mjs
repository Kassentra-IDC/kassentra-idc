import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {DeviceRegistry,DeviceQueue,deviceDigest} from "../worker/device-scope.js";
import {LinuxGrant} from "../worker/linux-grant.js";
import worker from "../qa/linux-read-entry.js";
const A="11111111-1111-4111-8111-111111111111",token="1".repeat(64);
const ownerId="owner", other="other";
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))),v=>v.toString(16).padStart(2,"0")).join("");
const OP="rdc_system_info", info={os:"linux",arch:"x86_64",cpu_count:4,memory_total_bytes:1024,memory_available_bytes:512,uptime_secs:4};
async function fixture(t,canonical=false){
  const sqlite=new DatabaseSync(":memory:");
  for(const f of ["0002_device_scope.sql","0004_device_presence.sql","0005_linux_read.sql","0006_linux_grant.sql","0007_linux_grant_epochs.sql","0008_linux_diagnostics.sql","0009_linux_workspace.sql","0010_linux_terminal.sql","0011_linux_command.sql","0012_linux_session.sql","0013_linux_process_sessions.sql","0014_linux_shift.sql","0015_linux_android.sql","0016_linux_screenshot.sql","0017_linux_journal.sql","0018_linux_epoch_order.sql","0019_device_labels.sql","0003_device_pairing.sql","0020_linux_desktop.sql","0023_system_health.sql","0024_agent_runtime.sql","0025_desktop_windows.sql","0026_a11y.sql"])sqlite.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8"));
  t.after(()=>sqlite.close());
  const db={prepare(sql){return {bind(...args){const s=sqlite.prepare(sql);return {async first(){return s.get(...args)??null},async all(){return {results:s.all(...args)}},async run(){return {meta:s.run(...args)}}}}}}};
  const digest=await deviceDigest(token),owner=await hash(ownerId);
  const registry=new DeviceRegistry(db);
  await registry.register(owner,A,digest);
  const env={DB:db,KASSENTRA_LINUX_READ_DEVICE:A,KASSENTRA_LINUX_READ_DIGEST:digest,KASSENTRA_LINUX_READ_UNTIL:String(Date.now()+60000)};
  await new LinuxGrant(db).approve(owner,A,digest,1,Number(env.KASSENTRA_LINUX_READ_UNTIL));
  const req=(path,data,who=null)=>worker.fetch(new Request("https://fixture.invalid"+path,{method:"POST",headers:{"Content-Type":"application/json","accept-language":"ru",...(canonical?{"X-IDC-Operations":"idc"}:{}),...(who?{"oai-authenticated-user-id":who}:{})},body:JSON.stringify(data)}),env);
  const poll=()=>req("/device-agent/poll",{device_id:A,token,grant_until:Number(env.KASSENTRA_LINUX_READ_UNTIL)});
  const result=(data)=>req("/device-agent/result",{device_id:A,token,grant_until:Number(env.KASSENTRA_LINUX_READ_UNTIL),...data});
  const call=(name=OP,who=ownerId,args={device_id:A})=>req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:args}},who);
  return {db,env,owner,digest,registry,req,poll,result,call};
}
test("owner-only minimized Linux roundtrip and separate fixture queue",async t=>{
  const {db,owner,digest,poll,result,call}=await fixture(t,true);
  assert.equal((await call(OP,other)).status,403);
  assert.equal((await (await call("rdc_run")).json()).result.isError,true);
  assert.equal((await (await call(OP,ownerId,{device_id:A,path:"/etc"})).json()).result.isError,true);
  const old=new DeviceQueue(db);
  await old.enqueue(owner,A,"old","rdc_read_test_marker");
  const waiting=call();
  let lease;
  for(let i=0;i<30;i++){lease=(await (await poll()).json()).job;if(lease)break;await new Promise(r=>setTimeout(r,10))}
  assert.equal(lease.op,"idc_system_info");
  assert.equal(await old.start(A,digest,lease.id,lease.lease),false);
  const key={id:lease.id,lease:lease.lease};
  assert.deepEqual(await (await result({...key,start:true})).json(),{execute:true});
  assert.deepEqual(await (await result({...key,start:true})).json(),{execute:false});
  assert.equal((await result({...key,outcome:{...info,hostname:"private"}})).status,400);
  assert.equal((await result({...key,outcome:{...info,cpu_count:true}})).status,400);
  assert.deepEqual(await (await result({...key,outcome:info})).json(),{accepted:true});
  const response=await (await waiting).json();
  assert.deepEqual(JSON.parse(response.result.content[0].text),info);
  assert.equal((await old.claim(A,digest)).op,"rdc_read_test_marker");
});
test("Linux path denied on revoked, invalid token, disabled and expired configuration",async t=>{
  const {env,owner,registry,req,poll}=await fixture(t);
  assert.equal((await req("/device-agent/poll",{device_id:A,token:"2".repeat(64),grant_until:Number(env.KASSENTRA_LINUX_READ_UNTIL)})).status,401);
  const until=env.KASSENTRA_LINUX_READ_UNTIL;delete env.KASSENTRA_LINUX_READ_UNTIL;
  assert.equal((await poll()).status,503);
  env.KASSENTRA_LINUX_READ_UNTIL=String(Date.now()-1);
  assert.equal((await poll()).status,403);
  env.KASSENTRA_LINUX_READ_UNTIL=until;
  assert.equal(await registry.revoke(owner,A,1),true);
  assert.equal((await poll()).status,401);
});
test("revoke fences START and cached outcomes in real-data queue",async t=>{
  const {db,owner,digest,registry,poll,result}=await fixture(t);
  const q=new DeviceQueue(db,undefined,undefined,"linux-read");
  const done=(await q.enqueue(owner,A,"done",OP)).row;
  const first=(await (await poll()).json()).job;
  const key={id:first.id,lease:first.lease};
  assert.deepEqual(await (await result({...key,start:true})).json(),{execute:true});
  assert.deepEqual(await (await result({...key,outcome:info})).json(),{accepted:true});
  assert.equal((await q.get(owner,done.id)).state,"done");
  const next=(await q.enqueue(owner,A,"next",OP)).row;
  const leased=(await (await poll()).json()).job;
  assert.equal(next.id,leased.id);
  assert.equal(await registry.revoke(owner,A,1),true);
  assert.equal(await q.get(owner,done.id),null);
  assert.equal(await q.start(A,digest,leased.id,leased.lease),false);
  assert.equal((await result({...key,outcome:info})).status,401);
});

test("owner QA action revokes the active grant after START and blocks the result",async t=>{
  const {db,env,owner,digest,poll,result,registry}=await fixture(t);
  env.KASSENTRA_LINUX_READ_CSRF_KEY="a".repeat(64);
  const endpoint="/owner-linux-read/test-revoke";
  const get=()=>worker.fetch(new Request("https://fixture.invalid/owner-linux-read",{headers:{"oai-authenticated-user-id":ownerId,"accept-language":"ru"}}),env);
  const post=(proof,who=ownerId)=>worker.fetch(new Request("https://fixture.invalid"+endpoint,{method:"POST",headers:{"oai-authenticated-user-id":who,"Content-Type":"application/x-www-form-urlencoded","Origin":"https://fixture.invalid","accept-language":"ru"},body:new URLSearchParams({confirm:"yes",csrf:proof})}),env);
  const html=await (await get()).text();
  const proof=html.match(/action="\/owner-linux-read\/test-revoke"><input type="hidden" name="csrf" value="([^"]+)"/)?.[1];
  assert.ok(proof,"active owner page must display a signed QA form");
  assert.equal((await post("invalid")).status,403);
  assert.equal((await post(proof,other)).status,403);
  const waiting=post(proof);
  let job;
  for(let i=0;i<100;i++){job=(await (await poll()).json()).job;if(job)break;await new Promise(r=>setTimeout(r,10))}
  assert.equal(job?.op,OP);
  const key={id:job.id,lease:job.lease};
  assert.deepEqual(await (await result({...key,start:true})).json(),{execute:true});
  const response=await waiting;
  assert.equal(response.status,200);
  assert.match(await response.text(),/START подтверждён/);
  assert.equal((await new LinuxGrant(db).record(owner,A,1)).revoked,1);
  assert.ok(await registry.auth(A,digest));
  assert.equal((await result({...key,outcome:info})).status,401);
  assert.equal((await post(proof)).status,403);
});

test("dedicated mobile QA page offers one explicit approve-and-revoke action",async t=>{
  const {db,env,owner,digest,poll,result}=await fixture(t);
  const grants=new LinuxGrant(db);
  const old=Number(env.KASSENTRA_LINUX_READ_UNTIL);
  assert.equal(await grants.revoke(owner,A,digest,1,old),true);
  env.KASSENTRA_LINUX_READ_UNTIL=String(old+1000);
  env.KASSENTRA_LINUX_READ_CSRF_KEY="a".repeat(64);
  const origin="https://fixture.invalid";
  const endpoint="/owner-linux-read/approve-test-revoke";
  const post=(proof,who=ownerId)=>worker.fetch(new Request(origin+endpoint,{method:"POST",headers:{"oai-authenticated-user-id":who,"Content-Type":"application/x-www-form-urlencoded","Origin":origin,"accept-language":"ru"},body:new URLSearchParams({confirm:"yes",csrf:proof})}),env);
  const page=await worker.fetch(new Request(origin+"/owner-linux-read/test-revoke",{headers:{"oai-authenticated-user-id":ownerId,"accept-language":"ru"}}),env);
  const html=await page.text();
  assert.equal(page.status,200);
  assert.equal((html.match(/<button\b/g)||[]).length,1);
  assert.match(html,/Разрешить и проверить отзыв/);
  const proof=html.match(/action="\/owner-linux-read\/approve-test-revoke"><input type="hidden" name="csrf" value="([^"]+)"/)?.[1];
  assert.ok(proof);
  assert.equal((await poll()).status,401);
  assert.equal((await post(proof,other)).status,403);
  assert.equal((await post("invalid")).status,403);
  const waiting=post(proof);
  let job;
  for(let i=0;i<100;i++){
    const response=await poll();
    if(response.status===200){job=(await response.json()).job;if(job)break}
    await new Promise(r=>setTimeout(r,10));
  }
  assert.equal(job?.op,OP);
  const key={id:job.id,lease:job.lease};
  assert.deepEqual(await (await result({...key,start:true})).json(),{execute:true});
  const response=await waiting;
  assert.equal(response.status,200);
  assert.match(await response.text(),/START подтверждён/);
  assert.equal((await grants.record(owner,A,1)).revoked,1);
  assert.equal((await result({...key,outcome:info})).status,401);
  assert.equal((await post(proof)).status,409);
});

test("process diagnostics require new explicit scope and repeated client key executes only once",async t=>{
  const {db,env,owner,digest,req,poll,result}=await fixture(t);
  const name="rdc_list_processes";
  const request={jsonrpc:"2.0",id:2,method:"tools/call",params:{name,arguments:{device_id:A}}};
  const key="22222222-2222-4222-8222-222222222222";
  const invoke=()=>worker.fetch(new Request("https://fixture.invalid/mcp",{method:"POST",headers:{"oai-authenticated-user-id":ownerId,"Content-Type":"application/json","Idempotency-Key":key},body:JSON.stringify(request)}),env);
  const list=await req("/mcp",{jsonrpc:"2.0",id:1,method:"tools/list"},ownerId);
  assert.ok((await list.json()).result.tools.some(x=>x.name===name.replace("rdc_","idc_")));
  const denied=await invoke();
  assert.equal((await denied.json()).result.isError,true);
  assert.equal((await (await poll()).json()).job,null);
  const grants=new LinuxGrant(db),old=Number(env.KASSENTRA_LINUX_READ_UNTIL);
  assert.equal(await grants.revoke(owner,A,digest,1,old),true);
  env.KASSENTRA_LINUX_READ_UNTIL=String(old+1000);
  env.KASSENTRA_LINUX_READ_CSRF_KEY="a".repeat(64);
  const page=await worker.fetch(new Request("https://fixture.invalid/owner-linux-read/diagnostics",{headers:{"oai-authenticated-user-id":ownerId,"accept-language":"ru"}}),env);
  const html=await page.text();
  assert.equal(page.status,200);
  assert.equal((html.match(/<button\b/g)||[]).length,1);
  const proof=html.match(/action="\/owner-linux-read\/approve-diagnostics"><input type="hidden" name="csrf" value="([^"]+)"/)?.[1];
  assert.ok(proof);
  assert.equal((await poll()).status,401);
  const post=(who=ownerId)=>worker.fetch(new Request("https://fixture.invalid/owner-linux-read/approve-diagnostics",{method:"POST",headers:{"oai-authenticated-user-id":who,"Content-Type":"application/x-www-form-urlencoded","Origin":"https://fixture.invalid","accept-language":"ru"},body:new URLSearchParams({confirm:"yes",csrf:proof})}),env);
  assert.equal((await post(other)).status,403);
  const waiting=post();
  let lease;
  for(let i=0;i<100;i++){
    const r=await poll();if(r.status===200){lease=(await r.json()).job;if(lease)break}
    await new Promise(r=>setTimeout(r,10));
  }
  assert.equal(lease?.op,name);
  const held={id:lease.id,lease:lease.lease};
  assert.deepEqual(await (await result({...held,start:true})).json(),{execute:true});
  const safe={processes:[{pid:123,name:"python3",memory_bytes:4096}]};
  assert.equal((await result({...held,outcome:{processes:[{...safe.processes[0],cmdline:"secret"}]}})).status,400);
  assert.deepEqual(await (await result({...held,outcome:safe})).json(),{accepted:true});
  const accepted=await waiting;
  assert.equal(accepted.status,200);
  assert.match(await accepted.text(),/Проверка очереди успешна/);
  assert.equal((await grants.record(owner,A,1)).scope,"diagnostics");
  assert.equal((await post()).status,409);
  assert.equal((await (await poll()).json()).job,null);
  const count=await db.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs WHERE op=?").bind(name).first();
  assert.equal(count.n,1);
});
