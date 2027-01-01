import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {DatabaseSync} from "node:sqlite";
import entry,{sha256} from "../server/entry.js";
import {openDatabase} from "../server/node.mjs";
import {MIGRATIONS} from "../server/migrations.js";
import {JOURNAL_WORDS} from "../server/journal-words.js";
import {DeviceRegistry,DeviceQueue,deviceDigest,ADB_OPS,PHONE_OPS,SESSION_OPS} from "../worker/device-scope.js";
import {LinuxGrant} from "../worker/linux-grant.js";

const O="https://idc.example.test",A="99999999-9999-4999-8999-999999999999",token="9".repeat(64),app="a".repeat(43),ai="at-5";
async function setup(t){
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={DB:db,KASSENTRA_LINUX_READ_MODE:"release",IDC_PUBLIC_ORIGIN:O,IDC_OWNER_KEY_SHA256:await sha256("k".repeat(24)),KASSENTRA_LINUX_READ_CSRF_KEY:"c".repeat(64),IDC_FETCH_CLIENT_METADATA:"0"};
  const owner=await sha256("owner"),digest=await deviceDigest(token);
  await new DeviceRegistry(db).register(owner,A,digest);
  const far=Date.now()+86400000;
  sqlite.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,expires,created) VALUES(?,'token','owner',?,?)").run(await sha256(app),far,Date.now());
  sqlite.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,created) VALUES('client-claude','Claude','[]',0)").run();
  sqlite.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','client-claude','owner',?,0)").run(await sha256(ai),far);
  const send=async(path,b,key=app,method=b?"POST":"GET")=>{
    const r=await entry.fetch(new Request(O+path,{method,headers:{"Content-Type":"application/json",Authorization:"Bearer "+key},body:b?JSON.stringify(b):undefined}),env,{waitUntil(){}});
    return {status:r.status,j:await r.json().catch(()=>null)};
  };
  const q=new DeviceQueue(db,undefined,undefined,"linux-read");
  const adb=()=>q.enqueue(owner,A,crypto.randomUUID(),"rdc_adb_devices",{});
  const shell=()=>q.enqueue(owner,A,crypto.randomUUID(),"rdc_run",{command:"true"});
  const shift=async()=>(await send("/app/v1/state")).j.devices[0].shift;
  const phone=(minutes,more={})=>send("/app/v1/devices/"+A+"/phone",{minutes,...more});
  return {sqlite,db,env,owner,digest,send,q,adb,shell,shift,phone,grant:new LinuxGrant(db)};
}

test("C413: the phone joins an open access for its own time and leaves without closing it",async t=>{
  const {sqlite,send,adb,shell,shift,phone,q,digest}=await setup(t);
  assert.equal((await phone(60)).status,409,"no open access");
  const opened=(await send("/app/v1/devices/"+A+"/shift",{minutes:480})).j;
  assert.deepEqual([(await shift()).phone,(await shift()).phone_until],[false,null]);
  assert.equal((await adb()).kind==="job",false);
  for(const bad of [4,721,7.5,"60",null,-1])assert.equal((await phone(bad)).status,400,String(bad));
  assert.equal((await phone(60,{shift_id:1})).status,409,"another access");
  const r=await phone(60,{shift_id:opened.until});
  assert.equal(r.status,200);assert.ok(Math.abs(r.j.phone_until-Date.now()-3600000)<3000);
  let s=await shift();
  assert.deepEqual([s.phone,s.until,s.shift_id,s.scope],[true,opened.until,opened.until,"terminal-session-android"]);
  assert.equal(s.phone_until,r.j.phone_until);
  assert.equal((await adb()).kind,"job");
  // the hour is over: a queued phone task never reaches the device, the computer goes on
  sqlite.prepare("UPDATE stage1b_linux_grant_epochs SET phone_until=?").run(Date.now()-1);
  assert.equal(await q.claim(A,digest),null);
  assert.equal((await adb()).kind==="job",false);
  s=await shift();assert.deepEqual([s.phone,s.phone_until,s.until],[false,null,opened.until]);
  assert.equal((await shell()).kind,"job");
  // until the end of the access, also after it is extended; then taken away by the owner
  assert.equal((await phone("end")).j.phone_until,opened.until);
  const longer=(await send("/app/v1/devices/"+A+"/extend",{minutes:600})).j.until;
  assert.equal((await shift()).phone_until,longer);
  assert.equal((await phone(0)).j.phone_until,null);
  assert.equal((await adb()).kind==="job",false);
  const log=sqlite.prepare("SELECT summary FROM stage1b_linux_journal WHERE op='owner_phone' ORDER BY rowid").all().map(x=>x.summary);
  assert.match(log[0],/^\{phone_until\} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC$/);assert.equal(log.at(-2),"{phone_on}");assert.equal(log.at(-1),"{phone_off}");
});

test("C413: an access opened with the phone can lose it, a longer phone time ends with the access",async t=>{
  const {send,adb,shift,phone}=await setup(t);
  const {until}=(await send("/app/v1/devices/"+A+"/shift",{minutes:30,phone:true})).j;
  assert.equal((await shift()).phone_until,until);
  assert.equal((await phone(240)).j.phone_until,until);
  assert.equal((await phone(0)).status,200);
  assert.deepEqual([(await shift()).phone,(await adb()).kind==="job"],[false,false]);
});

test("C413: only the owner, only a full access, never after STOP",async t=>{
  const {send,shift,phone}=await setup(t),path="/app/v1/devices/"+A+"/phone";
  await send("/app/v1/devices/"+A+"/shift",{minutes:60});
  assert.equal((await send(path,{minutes:60},ai)).status,401);
  assert.equal((await send(path,{minutes:60},"b".repeat(43))).status,401);
  assert.equal((await send("/app/v1/devices/55555555-5555-4555-8555-555555555555/phone",{minutes:60})).status,404);
  await send("/app/v1/stop",{});
  assert.equal((await phone(60)).status,409);
  await send("/app/v1/stop",null,app,"DELETE");
  assert.equal((await phone(60)).status,409,"a closed access does not come back");
  await new Promise(r=>setTimeout(r,5));
  assert.equal((await send("/app/v1/devices/"+A+"/shift",{minutes:1440,readonly:true})).status,200);
  assert.equal((await phone(60)).status,409);
  assert.equal((await shift()).phone,false);
});

test("C413: an AI request for the phone is honest when an access is already open",async t=>{
  const {send,shift}=await setup(t);
  const {until}=(await send("/app/v1/devices/"+A+"/shift",{minutes:480})).j;
  const ask=phone=>send("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_request_access",arguments:{device_id:A,hours:1,phone}}},ai);
  const allow=async()=>{const s=(await send("/app/v1/state")).j;return (await send("/app/v1/requests/"+s.requests[0].id,{decision:"allow"})).j};
  // The computer is open already: no request appears for the owner, the AI goes on.
  assert.match((await ask(false)).j.result.content[0].text,/open already/);assert.deepEqual((await send("/app/v1/state")).j.requests,[]);
  assert.equal((await shift()).phone,false);
  await ask(true);
  const r=await allow();assert.equal(r.already,true);
  const s=await shift();assert.equal(s.phone,true);assert.equal(s.until,until);assert.ok(Math.abs(s.phone_until-Date.now()-3600000)<3000);
  const status=JSON.parse((await send("/mcp",{jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"idc_get_access_status",arguments:{device_id:A}}},ai)).j.result.content[0].text);
  assert.equal(status.scope,"terminal-session-android");assert.ok(status.device_operations.includes("idc_adb_shell"));
});

test("C413: the migration keeps open accesses and the words exist in every language",()=>{
  const db=new DatabaseSync(":memory:"),at=MIGRATIONS.indexOf("0040_phone_window.sql");
  assert.ok(at>0);
  const run=f=>db.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8"));
  MIGRATIONS.slice(0,at).forEach(run);
  const cols="SELECT device,owner,generation,digest,expires,deadline,scope,command_hash,command_job_id FROM stage1b_linux_authorized_devices_v3 ORDER BY device";
  const now=Date.now(),ins=db.prepare("INSERT INTO stage1b_linux_grant_epochs(device,owner,generation,granted,expires,scope) VALUES(?,?,1,?,?,?)");
  const dev=db.prepare("INSERT INTO stage1b_device_credentials(device,owner,generation,digest) VALUES(?,'o',1,?)");
  dev.run("d1","1".repeat(64));dev.run("d2","2".repeat(64));
  ins.run("d1","o",now-1000,now+60000,"terminal-session");ins.run("d2","o",now-1000,now+60000,"terminal-session-android");
  const before=db.prepare(cols).all();assert.equal(before.length,2);const rows=db.prepare("SELECT * FROM stage1b_linux_grant_epochs").all();
  run(MIGRATIONS[at]);
  assert.deepEqual(db.prepare(cols).all(),before);
  assert.deepEqual(db.prepare("SELECT * FROM stage1b_linux_grant_epochs").all().map(({phone_until,computer_off,...r})=>(assert.deepEqual([phone_until,computer_off],[null,0]),{...r})),rows.map(r=>({...r})));
  for(const [l,w] of Object.entries(JOURNAL_WORDS))for(const k of ["phone_on","phone_off","phone_until"])assert.ok(w[k],l+" "+k);
});

test("C414: only the phone: ADB works, the computer stays closed",async t=>{
  const {send,adb,shell,shift,phone,q,owner,digest,sqlite}=await setup(t),path="/app/v1/devices/"+A+"/shift";
  assert.equal((await send("/app/v1/state")).j.phone_only,true);
  for(const bad of [{phone_only:"1"},{phone_only:true,readonly:true},{phone_only:true,phone:false}])assert.equal((await send(path,{minutes:60,...bad})).status,400);
  const opened=await send(path,{minutes:60,phone_only:true});
  assert.deepEqual([opened.status,opened.j.scope],[200,"phone-session"]);
  const s=await shift();
  assert.deepEqual([s.phone,s.phone_only,s.readonly,s.phone_until,s.until],[true,true,false,opened.j.until,opened.j.until]);
  assert.notEqual((await shell()).kind,"job");
  const put=(op,args)=>q.enqueue(owner,A,crypto.randomUUID(),op,args);
  for(const [op,args] of [["rdc_read_lines",{path:"a.txt"}],["rdc_write_file",{path:"a.txt",content:"x",create_dirs:false}],["rdc_screen_screenshot",{}],["rdc_system_health",{}],["rdc_batch",{commands:["true"]}],
    ["rdc_process_input",{session_id:"s-"+"0".repeat(32),text:"x"}],["rdc_adb_push",{serial:"p",local:"a",remote:"/sdcard/a"}],["rdc_adb_pull",{serial:"p",local:"a",remote:"/sdcard/a"}],["rdc_adb_record",{serial:"p",local:"a.mp4",seconds:5}]])
    assert.notEqual((await put(op,args)).kind,"job",op);
  assert.equal((await adb()).kind,"job");
  const job=await q.claim(A,digest);assert.equal(job.op,"rdc_adb_devices");assert.equal(await q.start(A,digest,job.id,job.lease),true);
  assert.equal((await put("rdc_adb_shell",{serial:"p",command:"true",background:true})).kind,"job");
  const status=JSON.parse((await send("/mcp",{jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"idc_get_access_status",arguments:{device_id:A}}},ai)).j.result.content[0].text);
  assert.equal(status.scope,"phone-session");assert.equal(status.device_operations.includes("idc_run"),false);assert.ok(status.device_operations.includes("idc_adb_shell"));
  // the computer cannot be let in through the phone window, the time can be extended, closing works
  assert.equal((await phone(60)).status,409);assert.equal((await phone(0)).status,409);
  assert.equal((await send("/app/v1/devices/"+A+"/extend",{minutes:120})).status,200);
  assert.equal((await shift()).phone_only,true);assert.notEqual((await shell()).kind,"job");
  assert.equal((await send(path,null,app,"DELETE")).status,200);
  assert.equal(await shift(),null);assert.notEqual((await adb()).kind,"job");
  assert.equal(sqlite.prepare("SELECT count(*) n FROM stage1b_linux_grant_epochs WHERE computer_off=1").get().n,1);
});

test("C414: a wanted computer replaces an access to the phone alone and the phone keeps its time",async t=>{
  const {send,shift,shell,adb}=await setup(t);
  const only=(await send("/app/v1/devices/"+A+"/shift",{minutes:30,phone_only:true})).j;
  await send("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_request_access",arguments:{device_id:A,hours:1}}},ai);
  assert.notEqual((await shell()).kind,"job");
  const st=(await send("/app/v1/state")).j;
  const r=await send("/app/v1/requests/"+st.requests[0].id,{decision:"allow"});
  assert.deepEqual([r.status,r.j.scope],[200,"terminal-session"]);
  const s=await shift();
  assert.deepEqual([s.phone_only,s.phone,s.until],[false,true,r.j.until]);
  assert.ok(s.phone_until<=only.until&&only.until-s.phone_until<62000);
  assert.deepEqual([(await shell()).kind,(await adb()).kind],["job","job"]);
});

test("C414: the list of phone operations never reaches the computer",()=>{
  for(const op of PHONE_OPS)assert.ok(ADB_OPS.includes(op)||["rdc_process_output","rdc_kill"].includes(op),op);
  for(const op of ["rdc_run","rdc_adb_push","rdc_adb_pull","rdc_adb_record",...SESSION_OPS.filter(o=>!["rdc_process_output","rdc_kill"].includes(o))])assert.equal(PHONE_OPS.includes(op),false,op);
});
