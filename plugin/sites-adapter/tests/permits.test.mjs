import test from "node:test";
import assert from "node:assert/strict";
import {readdirSync,readFileSync,mkdtempSync,rmSync,statSync,writeFileSync,mkdirSync} from "node:fs";
import {DatabaseSync} from "node:sqlite";
import entry,{sha256} from "../server/entry.js";
import {openDatabase} from "../server/node.mjs";
import {MIGRATIONS} from "../server/migrations.js";
import {DeviceRegistry,DeviceQueue,deviceDigest} from "../worker/device-scope.js";
import {classify,deviceDenial} from "../server/safety.js";
import {openStore} from "../../../scripts/owner-idp-store.mjs";
import {DevicePairing} from "../worker/device-pairing.js";
import {execFileSync} from "node:child_process";
import {dirname,resolve} from "node:path";
import {runInNewContext} from "node:vm";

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
  const phone=(minutes,more={})=>send("/app/v1/devices/"+A+"/phone",{minutes,...more});
  return {sqlite,db,env,owner,digest,send,phone};
}
const base="/app/v1/devices/"+A+"/",dev={device_id:A,token},key="a".repeat(16);
const permit=until=>({until,key,issued:Date.now(),scope:"terminal-session",phone_until:0,limits:"0000",sig:btoa("0D\x02 "+"a".repeat(32)+"\x02 "+"b".repeat(32))});
const report=send=>send("/device-agent/owner-key",{...dev,pinned:[key]});
test("offers and pin reports belong to a registered device",async t=>{
 const {send}=await setup(t);
 assert.equal((await send("/app/v1/state")).j.devices[0].owner_keys,null);
 const pair=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
 const offer={name:"Phone",spki:Buffer.from(await crypto.subtle.exportKey("spki",pair.publicKey)).toString("base64")};
 assert.equal((await send(base+"owner-key",offer,app,"PUT")).status,200);
 assert.deepEqual((await report(send)).j,{offer});
 assert.deepEqual((await send("/app/v1/state")).j.devices[0].owner_keys,[key]);
});
test("signed opening, extension, phone and limits",async t=>{
 const {send,phone}=await setup(t);await report(send);
 const until=Date.now()+600000,p=permit(until);
 assert.equal((await send(base+"shift",{minutes:10})).j.error,"permit_required");
 assert.equal((await send(base+"shift",{minutes:10,until,permit:{...p,until:until+1}})).status,400);
 assert.equal((await send(base+"shift",{minutes:10,until,permit:p})).j.until,until);
 assert.deepEqual((await send("/device-agent/grant",dev)).j.permit,p);
 assert.equal((await phone(5)).status,409);
 assert.equal((await send(base+"extend",{minutes:20})).status,409);
 const end=until+600000;
 assert.equal((await send(base+"extend",{minutes:20,until:end,permit:permit(end)})).j.until,end);
 const rules=readonly=>send(base+"rules",{readonly,deny:[],folders:[]},app,"PUT");
 assert.equal((await rules(true)).status,200);assert.equal((await rules(false)).status,409);
 assert.equal((await send(base+"shift",null,app,"DELETE")).status,200);
});
test("device reports are bounded and acknowledged once",async t=>{
 const {send}=await setup(t),x={...dev,epoch:123,ended:124,changes:[{kind:"file",path:"a",change:"new"}]};
 assert.equal((await send("/device-agent/leftovers",{...x,token:"0".repeat(64)})).status,401);
 assert.equal((await send("/device-agent/leftovers",{...x,changes:Array(51).fill(x.changes[0])})).status,400);
 const detail={...x,epoch:777,changes:[{kind:"task",path:"\\\\t",change:"added",detail:"cmd.exe /c secret-word"}]};
 assert.equal((await send("/device-agent/leftovers",{...detail,changes:[{...detail.changes[0],detail:"x".repeat(401)}]})).status,400);
 assert.equal((await send("/device-agent/leftovers",detail)).status,204);
 assert.deepEqual((await send("/app/v1/state")).j.leftovers[0].changes,detail.changes);
 const second={...detail,ended:detail.ended+5,changes:[{kind:"ssh",path:"b",change:"added"}]};
 for(let i=0;i<2;i++)assert.equal((await send("/device-agent/leftovers",second)).status,204);
 assert.deepEqual((await send("/app/v1/state")).j.leftovers[0].changes,[...detail.changes,...second.changes]);
 await send("/app/v1/leftovers/seen",{device_id:A,epoch:777});
 assert.equal((await send("/app/v1/journal?device="+A+"&epoch=777")).j.entries.length,0);
 const put=()=>send("/device-agent/leftovers",x);
 assert.equal((await put()).status,204);
 assert.deepEqual((await send("/app/v1/state")).j.leftovers[0].changes,x.changes);
 await send("/app/v1/leftovers/seen",{device_id:A,epoch:123});await put();
 assert.deepEqual((await send("/app/v1/state")).j.leftovers,[]);
});
test("read-only screen requires explicit consent",async t=>{
 const {send}=await setup(t);await send(base+"shift",{minutes:5});
 const r={readonly:true,deny:[],folders:[]};
 assert.ok(deviceDenial("idc_clipboard_get",{},r));
 await send(base+"rules",{...r,readonly_screen:true},app,"PUT");
 assert.equal((await send("/device-agent/grant",dev)).j.readonly_screen,true);
});
test("build, resume and opt-in script confirmations",()=>{
 assert.deepEqual(classify("idc_android_build",{}),["build"]);
 assert.deepEqual(classify("idc_agent_start",{resume:true}),["agent"]);
 const a={path:"test.sh",content:"rm example"};
 assert.deepEqual(classify("idc_write_file",a),[]);
 assert.deepEqual(classify("idc_write_file",a,{off:[]}),["script"]);
});
test("encrypted queue retains exact retries and bounds delivery",async t=>{
 const {db,sqlite,owner,digest,send}=await setup(t);await send(base+"shift",{minutes:10});
 const q=new DeviceQueue(db,Date.now,undefined,"linux-read",null,null,btoa("K".repeat(32)));
 const idem=crypto.randomUUID(),submit=()=>q.enqueue(owner,A,idem,"rdc_run",{command:"true"});
 const {row}=await submit();assert.equal((await submit()).row.id,row.id);
 const j=await q.claim(A,digest);assert.equal(j.args.command,"true");
 await q.start(A,digest,j.id,j.lease);
 for(let i=0;i<2;i++)assert.ok(await q.finish(A,digest,j.id,j.lease,{output:"test"}));
 assert.equal(JSON.parse((await q.get(owner,j.id)).outcome).output,"test");
 const raw=sqlite.prepare("select * from stage1b_linux_jobs").get();
 for(const k of ["request_args","outcome"])assert.match(raw[k],/^v1\./);
 await q.delivered(j.id);q.clock=()=>Date.now()+61000;await q.sweep();
 assert.equal(sqlite.prepare("select count(*) n from stage1b_linux_jobs").get().n,0);
});
test("IdP persists private data across restarts and upgrades plain rows",async t=>{
 const dir=mkdtempSync("tests/.oidc-"),path=dir+"/db";t.after(()=>rmSync(dir,{recursive:true}));
 let s=openStore(path);s.db.exec(`insert into oidc(model,id,payload) values('Session','1','{"uid":"u"}')`);s.close();
 s=openStore(path);t.after(()=>s.close());const a=new s.Adapter("Session");await a.upsert("2",{uid:"v"});
 assert.equal((await a.find("1")).uid,"u");assert.equal((await a.findByUid("v")).uid,"v");
 for(const r of s.db.prepare("select payload from oidc").all())assert.match(r.payload,/^v1\./);
 assert.equal(statSync(path+".key").mode&511,384);
});
test("pairing reserve and owner window",async t=>{
 const {db,send}=await setup(t),p=new DevicePairing(db);
 const add=(i,src,hash)=>p.limitedRequest(crypto.randomUUID(),i.toString(16).padStart(64,"0"),(i+50).toString(16).padStart(64,"0"),src,hash);
 for(let i=0;i<8;i++)assert.ok(await add(i,"s"+i));
 for(let i=8;i<12;i++)assert.ok(await add(i,"s"+i));
 assert.equal(await add(12,"s12"),null);
 const hash="f".repeat(64);
 assert.equal((await send("/app/v1/pairing/window",{short_code_hash:hash})).status,200);
 assert.ok(await add(13,"s1",hash));
});
test("app token expiry rolls only for new tokens",async t=>{
 const {send,sqlite}=await setup(t),expiry=()=>sqlite.prepare("select expires from idc_owner_apps").get().expires;
 const before=expiry();await send("/app/v1/state");assert.equal(expiry(),before);
 sqlite.exec("update idc_owner_apps set rolling=1");await send("/app/v1/state");assert.ok(expiry()>Date.now()+89*86400000);
});
test("installer provisions a persistent key in both modes",()=>{
 const script=readFileSync("../../scripts/idc-server.sh","utf8");
 assert.ok(script.includes("secret put IDC_DATA_KEY"));assert.ok(/env.*IDC_DATA_KEY/.test(script));
});
test("web approval respects the device key report",async t=>{
 const {env,sqlite,send}=await setup(t),cookie="idc_session="+app;
 sqlite.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'web','browser','owner',?,0)").run(await sha256(app),Date.now()+60000);
 const web=(path,body)=>entry.fetch(new Request(O+path,{method:body?"POST":"GET",headers:{cookie,"Content-Type":"application/x-www-form-urlencoded"},body}),env);
 const html=await (await web("/owner")).text(),csrf=html.match(/action="\/owner\/approve".*?name="csrf" value="([^"]+)"/)[1];
 await report(send);
 const res=await web("/owner/approve",new URLSearchParams({csrf,device:A,confirm:"yes",hours:1}));
 assert.equal(res.status,409);assert.equal((await res.json()).error,"permit_required");
});
test("opening checks current STOP and request decision at write time",async t=>{
 for(const stop of [true,false]){
 const {env,sqlite,send,db}=await setup(t),id="r".repeat(43);
 sqlite.prepare("insert into idc_access_requests values(?,'owner',?,1,0,'AI',0,?,'pending')").run(id,A,Date.now()+60000);
 env.DB={prepare(sql){
 if(sql.includes("INSERT OR IGNORE INTO stage1b_linux_grant_epochs"))sqlite.exec(stop?"insert or replace into idc_owner_safety(owner,stopped,updated) values('owner',1,0)":"update idc_access_requests set state='denied'");
 return db.prepare(sql)}};
 assert.equal((await send("/app/v1/requests/"+id,{decision:"allow"})).status,409);
 assert.equal(sqlite.prepare("select count(*) n from stage1b_linux_grant_epochs").get().n,0);
 }
});
test("migration preserves existing confirmations and blobs",()=>{
 const db=new DatabaseSync(":memory:");
 const run=f=>{
  const sql=readFileSync("drizzle/"+f,"utf8");
  if(f.startsWith("0042"))for(const statement of sql.split("--> statement-breakpoint"))db.exec(statement);
  else db.exec(sql);
 };
 for(const f of MIGRATIONS)if(!f.startsWith("0042"))run(f);
 db.prepare("insert into idc_confirmations(id,owner,tool,detail,categories,args_hash,created,expires) values(?,'owner','x','old','[]',?,0,1)").run(app,token);
 db.exec("insert into stage1b_linux_blobs values('job',0,'abcd')");run("0042_permits.sql");
 assert.equal(db.prepare("select detail from idc_confirmations").get().detail,"old");
 assert.equal(db.prepare("select data from stage1b_linux_blobs").get().data,"abcd");db.close();
});
test("installer keeps its local key and provisions the worker once",t=>{
 const dir=resolve(mkdtempSync("tests/.server-"));t.after(()=>rmSync(dir,{recursive:true}));
 const bin=dir+"/.cache/idc-tools/node_modules/.bin";
 mkdirSync(bin,{recursive:true});mkdirSync(bin+"/../wrangler");
 writeFileSync(bin+"/../wrangler/package.json",'{"version":"4.173.1"}');
 const fake=(file,body)=>writeFileSync(bin+"/"+file,"#!/bin/sh\n"+body,{mode:0o700});
 fake("systemctl","exit 0");fake("npm","exit 1");fake("id","echo 1000");
 fake("wrangler",`case "$1 $2" in
 "d1 create") echo 12345678-aaaa-bbbb-cccc-123456789abc;;
 "deploy ") echo https://test.workers.dev;;
 "secret put") if [ "$3" = IDC_DATA_KEY ]; then wc -c >> "$HOME/count"; else cat >/dev/null; fi;;
 esac`);
 const run=mode=>execFileSync("/bin/sh",["../../scripts/idc-server.sh",mode],{env:{HOME:dir,PATH:bin+":"+dirname(process.execPath)+":/usr/bin:/bin"},stdio:["ignore","pipe","pipe"]}).toString();
 const config=dir+"/.config/kassentra-idc-server/config.json";
 let prior;
 for(let i=0;i<2;i++){
   const output=run("local"),secret=JSON.parse(readFileSync(config)).env.IDC_DATA_KEY;
   assert.ok(secret&&Buffer.from(secret,"base64").length===32&&!output.includes(secret));
   assert.ok(!prior||prior===secret);prior=secret;assert.equal(statSync(config).mode&511,384);
   run("cloudflare");
 }
 assert.equal(readFileSync(dir+"/count","utf8").trim(),"44");
});
test("signed phone window and rules follow the same epoch",async t=>{
 const {send,phone}=await setup(t);await report(send);
 const until=Date.now()+3600000,first=permit(until);
 await send(base+"shift",{minutes:60,until,permit:first});
 const end=Date.now()+600000,p={...first,phone_until:end,scope:"terminal-session-android"};
 assert.equal((await phone(10,{until:end,permit:p})).j.phone_until,end);
 assert.deepEqual((await send("/device-agent/grant",dev)).j.permit,p);
 assert.equal((await phone(0)).status,200);
 const put=b=>send(base+"rules",{readonly:false,deny:[],folders:[],files_home:true,...b},app,"PUT");
 assert.equal((await put({})).status,409);
 const next={...first,limits:"0010"};
 assert.equal((await put({permit:next})).status,200);
 assert.deepEqual((await send("/device-agent/grant",dev)).j.permit,next);
});
test("owner decisions store exact deadlines and reject unsigned extensions",async t=>{
 const {send,sqlite,db,owner}=await setup(t);await report(send);
 const rid="r".repeat(43),until=Date.now()+3600000;
 sqlite.prepare("insert into idc_access_requests values(?,'owner',?,1,0,'AI',0,?,'pending')").run(rid,A,Date.now()+60000);
 const approve=(path,p)=>send("/app/v1/"+path+"/"+rid,{decision:"allow",...p});
 assert.equal((await approve("requests")).status,409);
 assert.equal((await approve("requests",{until,permit:permit(until)})).j.until,until);
 const {ask}=await import("../server/extensions.js");
 await ask(db,"owner",owner,"test",rid,{device_id:A,minutes:120,reason:"test"});
 assert.equal((await approve("extensions")).status,409);
 const end=until+3600000;
 assert.equal((await approve("extensions",{until:end,permit:permit(end)})).j.until,end);
 assert.deepEqual((await send("/device-agent/grant",dev)).j.shift_id,until);
});
test("encrypted image chunks fit at the protocol limit and bind to their row",async t=>{
 const {send,sqlite,db,owner,digest}=await setup(t);await send(base+"shift",{minutes:5});
 const q=new DeviceQueue(db,Date.now,undefined,"linux-read",null,null,btoa("K".repeat(32)));
 await q.enqueue(owner,A,crypto.randomUUID(),"rdc_screen_screenshot",{});
 const j=await q.claim(A,digest);await q.start(A,digest,j.id,j.lease);
 const data="A".repeat(49152);
 assert.ok(await q.blob(A,digest,j.id,j.lease,0,data));
 assert.ok((await q.blobData(j.id))[0].data===data);
 assert.ok(sqlite.prepare("select data from stage1b_linux_blobs").get().data.startsWith("v1."));
 sqlite.exec("update stage1b_linux_blobs set seq=1");await assert.rejects(q.blobData(j.id));
});
test("full pairing table keeps the newest owner-window request",async t=>{
 const {sqlite,send}=await setup(t),hash="e".repeat(64);
 for(let i=0;i<16;i++)sqlite.prepare("insert into stage1b_device_pairing(device,credential_digest,code_digest,expires,source) values(?,?,?,?,?)")
   .run("d"+i,"k"+i,"c"+i,Date.now()+60000+i,i<2?"a":"b");
 await send("/app/v1/pairing/window",{short_code_hash:hash});
 const b={device_id:crypto.randomUUID(),credential_digest:"f".repeat(64),code_digest:"a".repeat(64),short_code_hash:hash};
 assert.equal((await send("/device-pair/request",b)).status,202);
 assert.equal(sqlite.prepare("select count(*) n from stage1b_device_pairing").get().n,16);
 assert.equal(sqlite.prepare("select device from stage1b_device_pairing where device='d2'").get(),undefined);
});
test("a new stop takes priority over an explicit app opening",async t=>{
 const {env,sqlite,send,db}=await setup(t);
 await send("/app/v1/stop",{});
 env.DB={prepare(sql){
 if(sql.includes("INSERT OR IGNORE INTO stage1b_linux_grant_epochs"))sqlite.exec("update idc_owner_safety set stopped=1,updated=updated+1");
 return db.prepare(sql)}};
 assert.equal((await send(base+"shift",{minutes:10})).status,409);
 assert.equal((await send("/app/v1/state")).j.stopped,true);
});
test("an explicit app opening resumes after an earlier stop",async t=>{
 const {send}=await setup(t);await send("/app/v1/stop",{});
 assert.equal((await send(base+"shift",{minutes:10})).status,200);
 assert.equal((await send("/app/v1/state")).j.stopped,false);
});
test("app state exposes a boolean screen preference by default",async t=>{
 const {send}=await setup(t);assert.equal((await send("/app/v1/state")).j.devices[0].rules.readonly_screen,false);
});
test("plain confirmation details keep their literal prefix",async t=>{
 const {send,sqlite,env}=await setup(t);env.IDC_DATA_KEY=btoa("k".repeat(32));
 sqlite.prepare("insert into idc_confirmations(id,owner,tool,detail,categories,args_hash,created,expires) values(?,'owner','x','v1.old','[]',?,0,?)").run(app,token,Date.now()+60000);
 assert.equal((await send("/app/v1/state")).j.confirmations[0].detail,"v1.old");
});
test("encrypted confirmations are readable by the app",async t=>{
 const {send,sqlite,env}=await setup(t);env.IDC_DATA_KEY=btoa("k".repeat(32));
 await send(base+"shift",{minutes:10});
 const held=send("/mcp",{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_run",arguments:{device_id:A,command:"rm example"}}},ai);
 let row;
 for(let i=0;i<40&&!row;i++){
  await new Promise(resolve=>setTimeout(resolve,25));
  row=sqlite.prepare("select id,detail from idc_confirmations").get();
 }
 const c=(await send("/app/v1/state")).j.confirmations[0];
 await send("/app/v1/confirmations/"+row.id,{decision:"deny"});await held;
 assert.equal(c.detail,"rm example");assert.match(row.detail,/^v1\./);
});
test("malformed script fields do not cause a classifier exception",()=>{
 assert.deepEqual(classify("idc_edit_lines",{path:"x",new_text:42},{off:[]}),[]);
});
test("a signed timed phone access ends at the supplied time",async t=>{
 const {send}=await setup(t);await report(send);
 const until=Date.now()+3600000,phone_until=until-600000;
 const p={...permit(until),scope:"terminal-session-android",phone_until};
 await send(base+"shift",{minutes:60,until,phone:true,permit:p});
 assert.equal((await send("/app/v1/state")).j.devices[0].shift.phone_until,phone_until);
});
test("signed phone access can use the access deadline and its own signed end",async t=>{
 const {send,phone}=await setup(t);await report(send);
 const until=Date.now()+3600000,phone_until=until-3000000;
 await send(base+"shift",{minutes:60,until,permit:permit(until)});
 const p={...permit(until),scope:"terminal-session-android",phone_until};
 assert.equal((await phone(10,{until,permit:p})).j.phone_until,phone_until);
});
test("card handles host requests and keeps the final decision visible",async t=>{
 const {send}=await setup(t);
 const {j}=await send("/mcp",{jsonrpc:"2.0",id:1,method:"resources/read",params:{uri:"ui://kassentra/access.html"}},ai);
 const page=j.result.contents[0],events=[],listeners={},nodes={};
 const parent={postMessage:m=>events.push(m)},document={body:{scrollHeight:30},getElementById:id=>nodes[id]??={}};
 runInNewContext(page.text.match(/<script>([\s\S]+?)<\/script>/)[1],{parent,document,window:{},addEventListener:(k,f)=>listeners[k]=f});
 const post=data=>listeners.message({source:parent,data:{jsonrpc:"2.0",...data}});
 const show=structuredContent=>post({method:"ui/notifications/tool-result",params:{structuredContent}});
 show({approval_url:O});
 assert.deepEqual(events.map(m=>m.method),["ui/initialize"]);
 post({id:0,method:"ping"});assert.equal(events.pop().id,0);
 post({id:"x",method:"unknown"});assert.equal(events.pop().error.code,-32601);
 post({id:1,result:{}});post({id:1,result:{}});
 assert.deepEqual(events.map(m=>m.method),["ui/initialize","ui/notifications/initialized","ui/notifications/size-changed"]);
 show({approved:false});show({approval_url:O});assert.ok(nodes.b.hidden&&nodes.a.hidden);
 post({id:4,method:"ui/resource-teardown"});assert.equal(events.pop().id,4);
});
test("an unsuccessful opening preserves the previous stop",async t=>{
 const {send}=await setup(t);
 const until=Date.now()+600000;
 await send(base+"shift",{minutes:10,until});
 await send("/app/v1/stop",{});
 assert.equal((await send(base+"shift",{minutes:10,until})).status,409);
 assert.equal((await send("/app/v1/state")).j.stopped,true);
});
test("a malformed signature envelope is rejected",async t=>{
 const {send}=await setup(t);await report(send);
 const until=Date.now()+600000;
 assert.equal((await send(base+"shift",{minutes:10,until,permit:{...permit(until),sig:btoa("x".repeat(72))}})).status,400);
});
test("old and new app tokens respect their absolute end",async t=>{
 const {send,sqlite}=await setup(t),day=86400000,created=Date.now()-360*day;
 sqlite.prepare("update idc_owner_apps set rolling=1,created=?").run(created);
 await send("/app/v1/state");
 assert.equal(sqlite.prepare("select expires from idc_owner_apps").get().expires,created+365*day);
 sqlite.exec("update idc_owner_apps set expires=1");
 assert.equal((await send("/app/v1/state")).status,401);
});
test("the app, MCP and device paths share encrypted storage",async t=>{
 const {send,env,sqlite}=await setup(t);env.IDC_DATA_KEY=btoa("k".repeat(32));
 const until=(await send(base+"shift",{minutes:10})).j.until;
 const call=send("/mcp",{jsonrpc:"2.0",id:4,method:"tools/call",params:{name:"idc_run",arguments:{device_id:A,command:"echo example"}}},ai);
 const device={...dev,grant_until:until};
 let job;
 for(let i=0;i<30&&!job;i++){
  await new Promise(resolve=>setTimeout(resolve,25));
  job=(await send("/device-agent/poll",device)).j.job;
 }
 assert.equal(job.args.command,"echo example");
 const result=b=>send("/device-agent/result",{...device,id:job.id,lease:job.lease,...b});
 assert.ok((await result({start:true})).j.execute);
 const outcome={exit_code:0,output:"example",stderr:"",truncated:false};
 assert.ok((await result({outcome})).j.accepted);
 assert.match((await call).j.result.content[0].text,/example/);
 const row=sqlite.prepare("select * from stage1b_linux_jobs").get();
 assert.match(row.request_args,/^v1\./);assert.match(row.outcome,/^v1\./);
 assert.ok(row.purge<=Date.now()+60000);
});

test("an AI asks for a computer that is open already",async t=>{
 const {sqlite,send}=await setup(t);await report(send);
 const until=Date.now()+7200000;
 assert.equal((await send(base+"shift",{minutes:120,until,permit:permit(until)})).status,200);
 const ask=(id,android)=>sqlite.prepare("INSERT INTO idc_access_requests(id,owner,client_name,device,hours,android,created,expires) VALUES(?,'owner','Claude',?,8,?,?,?)").run(id,A,android,Date.now(),Date.now()+600000);
 // No phone: nothing is opened, so nothing has to be signed.
 ask("r".repeat(43),0);
 const plain=await send("/app/v1/requests/"+"r".repeat(43),{decision:"allow",phone:false});
 assert.equal(plain.status,200);assert.equal(plain.j.already,true);assert.equal(plain.j.until,until);
 // With the phone: a permit with the present end; eight hours end with the access.
 ask("s".repeat(43),1);
 assert.equal((await send("/app/v1/requests/"+"s".repeat(43),{decision:"allow",phone:true})).status,409);
 const p={...permit(until),scope:"terminal-session-android",phone_until:until};
 const with_=await send("/app/v1/requests/"+"s".repeat(43),{decision:"allow",phone:true,until,permit:p});
 assert.equal(with_.status,200,JSON.stringify(with_.j));
 assert.deepEqual((await send("/device-agent/grant",dev)).j.permit,p);
});
test("the phone for longer than the access, and an extension after its time",async t=>{
 const {sqlite,send,phone}=await setup(t);await report(send);
 const until=Date.now()+1200000;
 assert.equal((await send(base+"shift",{minutes:20,until,permit:permit(until)})).status,200);
 const p={...permit(until),scope:"terminal-session-android",phone_until:until};
 const r=await phone(60,{shift_id:until,until,permit:p});
 assert.equal(r.status,200,JSON.stringify(r.j));
 sqlite.prepare("UPDATE stage1b_linux_grant_epochs SET phone_until=?").run(Date.now()-1000);
 const end=Date.now()+3600000;
 const e=await send(base+"extend",{minutes:60,shift_id:until,until:end,permit:permit(end)});
 assert.equal(e.status,200,JSON.stringify(e.j));
});

test("no query has more parts than Cloudflare D1 takes",()=>{
 // D1: SQLITE_LIMIT_COMPOUND_SELECT is five. SQLite on a computer takes 500, so only this test notices.
 for(const dir of ["server","worker","qa","drizzle"])for(const file of readdirSync(dir).filter(f=>/\.(js|mjs|sql)$/.test(f))){
  const text=readFileSync(dir+"/"+file,"utf8"),parts=file.endsWith(".sql")?text.split(";"):text.split(/prepare\(/);
  for(const q of parts)assert.ok((q.split(/\.bind\(/)[0].match(/\b(UNION|EXCEPT|INTERSECT)\b/g)||[]).length<=4,dir+"/"+file+": "+q.slice(0,80));
 }
});
test("the state changes when a report comes and when it is seen",async t=>{
 const {send}=await setup(t),h=async()=>(await send("/app/v1/state")).j.pending_hash,a=await h();
 await send("/device-agent/leftovers",{...dev,epoch:55,ended:56,changes:[{kind:"ssh",path:"a",change:"added"}]});
 assert.notEqual(await h(),a);
 await send("/app/v1/leftovers/seen",{device_id:A,epoch:55});assert.equal(await h(),a);
});
