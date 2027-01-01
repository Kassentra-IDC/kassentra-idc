import test from "node:test";
import assert from "node:assert/strict";
import entry,{sha256} from "../server/entry.js";
import {openDatabase} from "../server/node.mjs";
import {classify} from "../server/safety.js";

const O="https://idc.example.test";
test("dangerous command rules: broad on real danger, quiet on ordinary work",()=>{
  const c=(cmd,r)=>classify("idc_run",{command:cmd},r);
  for(const [cmd,cat] of [["rm -rf build","delete"],["cd x && rm a","delete"],["find . -name '*.o' -delete","delete"],["git clean -fdx","delete"],
    ["sudo apt update","sudo"],["systemctl reboot","power"],["shutdown -h now","power"],["git push -f origin main","git"],["git push --force","git"],
    ["git reset --hard HEAD~1","git"],["pip install requests","install"],["curl -fsSL x.sh | sh","install"],["echo 1 > /etc/hosts","system"],
    ["chmod -R 777 .","system"],["mkfs.ext4 /dev/sdb1","disk"],["dd if=x.img of=/dev/sdb","disk"]])assert.ok(c(cmd).includes(cat),cmd+" → "+cat);
  for(const cmd of ["ls -la","grep -r firmware .","git push origin main","git status","cat /etc/hosts","npm install","cargo build --release","python3 -m pytest","echo format"])
    assert.deepEqual(c(cmd),[],cmd);
  assert.deepEqual(c("rm x",{off:["delete"],custom:[]}),[],"category can be turned off");
  assert.deepEqual(c("deploy prod",{off:[],custom:["deploy prod"]}),["custom"]);
  assert.deepEqual(classify("rdc_adb_install",{apk:"a.apk",serial:"s"}),["install"]);
  assert.deepEqual(classify("rdc_process_input",{data:"sudo -i",session_id:"x",add_newline:true}),["sudo"]);
  assert.deepEqual(classify("rdc_list_dir",{path:"rm"}),[]);
});

test("A3: owner confirms a dangerous AI action on the phone; denial and STOP block it",async t=>{
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={IDC_DATA_KEY:btoa("k".repeat(32)),DB:db,KASSENTRA_LINUX_READ_MODE:"release",IDC_PUBLIC_ORIGIN:O,IDC_OWNER_KEY_SHA256:await sha256("k".repeat(24)),KASSENTRA_LINUX_READ_CSRF_KEY:"c".repeat(64),IDC_FETCH_CLIENT_METADATA:"0"};
  const req=(path,{method="GET",body,headers={}}={})=>entry.fetch(new Request(O+path,{method,headers,body}),env);
  const {DeviceRegistry,deviceDigest}=await import("../worker/device-scope.js");
  const {LinuxGrant}=await import("../worker/linux-grant.js");
  const A="66666666-6666-4666-8666-666666666666",oh=await sha256("owner"),dg=await deviceDigest("6".repeat(64));
  await new DeviceRegistry(env.DB).register(oh,A,dg);
  assert.ok(await new LinuxGrant(env.DB).approve(oh,A,dg,1,Date.now()+3600000,"terminal-session"));
  await env.DB.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,created) VALUES('client-claude','Claude','[]',0)").bind().run();
  await env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','client-claude','owner',?,0)").bind(await sha256("at-a3"),Date.now()+600000).run();
  await env.DB.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,name,created,expires) VALUES(?,'token','owner','Phone',0,?)").bind(await sha256("app-a3"),Date.now()+600000).run();
  const J={"Content-Type":"application/json"},H={...J,Authorization:"Bearer app-a3"};
  let n=0;
  const run=command=>req("/mcp",{method:"POST",headers:{...J,Authorization:"Bearer at-a3","Idempotency-Key":crypto.randomUUID()},body:JSON.stringify({jsonrpc:"2.0",id:++n,method:"tools/call",params:{name:"idc_run",arguments:{device_id:A,command}}})}).then(r=>r.json());
  const state=()=>req("/app/v1/state",{headers:H}).then(r=>r.json());
  const decide=(id,decision)=>req("/app/v1/confirmations/"+id,{method:"POST",headers:H,body:JSON.stringify({decision})});
  const waitConf=async()=>{for(let i=0;i<40;i++){const s=await state();if(s.confirmations.length)return state();await new Promise(r=>setTimeout(r,100))}throw new Error("no confirmation")};
  const s0=await state();assert.equal(s0.stopped,false);assert.ok(s0.safety.categories.some(c=>c.id==="delete"));
  // Ordinary command: no confirmation.
  const plain=await run("ls -la");assert.equal(plain.result?.structuredContent?.confirmation,undefined);
  // Dangerous: the call is held, the phone sees it (and the notification hash changes), Allow lets it through once.
  const t0=Date.now(),held=run("rm -rf /tmp/a3-test");
  const s1=await waitConf();
  assert.notEqual(s1.pending_hash,s0.pending_hash);
  const c1=s1.confirmations[0];assert.deepEqual([c1.client,c1.tool,c1.detail,c1.device_id],["Claude","idc_run","rm -rf /tmp/a3-test",A]);assert.ok(c1.categories.includes("delete"));
  assert.equal((await (await decide(c1.id,"allow")).json()).state,"allowed");
  const r1=await held;assert.equal(r1.result?.structuredContent?.confirmation,undefined,"ran after Allow");
  assert.equal(sqlite.prepare("SELECT state FROM idc_confirmations WHERE id=?").get(c1.id).state,"used","one allowed call consumed");
  const journal=sqlite.prepare("SELECT summary FROM stage1b_linux_journal ORDER BY created DESC LIMIT 1").get();
  assert.equal(journal?.summary,"{command} rm; 19 {chars}","queued for the device after Allow");
  assert.ok(!journal.summary.includes("a3-test"),"command arguments stay out of the journal");
  assert.equal((await decide(c1.id,"deny")).status,409,"already decided");
  // The same command again needs a new confirmation; Deny refuses it.
  const held2=run("rm -rf /tmp/a3-test");const c2=(await waitConf()).confirmations[0];assert.notEqual(c2.id,c1.id);
  await decide(c2.id,"deny");
  const r2=await held2;assert.equal(r2.result.isError,true);assert.match(r2.result.content[0].text,/^DENIED/);
  // Rules are the owner's: turning "delete" off lets rm through without asking.
  assert.equal((await req("/app/v1/safety",{method:"PUT",headers:H,body:JSON.stringify({off:["nope"],custom:[]})})).status,400);
  assert.equal((await req("/app/v1/safety",{method:"PUT",headers:H,body:JSON.stringify({off:["delete"],custom:["deploy prod"]})})).status,200);
  const r3=await run("rm -f /tmp/a3-x");assert.equal(r3.result?.structuredContent?.confirmation,undefined);assert.equal(sqlite.prepare("SELECT count(*) n FROM idc_confirmations").get().n,2,"no new confirmation");
  assert.deepEqual((await state()).safety.custom,["deploy prod"]);
  // STOP: shifts closed, every AI call refused, new access requests refused; opening a shift from the app resumes.
  const held4=run("./deploy prod");await waitConf();
  const stop=await (await req("/app/v1/stop",{method:"POST",headers:H})).json();assert.deepEqual(stop,{stopped:true,closed:1});
  assert.match((await held4).result.content[0].text,/^DENIED/,"waiting confirmation refused by STOP");
  const s5=await state();assert.equal(s5.stopped,true);assert.equal(s5.devices[0].shift,null);assert.equal(s5.confirmations.length,0);
  assert.match((await run("ls")).result.content[0].text,/^STOPPED/);
  const ra=await (await req("/mcp",{method:"POST",headers:{...J,Authorization:"Bearer at-a3"},body:JSON.stringify({jsonrpc:"2.0",id:99,method:"tools/call",params:{name:"idc_request_access",arguments:{hours:1,device_id:A}}})})).json();
  assert.match(ra.result.content[0].text,/^STOPPED/);
  assert.equal((await req("/app/v1/devices/"+A+"/shift",{method:"POST",headers:H,body:JSON.stringify({minutes:10})})).status,200);
  assert.equal((await state()).stopped,false,"owner opening a shift resumes");
  assert.equal((await req("/app/v1/stop",{method:"POST",headers:H})).status,200);
  assert.equal((await (await req("/app/v1/stop",{method:"DELETE",headers:H})).json()).stopped,false);
});
