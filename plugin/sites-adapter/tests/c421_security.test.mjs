import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import entry,{sha256} from "../server/entry.js";
import {openDatabase,publicAddress,fetchMetadata} from "../server/node.mjs";
import {classify,deviceDenial,detailOf} from "../server/safety.js";
import {DeviceRegistry,DeviceQueue,deviceDigest} from "../worker/device-scope.js";
import {LinuxGrant} from "../worker/linux-grant.js";

const O="https://idc.example.test",KEY="k".repeat(24),F={"Content-Type":"application/x-www-form-urlencoded"},J={"Content-Type":"application/json"};
const A="99999999-9999-4999-8999-999999999999",TOKEN="9".repeat(64),APP="a".repeat(43),HOUR=3600_000;
const form=o=>new URLSearchParams(o).toString();
async function setup(t,extra={}){
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={IDC_DATA_KEY:btoa("k".repeat(32)),DB:db,KASSENTRA_LINUX_READ_MODE:"release",IDC_PUBLIC_ORIGIN:O,IDC_OWNER_KEY_SHA256:await sha256(KEY),KASSENTRA_LINUX_READ_CSRF_KEY:"c".repeat(64),IDC_FETCH_CLIENT_METADATA:"0",...extra};
  const req=(path,init={})=>entry.fetch(new Request(O+path,{redirect:"manual",...init}),env,{waitUntil(){}});
  const add=(token,kind,client,o={})=>sqlite.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,?,?,'owner',?,?)").run(createHash("sha256").update(token).digest("hex"),kind,client,o.expires??Date.now()+HOUR,Date.now());
  return {sqlite,db,env,req,add};
}
async function machine(x,scope="terminal-session"){
  const owner=await sha256("owner"),digest=await deviceDigest(TOKEN),reg=new DeviceRegistry(x.db);
  await reg.register(owner,A,digest);const until=Date.now()+HOUR,dev=await reg.auth(A,digest);
  assert.ok(await new LinuxGrant(x.db).approve(owner,A,digest,dev.generation,until,scope));
  const q=new DeviceQueue(x.db,undefined,undefined,"linux-read",until,until,x.env.IDC_DATA_KEY);
  const post=(path,b)=>x.req(path,{method:"POST",headers:J,body:JSON.stringify({device_id:A,token:TOKEN,...b})});
  return {owner,digest,until,q,post,generation:dev.generation};
}
const app=x=>x.sqlite.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,name,created,expires,last_used) VALUES(?,'token','owner','t',?,?,?)").run(createHash("sha256").update(APP).digest("hex"),Date.now(),Date.now()+HOUR,Date.now());
const own=(x,path,method="GET",body)=>x.req("/app/v1/"+path,{method,headers:{...J,authorization:"Bearer "+APP},...(body?{body:JSON.stringify(body)}:{})});
const call=(x,token,name,args)=>x.req("/mcp",{method:"POST",headers:{...J,authorization:"Bearer "+token},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:args}})}).then(r=>r.json());

test("C421: the kinds of a command are seen in every spelling, ordinary work stays quiet",()=>{
  const has=(c,k)=>assert.ok(classify("idc_run",{command:c},{}).includes(k),k+": "+c);
  for(const c of ["/bin/rm -rf x","\\rm -r x","'rm' x","r''m x","find . | xargs rm","python3 -c 'import shutil; shutil.rmtree(\"x\")'","node -e \"fs.rmSync('x')\""])has(c,"delete");
  for(const c of ["/usr/bin/sudo id","ls; /usr/bin/sudo id"])has(c,"sudo");
  has("/usr/sbin/reboot","power");has("git -C . push --force","git");has("apt-get -y install x","install");has("cargo install x","install");
  has("echo x>/etc/y","system");has("echo '* * * * * x' | crontab -","system");has("systemctl --user enable x","system");
  has("echo eA== | base64 -d | sh","hidden");has("powershell -EncodedCommand ZQBjAGgAbwA=","hidden");
  for(const c of ["ls -la /bin","git status","cargo test","python3 -c 'print(1)'","cat ~/.config/x","npm test","echo hi > out.txt","crontab -l","git push","node server.js","base64 -d a.txt > b","ls | sort","which sudoku"])
    assert.deepEqual(classify("idc_run",{command:c},{}),[],c);
  assert.deepEqual(classify("idc_agent_start",{agent:"codex",mode:"edit",prompt:"fix"},{}),["agent"]);
  assert.deepEqual(classify("idc_agent_start",{agent:"codex",mode:"read",prompt:"look"},{}),[]);
  assert.ok(classify("idc_screen_input",{action:"text",text:"rm -rf x"},{}).includes("delete"));
  assert.equal(deviceDenial("idc_run",{command:"/bin/rm x"},{readonly:false,deny:["delete"],folders:[]}),"delete");
  assert.equal(deviceDenial("idc_restore",{backup_id:"b-1"},{readonly:false,deny:[],folders:["a"]}),"folder");
  assert.equal(deviceDenial("idc_restore",{backup_id:"b-1"},{readonly:false,deny:[],folders:[]}),null);
  const long="echo "+"a".repeat(3000)+"; rm x";assert.equal(detailOf("idc_run",{command:long}),long);
});

test("C421: limits that cannot be read allow nothing, and a queued task is checked again at its start",async t=>{
  const x=await setup(t),m=await machine(x);x.add("tok","access","app-one");app(x);
  const start=async()=>{const l=await m.q.claim(A,m.digest);return (await (await m.post("/device-agent/result",{id:l.id,lease:l.lease,start:true,grant_until:m.until})).json()).execute};
  const put=()=>m.q.enqueue(m.owner,A,crypto.randomUUID(),"rdc_run",{command:"echo 1"});
  assert.equal((await put()).kind,"job");assert.equal(await start(),true);
  assert.equal((await put()).kind,"job");
  assert.equal((await own(x,`devices/${A}/rules`,"PUT",{readonly:true,deny:[],folders:[]})).status,200);
  assert.equal(await start(),false,"read-only was set while the task waited");
  assert.equal((await (await m.post("/device-agent/grant",{})).json()).readonly,true);
  await own(x,`devices/${A}/rules`,"PUT",{readonly:false,deny:[],folders:[]});
  assert.equal((await (await m.post("/device-agent/grant",{})).json()).readonly,undefined);
  x.sqlite.exec("ALTER TABLE idc_device_rules RENAME TO broken");
  assert.match(JSON.stringify(await call(x,"tok","idc_run",{device_id:A,command:"echo 1"})),/DENIED/);
  const g=await (await m.post("/device-agent/grant",{})).json();assert.equal(g.readonly,true);assert.equal(g.sandbox,true);
});

test("C421: a confirmation shows everything and is good for one app and one access",async t=>{
  const x=await setup(t),m=await machine(x);app(x);x.add("one","access","app-one");x.add("two","access","app-two");
  const args={device_id:A,command:"echo "+"b".repeat(2000)+"; rm -r old",background:true};
  const first=call(x,"one","idc_run",args);let c;
  for(let i=0;i<50&&!c;i++){await new Promise(r=>setTimeout(r,50));c=(await (await own(x,"state")).json()).confirmations[0]}
  assert.equal(c.detail,args.command);assert.equal(c.mode,"background");
  x.sqlite.prepare("UPDATE idc_confirmations SET state='allowed',expires=? WHERE id=?").run(Date.now()+HOUR,c.id);
  const left=()=>x.sqlite.prepare("SELECT count(*) AS n FROM idc_confirmations WHERE state='pending'").get().n;
  const other=call(x,"two","idc_run",args);
  for(let i=0;i<50&&!left();i++)await new Promise(r=>setTimeout(r,50));
  assert.equal(left(),1,"the other app has to ask for itself");
  x.sqlite.exec("UPDATE idc_confirmations SET state='denied' WHERE state='pending'");
  assert.match(JSON.stringify(await other),/refused/);await first;
  assert.equal(x.sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_jobs").get().n,1);
  assert.match(JSON.stringify(await call(x,"one","idc_batch",{device_id:A,commands:["rm "+"c".repeat(16000),"rm "+"d".repeat(16000),"rm "+"e".repeat(16000)]})),/too long/);
});

test("C421: a refresh token used again later ends the whole sign-in; a sign-in lasts 90 days at most",async t=>{
  const x=await setup(t),ID="https://claude.ai/oauth/claude-code-client-metadata",verifier="v".repeat(50),redirect_uri="http://localhost:5000/callback";
  const q={response_type:"code",client_id:ID,redirect_uri,code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256"};
  const post=b=>x.req("/oauth/token",{method:"POST",headers:F,body:form({client_id:ID,...b})});
  const signIn=async()=>{const r=await x.req("/oauth/authorize",{method:"POST",headers:F,body:form({...q,owner_key:KEY,decision:"allow"})});return new URL(r.headers.get("location")).searchParams.get("code")};
  const code=await signIn(),use=v=>post({grant_type:"authorization_code",code,redirect_uri,code_verifier:v});
  assert.equal((await use("w".repeat(50))).status,400);
  const a=await (await use(verifier)).json();assert.ok(a.refresh_token,"a wrong proof did not use up the code");
  const next=token=>post({grant_type:"refresh_token",refresh_token:token});
  const b=await (await next(a.refresh_token)).json();assert.ok(b.refresh_token);
  assert.equal((await next(a.refresh_token)).status,400);
  const c=await (await next(b.refresh_token)).json();assert.ok(c.refresh_token,"a repeat within a minute is only refused");
  x.sqlite.exec("UPDATE idc_oauth_tokens SET rotated=rotated-120000 WHERE rotated IS NOT NULL");
  assert.equal((await next(a.refresh_token)).status,400);
  assert.equal((await next(c.refresh_token)).status,400,"the whole sign-in is over");
  assert.equal(x.sqlite.prepare("SELECT count(*) AS n FROM idc_oauth_tokens WHERE revoked=0").get().n,0);
  x.sqlite.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created,family,started) VALUES(?,'refresh',?,'owner',?,?,'f',?)").run(await sha256("old"),ID,Date.now()+HOUR,Date.now(),Date.now()-91*86400_000);
  assert.equal((await next("old")).status,400);
});

test("C421: strangers cannot lock the owner out, a broken counter lets nobody in",async t=>{
  const x=await setup(t);
  const login=(key,ip)=>x.req("/login",{method:"POST",headers:{...F,"X-Forwarded-For":ip,"CF-Connecting-IP":"1.1.1."+Math.random()},body:form({owner_key:key})});
  for(let i=0;i<6;i++)await login("w".repeat(24),"spoofed-"+i+", 203.0.113.9");
  const rows=x.sqlite.prepare("SELECT source,count(*) AS n FROM idc_login_fail GROUP BY source").all();
  assert.deepEqual(rows.map(r=>({...r})),[{source:"203.0.113.9",n:5}]);
  const add=x.sqlite.prepare("INSERT INTO idc_login_fail(source,at) VALUES(?,?)");for(let i=0;i<60;i++)add.run("s"+i,Date.now());
  assert.ok((await login(KEY,"198.51.100.7")).headers.get("set-cookie"),"an address without mistakes still signs in");
  assert.equal((await login(KEY,"203.0.113.9")).headers.get("set-cookie"),null);
  x.sqlite.exec("DROP TABLE idc_login_fail");
  assert.equal((await login(KEY,"198.51.100.7")).headers.get("set-cookie"),null);
});

test("C421: client metadata is read from public addresses only; a full client list makes room",async t=>{
  for(const ip of ["127.0.0.1","10.1.2.3","192.168.1.1","172.20.0.1","169.254.169.254","100.100.1.1","0.0.0.0","224.0.0.1","::1","fe80::1","fd7a:115c:a1e0::1","::ffff:127.0.0.1","2002:7f00:1::1"])assert.equal(publicAddress(ip),false,ip);
  for(const ip of ["1.1.1.1","104.16.0.1","2606:4700::1111"])assert.equal(publicAddress(ip),true,ip);
  await assert.rejects(fetchMetadata(new URL("https://localhost/x"),{},100),/address not allowed/);
  const seen=[];const x=await setup(t,{IDC_FETCH_CLIENT_METADATA:undefined,fetchMetadata:async u=>{seen.push(u.href);return {status:404,text:""}}});
  for(const id of ["https://127.0.0.1/m","https://localhost/m","https://host.local/m","https://box.tail1.ts.net/m","https://a.example.com:8443/m","https://u@a.example.com/m","https://[::1]/m"])await x.req("/oauth/authorize?"+form({client_id:id}));
  assert.deepEqual(seen,[]);
  for(let i=0;i<30;i++)await x.req("/oauth/authorize?"+form({client_id:"https://a.example.com/"+i}));
  assert.equal(seen.length,20);
  const add=x.sqlite.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,created) VALUES(?,'x','[]',?)");
  for(let i=0;i<200;i++)add.run("client-"+String(i).padStart(4,"0"),i);x.add("live","refresh","client-0000");
  const reg=()=>x.req("/oauth/register",{method:"POST",headers:J,body:JSON.stringify({client_name:"n",redirect_uris:["https://a.example.com/cb"]})});
  assert.equal((await reg()).status,201);
  assert.deepEqual(x.sqlite.prepare("SELECT id FROM idc_oauth_clients WHERE id IN ('client-0000','client-0001')").all().map(r=>r.id),["client-0000"],"a client that is signed in stays");
});

test("C421: with the owner's app connected the access request is answered there, without a window in the chat",async t=>{
  const x=await setup(t,{IDC_ACCESS_HOLD_MS:3000}),owner=await sha256("owner");x.add("tok","access","app-one");
  await new DeviceRegistry(x.db).register(owner,A,await deviceDigest(TOKEN));
  const ask=()=>x.req("/mcp",{method:"POST",headers:{...J,authorization:"Bearer tok","mcp-protocol-version":"2026-07-28"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_request_access",arguments:{device_id:A,hours:1},_meta:{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{elicitation:{url:{}}}}}})}).then(r=>r.json());
  assert.equal((await ask()).result.resultType,"input_required","without the app the chat asks");
  x.sqlite.exec("DELETE FROM idc_access_requests");app(x);
  const wait=ask();let r;
  for(let i=0;i<40&&!r;i++){await new Promise(z=>setTimeout(z,50));r=(await (await own(x,"state")).json()).requests[0]}
  assert.equal((await own(x,"requests/"+r.id,"POST",{decision:"allow"})).status,200);
  const done=await wait;assert.equal(done.result.structuredContent.approved,true);assert.notEqual(done.result.resultType,"input_required");
  assert.match((await ask()).result.content[0].text,/open already/);
  assert.equal((await own(x,"devices/"+A+"/shift","DELETE")).status,200);
  const late=await ask();assert.match(late.result.content[0].text,/open this link/);assert.notEqual(late.result.resultType,"input_required");
});

test("C423: every cacheable answer of the 2026-07-28 protocol carries its cache hints",async t=>{
  const x=await setup(t);x.add("ai","access","c");
  const V="2026-07-28",send=(method,params={},v=V)=>x.req("/mcp",{method:"POST",headers:{...J,authorization:"Bearer ai","mcp-protocol-version":v,"mcp-method":method,accept:"application/json, text/event-stream"},
    body:JSON.stringify({jsonrpc:"2.0",id:1,method,params:{...params,...(v===V?{_meta:{"io.modelcontextprotocol/protocolVersion":V,"io.modelcontextprotocol/clientInfo":{name:"t",version:"1"},"io.modelcontextprotocol/clientCapabilities":{}}}:{})}})}).then(r=>r.json());
  for(const [m,p] of [["server/discover",{}],["tools/list",{}],["resources/list",{}],["resources/read",{uri:"ui://kassentra/access.html"}]]){
    const r=(await send(m,p)).result;
    assert.equal(r.resultType,"complete",m);assert.equal(r.cacheScope,"private",m);assert.ok(Number.isInteger(r.ttlMs)&&r.ttlMs>0,m);
  }
  assert.equal((await send("resources/read",{uri:"ui://kassentra/access.html"},"2025-11-25")).result.ttlMs,undefined);
});

test("C424: a command over the size limit is refused before the owner is asked",async t=>{
  const x=await setup(t);x.add("ai","access","c");await machine(x);
  const r=await call(x,"ai","idc_run",{device_id:A,command:"rm -rf x; echo "+"я".repeat(9000)});
  assert.equal(r.result.isError,true);assert.match(r.result.content[0].text,/16 KB/);
  assert.equal(x.sqlite.prepare("SELECT count(*) AS n FROM idc_confirmations").get().n,0);
});
