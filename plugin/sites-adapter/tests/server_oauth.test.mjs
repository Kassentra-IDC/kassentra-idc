import test from "node:test";
import assert from "node:assert/strict";
import entry,{sha256} from "../server/entry.js";
import {openDatabase} from "../server/node.mjs";

const O="https://idc.example.test",KEY="owner-key-0123456789-abcdef";
const b64url=b=>Buffer.from(b).toString("base64url");
async function setup(t){
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={IDC_DATA_KEY:btoa("k".repeat(32)),localPolls:new Set(),DB:db,KASSENTRA_LINUX_READ_MODE:"release",IDC_PUBLIC_ORIGIN:O,IDC_OWNER_KEY_SHA256:await sha256(KEY),
    KASSENTRA_LINUX_READ_CSRF_KEY:"c".repeat(64),IDC_FETCH_CLIENT_METADATA:"0"};
  const req=(path,{method="GET",body,signal,headers={}}={})=>entry.fetch(new Request(O+path,{method,headers:{"accept-language":"ru",...headers},body,signal,redirect:"manual"}),env);
  return {env,req,sqlite};
}
const form=o=>new URLSearchParams(o).toString();
const F={"Content-Type":"application/x-www-form-urlencoded"};

test("any MCP client: discovery, DCR, owner-key consent, PKCE code, refresh rotation, replay revokes",async t=>{
  const {req}=await setup(t);
  const anon=await req("/mcp",{method:"POST",body:"{}",headers:{"Content-Type":"application/json"}});
  assert.equal(anon.status,401);
  assert.match(anon.headers.get("www-authenticate"),/resource_metadata="https:\/\/idc\.example\.test\/\.well-known\/oauth-protected-resource\/mcp"/);
  const prm=await (await req("/.well-known/oauth-protected-resource/mcp")).json();
  assert.deepEqual([prm.resource,prm.authorization_servers],[O+"/mcp",[O]]);
  const as=await (await req("/.well-known/oauth-authorization-server")).json();
  assert.deepEqual(as.code_challenge_methods_supported,["S256"]);
  assert.equal((await req("/oauth/register",{method:"POST",body:JSON.stringify({redirect_uris:["http://evil.example/cb"]})})).status,400,"plain http redirect refused");
  const reg=await (await req("/oauth/register",{method:"POST",body:JSON.stringify({client_name:"Claude",redirect_uris:["https://claude.ai/api/mcp/auth_callback"]})})).json();
  const verifier=b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge=b64url(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier)));
  const q={response_type:"code",client_id:reg.client_id,redirect_uri:"https://claude.ai/api/mcp/auth_callback",code_challenge:challenge,code_challenge_method:"S256",state:"st-1",resource:O+"/mcp"};
  const pageHtml=await (await req("/oauth/authorize?"+form(q))).text();
  assert.match(pageHtml,/Claude<\/b>[^<]*не проверено.*claude\.ai/i);
  assert.match(pageHtml,/Claude/);assert.match(pageHtml,/claude\.ai/);
  assert.match(await (await req("/oauth/authorize?"+form({...q,redirect_uri:"https://evil.example/cb"}))).text(),/не совпадает/);
  assert.match(await (await req("/oauth/authorize",{method:"POST",headers:F,body:form({...q,owner_key:"wrong-key-wrong-key",decision:"allow"})})).text(),/Неверный ключ/);
  const denied=await req("/oauth/authorize",{method:"POST",headers:F,body:form({...q,decision:"deny"})});
  assert.match(denied.headers.get("location"),/error=access_denied.*state=st-1/);
  const ok=await req("/oauth/authorize",{method:"POST",headers:F,body:form({...q,owner_key:KEY,decision:"allow"})});
  assert.equal(ok.status,302);
  const back=new URL(ok.headers.get("location"));
  assert.deepEqual([back.origin+back.pathname,back.searchParams.get("state"),back.searchParams.get("iss")],["https://claude.ai/api/mcp/auth_callback","st-1",O]);
  const code=back.searchParams.get("code");
  const exchange=v=>req("/oauth/token",{method:"POST",headers:F,body:form({grant_type:"authorization_code",code,redirect_uri:q.redirect_uri,client_id:reg.client_id,code_verifier:v})});
  const tok=await (await exchange(verifier)).json();
  assert.equal(tok.token_type,"Bearer");
  const mcp=at=>req("/mcp",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+at},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})});
  const listed=await mcp(tok.access_token);
  assert.equal(listed.status,200);
  assert.ok((await listed.json()).result.tools.some(x=>x.name==="idc_run"));
  const refreshed=await (await req("/oauth/token",{method:"POST",headers:F,body:form({grant_type:"refresh_token",refresh_token:tok.refresh_token,client_id:reg.client_id})})).json();
  assert.ok(refreshed.access_token);
  assert.equal((await req("/oauth/token",{method:"POST",headers:F,body:form({grant_type:"refresh_token",refresh_token:tok.refresh_token,client_id:reg.client_id})})).status,400,"rotated refresh token is single-use");
  assert.equal((await mcp(refreshed.access_token)).status,200);
  assert.equal((await exchange(verifier)).status,400,"code replay");
  assert.equal((await mcp(refreshed.access_token)).status,401,"replay revoked the client's tokens");
});

test("owner identity is never taken from the network; owner pages need the owner key session",async t=>{
  const {req}=await setup(t);
  const forged={"oai-authenticated-user-id":"owner","Content-Type":"application/json"};
  assert.equal((await req("/mcp",{method:"POST",headers:forged,body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})})).status,401);
  const r=await req("/owner",{headers:forged});
  assert.deepEqual([r.status,r.headers.get("location")],[303,"/login"]);
  assert.equal((await req("/owner/approve",{method:"POST",headers:{...forged,...F},body:"hours=1"})).status,401);
  assert.match(await (await req("/login",{method:"POST",headers:F,body:form({owner_key:"nope-nope-nope-nope"})})).text(),/Неверный ключ/);
  const login=await req("/login",{method:"POST",headers:F,body:form({owner_key:KEY})});
  const cookie=login.headers.get("set-cookie");
  assert.match(cookie,/idc_session=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; Secure; SameSite=Strict/);
  const owner=await req("/owner",{headers:{cookie:cookie.split(";")[0]}});
  assert.equal(owner.status,200);
  assert.match(await owner.text(),/Kassentra IDC/);
  const dev=await req("/device-agent/poll",{method:"POST",headers:forged,body:JSON.stringify({})});
  assert.ok(dev.status>=400&&dev.status<500,"device route does not gain an owner");
  assert.equal((await req("/anything")).status,404);
});

async function approvedShift(t){
  const {req,env}=await setup(t);
  const {DeviceRegistry,DeviceQueue,deviceDigest}=await import("../worker/device-scope.js");
  const A="11111111-1111-4111-8111-111111111111",tokenD="1".repeat(64),ownerHash=await sha256("owner");
  await new DeviceRegistry(env.DB).register(ownerHash,A,await deviceDigest(tokenD));
  await env.DB.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,created) VALUES('client-claude','Claude','[]',0)").bind().run();
  await env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','client-claude','owner',?,0)").bind(await sha256("at-1"),Date.now()+60000).run();
  const call=(name,args)=>req("/mcp",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer at-1","Idempotency-Key":crypto.randomUUID()},body:JSON.stringify({jsonrpc:"2.0",id:7,method:"tools/call",params:{name,arguments:args}})}).then(r=>r.json());
  const tools=await (await req("/mcp",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer at-1"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})})).json();
  assert.ok(tools.result.tools.some(x=>x.name==="idc_request_access"));
  assert.equal(tools.result.tools.filter(x=>x.name==="idc_request_extension").length,1);
  assert.equal((await call("idc_request_access",{hours:5})).result.isError,true);
  const r=await call("idc_request_access",{hours:1});
  assert.equal(r.result.isError,false);
  const link=new URL(r.result.structuredContent.approval_url);
  assert.equal(link.origin,O);
  const noSession=await req(link.pathname);
  assert.equal(noSession.headers.get("location"),"/login?next="+encodeURIComponent(link.pathname));
  const login=await req("/login",{method:"POST",headers:F,body:form({owner_key:KEY,next:link.pathname})});
  assert.equal(login.headers.get("location"),link.pathname);
  const cookie={cookie:login.headers.get("set-cookie").split(";")[0]};
  assert.match(await (await req(link.pathname,{headers:cookie})).text(),/Claude<\/b> просит доступ/);
  assert.equal((await req(link.pathname,{method:"POST",headers:{...cookie,...F,origin:"https://evil.example"},body:"decision=allow"})).status,403);
  assert.match(await (await req(link.pathname,{headers:cookie})).text(),/Разрешить/,"still pending after a refused cross-site post");
  const poll=(wait,signal)=>req("/device-agent/poll",{method:"POST",signal,headers:{"Content-Type":"application/json",...(wait===undefined?{}:{"X-IDC-Wait":String(wait)})},body:JSON.stringify({device_id:A,token:tokenD,grant_until:until})});
  const grant=wait=>req("/device-agent/grant",{method:"POST",headers:{"Content-Type":"application/json","X-IDC-Wait":String(wait)},body:JSON.stringify({device_id:A,token:tokenD})});
  // A device waiting for a shift wakes when the owner approves.
  const g0=Date.now(),pending=grant(5);
  await new Promise(res=>setTimeout(res,600));
  assert.match(await (await req(link.pathname,{method:"POST",headers:{...cookie,...F},body:"decision=allow"})).text(),/Доступ открыт до/);
  const until=(await (await pending).json()).grant_until;
  assert.ok(until>Date.now()&&Date.now()-g0<4000,"grant long poll woke on approval");
  assert.match(await (await req(link.pathname,{headers:cookie})).text(),/Уже разрешено/);
  return {poll,env,A,until,DeviceQueue,ownerHash,call};
}

test("legacy and Worker polls return immediately, local empty poll respects requested deadline",async t=>{
  const {poll,env}=await approvedShift(t);
  const start=Date.now();
  assert.deepEqual(await (await poll()).json(),{job:null});
  delete env.localPolls;
  assert.deepEqual(await (await poll(1)).json(),{job:null});
  assert.ok(Date.now()-start<500);
  env.localPolls=new Set();
  const before=Date.now();
  const held=await poll(.35);
  assert.equal(held.headers.get("X-IDC-Waited"),"1");
  assert.deepEqual(await held.json(),{job:null});
  assert.ok(Date.now()-before>=340 && Date.now()-before<900);
});

test("oversized wait is capped at 25 seconds",async t=>{
  const {poll}=await approvedShift(t);
  const before=Date.now();
  const response=await poll(30);
  assert.deepEqual(await response.json(),{job:null});
  assert.ok(Date.now()-before>=24950 && Date.now()-before<27000);
});

test("one held request per device, abort frees the slot",async t=>{
  const {poll,env}=await approvedShift(t);
  const controller=new AbortController(),pending=poll(2,controller.signal);
  await new Promise(r=>setTimeout(r,100));
  assert.equal(env.localPolls.size,1);
  assert.deepEqual(await (await poll(1)).json(),{job:null});
  assert.equal(env.localPolls.size,1);
  controller.abort();
  await pending;
  assert.equal(env.localPolls.size,0);
});

test("approved shift wakes a held poll promptly on insertion",async t=>{
  const {poll,env,A,until,DeviceQueue,ownerHash,call}=await approvedShift(t);
  const q=new DeviceQueue(env.DB,undefined,undefined,"linux-read",until,until,env.IDC_DATA_KEY);
  const t1=Date.now(),waiting=poll(10);
  await new Promise(res=>setTimeout(res,500));
  assert.equal((await q.enqueue(ownerHash,A,crypto.randomUUID(),"rdc_run",{command:"true",background:true})).kind,"job");
  const got=await (await waiting).json();
  assert.equal(got.job?.op,"rdc_run");assert.ok(Date.now()-t1<1150,"woke on new job");
  const st=await call("idc_get_access_status",{device_id:A});assert.notEqual(st.result.isError,true);assert.match(st.result.content[0].text,/terminal-session/);
});

test("ChatGPT bridge site forwards only the owner's MCP calls with the bridge token, never leaks it",async t=>{
  const {env}=await setup(t);
  const bridge=(await import("../qa/bridge-entry.js")).default;
  await env.DB.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,created) VALUES('idc-bridge-chatgpt','ChatGPT (мост)','[]',0)").bind().run();
  await env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','idc-bridge-chatgpt','owner',?,0)").bind(await sha256("bridge-secret"),Date.now()+60000).run();
  const realFetch=globalThis.fetch;t.after(()=>{globalThis.fetch=realFetch});
  globalThis.fetch=(u,init)=>entry.fetch(new Request(u,init),env);
  const benv={IDC_SERVER_ORIGIN:O,IDC_BRIDGE_TOKEN:"bridge-secret",IDC_BRIDGE_OWNER:await sha256("chatgpt-user-1")};
  const call=(user,b=benv)=>bridge.fetch(new Request("https://site.example/mcp",{method:"POST",headers:{"Content-Type":"application/json",...(user?{"oai-authenticated-user-id":user}:{})},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})}),b);
  const ok=await call("chatgpt-user-1");
  assert.equal(ok.status,200);
  const text=await ok.text();
  assert.ok(JSON.parse(text).result.tools.some(x=>x.name==="idc_request_access"));
  assert.ok(!text.includes("bridge-secret"),"token not echoed");
  assert.equal((await call(null)).status,401);
  assert.equal((await call("someone-else")).status,403);
  assert.equal((await call("chatgpt-user-1",{...benv,IDC_BRIDGE_TOKEN:"wrong"})).status,502,"server refused a wrong bridge token");
  assert.equal((await bridge.fetch(new Request("https://site.example/owner"),benv)).status,404);
});

test("journal names the AI app; owner lists connected apps and revokes one",async t=>{
  const {req,env,sqlite}=await setup(t);
  const {DeviceRegistry,deviceDigest}=await import("../worker/device-scope.js");
  const {LinuxGrant}=await import("../worker/linux-grant.js");
  const A="11111111-1111-4111-8111-111111111111",ownerHash=await sha256("owner"),dg=await deviceDigest("1".repeat(64));
  await new DeviceRegistry(env.DB).register(ownerHash,A,dg);
  assert.ok(await new LinuxGrant(env.DB).approve(ownerHash,A,dg,1,Date.now()+3600000,"terminal-session"));
  await env.DB.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,created) VALUES('https://claude.ai/oauth/mcp-oauth-client','Claude','[\"https://claude.ai/api/mcp/auth_callback\"]',0)").bind().run();
  await env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','https://claude.ai/oauth/mcp-oauth-client','owner',?,?)").bind(await sha256("at-c"),Date.now()+60000,Date.now()).run();
  const mcp=body=>req("/mcp",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer at-c","Idempotency-Key":crypto.randomUUID()},body:JSON.stringify(body)});
  await mcp({jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"idc_run",arguments:{device_id:A,command:"echo hi"}}});
  const journalRow=sqlite.prepare("SELECT client,summary FROM stage1b_linux_journal WHERE summary='{command} echo; 7 {chars}'").get();
  assert.equal(journalRow?.client,"Claude");
  assert.ok(!sqlite.prepare("SELECT 1 FROM stage1b_linux_journal WHERE summary LIKE '%echo hi%'").get(),"full command is not journaled");
  const login=await req("/login",{method:"POST",headers:F,body:form({owner_key:KEY})});
  const cookie={cookie:login.headers.get("set-cookie").split(";")[0]};
  const owner=await (await req("/owner",{headers:cookie})).text();
  assert.match(owner,/href="\/owner\/apps"/);assert.match(owner,/<b>Claude:<\/b> команда echo; 7 симв\./);
  const apps=await (await req("/owner/apps",{headers:cookie})).text();
  assert.match(apps,/<b>Claude<\/b> · claude\.ai/);assert.match(apps,/Отозвать доступ/);
  assert.equal((await req("/owner/apps",{method:"POST",headers:{...cookie,...F,origin:"https://evil.example"},body:form({client:"https://claude.ai/oauth/mcp-oauth-client"})})).status,403);
  assert.match(await (await req("/owner/apps",{method:"POST",headers:{...cookie,...F},body:form({client:"https://claude.ai/oauth/mcp-oauth-client"})})).text(),/отозвано/);
  assert.equal((await mcp({jsonrpc:"2.0",id:2,method:"tools/list"})).status,401,"revoked app is locked out");
  assert.equal((await req("/owner/apps")).status,303,"apps page needs the owner session");
});

test("Claude's client metadata URL works even when its host refuses server-side fetches",async t=>{
  const {req}=await setup(t);
  const verifier=Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
  const challenge=Buffer.from(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier))).toString("base64url");
  const q={response_type:"code",client_id:"https://claude.ai/oauth/mcp-oauth-client-metadata",redirect_uri:"https://claude.ai/api/mcp/auth_callback",code_challenge:challenge,code_challenge_method:"S256",state:"x"};
  assert.match(await (await req("/oauth/authorize?"+form(q))).text(),/<b>Claude<\/b>/);
  assert.match(await (await req("/oauth/authorize?"+form({...q,redirect_uri:"https://evil.example/cb"}))).text(),/не совпадает/);
  const ok=await req("/oauth/authorize",{method:"POST",headers:F,body:form({...q,owner_key:KEY,decision:"allow"})});
  const code=new URL(ok.headers.get("location")).searchParams.get("code");
  const tok=await (await req("/oauth/token",{method:"POST",headers:F,body:form({grant_type:"authorization_code",code,redirect_uri:q.redirect_uri,client_id:q.client_id,code_verifier:verifier})})).json();
  assert.ok(tok.access_token);
});

test("MCP 2026-07-28: discover lists old and new versions; access request becomes a link in chat (URL elicitation) and the retry reports the owner's decision",async t=>{
  const {req,env}=await setup(t);
  const {DeviceRegistry,deviceDigest}=await import("../worker/device-scope.js");
  const A="22222222-2222-4222-8222-222222222222";
  await new DeviceRegistry(env.DB).register(await sha256("owner"),A,await deviceDigest("2".repeat(64)));
  await env.DB.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,created) VALUES('client-claude','Claude','[]',0)").bind().run();
  await env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','client-claude','owner',?,0)").bind(await sha256("at-2"),Date.now()+60000).run();
  const meta=caps=>({"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{name:"claude-ai",version:"1"},"io.modelcontextprotocol/clientCapabilities":caps});
  const send=(method,params,v="2026-07-28")=>req("/mcp",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer at-2","MCP-Protocol-Version":v,"Idempotency-Key":crypto.randomUUID()},body:JSON.stringify({jsonrpc:"2.0",id:crypto.randomUUID(),method,params})}).then(r=>r.json());
  const d=await send("server/discover",{_meta:meta({})});
  assert.equal(d.result.resultType,"complete");assert.deepEqual(d.result.supportedVersions.slice(0,2),["2026-07-28","2025-11-25"]);
  const list=await send("tools/list",{_meta:meta({})});
  assert.equal(list.result.resultType,"complete");assert.equal(list.result.cacheScope,"private");assert.ok(list.result.ttlMs>0);
  assert.equal(list.result.tools.filter(x=>x.name==="idc_request_access").length,1);
  // Without the url elicitation capability the old link text comes back.
  const plain=await send("tools/call",{name:"idc_request_access",arguments:{hours:1},_meta:meta({elicitation:{form:{}}})});
  assert.equal(plain.result.resultType,"complete");assert.match(plain.result.content[0].text,/open this link/);
  const gpt=await send("tools/call",{name:"idc_request_access",arguments:{hours:1},_meta:{...meta({elicitation:{form:{},url:{}}}),"io.modelcontextprotocol/clientInfo":{name:"openai-mcp (Codex)",version:"1"}}});
  assert.equal(gpt.result.resultType,"complete","ChatGPT keeps the text link");assert.match(gpt.result.content[0].text,/open this link/);
  const ask=await send("tools/call",{name:"idc_request_access",arguments:{hours:8},_meta:meta({elicitation:{url:{}}})});
  assert.equal(ask.result.resultType,"input_required");
  const er=ask.result.inputRequests.access;
  assert.equal(er.method,"elicitation/create");assert.equal(er.params.mode,"url");
  const link=new URL(er.params.url);assert.equal(link.origin,O);assert.match(er.params.message,/Claude asks to work on .* for 8 h/);
  const state=ask.result.requestState;assert.match(state,/^v1\./);
  const retry=(st,resp)=>send("tools/call",{name:"idc_request_access",arguments:{hours:8},inputResponses:resp,requestState:st,_meta:meta({elicitation:{url:{}}})});
  let r=await retry(state,{access:{action:"accept"}});
  assert.equal(r.result.isError,true);assert.match(r.result.content[0].text,/Not approved yet/);
  r=await retry(state,{access:{action:"decline"}});assert.match(r.result.content[0].text,/did not open/);
  assert.match((await retry("v1."+"x".repeat(43),{})).result.content[0].text,/unknown or expired/,"forged state only fails");
  const login=await req("/login",{method:"POST",headers:F,body:form({owner_key:KEY,next:link.pathname})});
  const cookie={cookie:login.headers.get("set-cookie").split(";")[0]};
  assert.match(await (await req(link.pathname,{method:"POST",headers:{...cookie,...F},body:"decision=allow"})).text(),/Доступ открыт до/);
  r=await retry(state,{access:{action:"accept"}});
  assert.notEqual(r.result.isError,true);assert.deepEqual([r.result.structuredContent.approved,r.result.structuredContent.hours],[true,8]);
  // Another owner's token cannot read this request.
  await env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','client-claude','other',?,0)").bind(await sha256("at-3"),Date.now()+60000).run();
  const other=await req("/mcp",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer at-3"},body:JSON.stringify({jsonrpc:"2.0",id:9,method:"tools/call",params:{name:"idc_request_access",arguments:{hours:8},inputResponses:{},requestState:state,_meta:meta({elicitation:{url:{}}})}})}).then(x=>x.json());
  assert.match(other.result.content[0].text,/unknown or expired/);
  // Old clients still get no resultType change on ordinary calls.
  const old=await req("/mcp",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer at-2"},body:JSON.stringify({jsonrpc:"2.0",id:2,method:"tools/list"})}).then(x=>x.json());
  assert.equal(old.result.resultType,undefined);
});

test("MCP Apps: the access request shows an approval card in chat (ui resource), the text names the device first",async t=>{
  const {req,env}=await setup(t);
  const {DeviceRegistry,deviceDigest}=await import("../worker/device-scope.js");
  const A="33333333-3333-4333-8333-333333333333";
  await new DeviceRegistry(env.DB).register(await sha256("owner"),A,await deviceDigest("3".repeat(64)));
  await env.DB.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,created) VALUES('client-gpt','ChatGPT (мост)','[]',0)").bind().run();
  await env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','client-gpt','owner',?,0)").bind(await sha256("at-4"),Date.now()+60000).run();
  const meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{name:"openai-mcp",version:"1"},
    "io.modelcontextprotocol/clientCapabilities":{extensions:{"io.modelcontextprotocol/ui":{mimeTypes:["text/html;profile=mcp-app"]}}}};
  const send=(method,params)=>req("/mcp",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer at-4","MCP-Protocol-Version":"2026-07-28"},body:JSON.stringify({jsonrpc:"2.0",id:1,method,params:{...params,_meta:meta}})}).then(r=>r.json());
  const URI="ui://kassentra/access.html";
  const tool=(await send("tools/list",{})).result.tools.find(x=>x.name==="idc_request_access");
  assert.equal(tool._meta.ui.resourceUri,URI);assert.equal(tool._meta["openai/outputTemplate"],URI);
  assert.ok((await send("resources/list",{})).result.resources.some(r=>r.uri===URI&&r.mimeType==="text/html;profile=mcp-app"));
  const page=(await send("resources/read",{uri:URI})).result.contents[0];
  assert.deepEqual(page._meta.ui.csp,{});for(const s of ["ping","ui/resource-teardown","-32601"])assert.ok(page.text.includes(s));
  assert.equal(page.mimeType,"text/html;profile=mcp-app");assert.match(page.text,/ui\/open-link/);assert.match(page.text,/openExternal/);
  assert.doesNotMatch(page.text,/<script[^>]+src=/,"no external scripts");
  // C242: without color-scheme a dark client paints a white canvas under the light text.
  assert.match(page.text,/<meta name="color-scheme" content="light dark">/);assert.doesNotMatch(page.text,/background:transparent/);
  assert.match(page.text,/hostContext/,"follows the theme of the client");
  assert.match(page.text,/approved===true/,"shows the outcome after the owner's decision");
  assert.equal((await send("resources/read",{uri:"ui://kassentra/other"})).error.code,-32002);
  const r=(await send("tools/call",{name:"idc_request_access",arguments:{hours:1,device_id:A}})).result;
  assert.equal(r.resultType,"complete");
  assert.match(r.content[0].text,/^Device: 33333333/);
  assert.equal(r.structuredContent.device_label,"33333333");assert.match(r.structuredContent.approval_url,/\/owner\/access\//);
  const d=(await send("server/discover",{})).result;assert.ok(d.capabilities.resources);
});

test("owner app (Android): one-time code pairing, own token kind, state, decide AI requests, open/close shifts",async t=>{
  const {req,env}=await setup(t);
  env.IDC_ACCESS_HOLD_MS=0;  // this test answers requests later, not while the call waits
  const {DeviceRegistry,deviceDigest}=await import("../worker/device-scope.js");
  const A="44444444-4444-4444-8444-444444444444";
  await new DeviceRegistry(env.DB).register(await sha256("owner"),A,await deviceDigest("4".repeat(64)));
  await env.DB.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,created) VALUES('client-claude','Claude','[]',0)").bind().run();
  await env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','client-claude','owner',?,0)").bind(await sha256("at-5"),Date.now()+60000).run();
  const J={"Content-Type":"application/json"};
  const pair=code=>req("/app/pair",{method:"POST",headers:J,body:JSON.stringify({code,name:"Pixel"})});
  // The code page needs the owner session.
  assert.equal((await req("/owner/app-code",{method:"POST",headers:F,body:""})).status,401);
  const login=await req("/login",{method:"POST",headers:F,body:form({owner_key:KEY})});
  const cookie={cookie:login.headers.get("set-cookie").split(";")[0]};
  assert.equal((await req("/owner/app-code",{method:"POST",headers:{...cookie,...F,origin:"https://evil.example"},body:""})).status,403);
  const codeRes=await req("/owner/app-code",{method:"POST",headers:{...cookie,...F},body:""});
  assert.match(codeRes.headers.get("content-security-policy"),/default-src 'none'.*; script-src 'nonce-[A-Za-z0-9_-]{22}'$/);
  const page=await codeRes.text();
  assert.match(page,/Скопировать адрес/);assert.match(page,/Скопировать код/);
  const nonce=codeRes.headers.get("content-security-policy").match(/nonce-([A-Za-z0-9_-]+)/)[1];assert.ok(page.includes(`<script nonce="${nonce}">`));
  assert.doesNotMatch((await req("/owner/apps",{headers:cookie})).headers.get("content-security-policy"),/script-src/,"other pages stay script-free");
  const code=page.match(/<code id="pair">([A-Z2-9]{5}-[A-Z2-9]{5})<\/code>/)[1];
  assert.equal((await pair("AAAAA-AAAAA")).status,403);
  const ok=await (await pair(code.toLowerCase().replace("-"," "))).json();
  assert.match(ok.token,/^[A-Za-z0-9_-]{43}$/);assert.equal(ok.server,"Kassentra IDC");
  assert.equal((await pair(code)).status,403,"the code works once");
  const H={...J,Authorization:"Bearer "+ok.token};
  // C396: a changed address proves it is the same server (HMAC of the token digest) before the app sends the token.
  {const {createHmac}=await import("node:crypto");
   const d=await sha256(ok.token),nonce="ab".repeat(32);
   const pr=await req("/app/prove",{method:"POST",headers:J,body:JSON.stringify({id:d.slice(0,32),nonce})});
   assert.equal(pr.status,200);
   assert.equal((await pr.json()).proof,createHmac("sha256",d).update(nonce).digest("hex"));
   assert.equal((await req("/app/prove",{method:"POST",headers:J,body:JSON.stringify({id:"0".repeat(32),nonce})})).status,404);
   assert.equal((await req("/app/prove",{method:"POST",headers:J,body:JSON.stringify({id:d.slice(0,32),nonce,x:1})})).status,400);
   assert.equal((await req("/app/prove",{method:"POST",headers:J,body:JSON.stringify({id:d,nonce})})).status,400,"only a 32-hex prefix");}
  // The app token is not an AI token and not an owner web session; AI tokens cannot use the app API.
  assert.equal((await req("/mcp",{method:"POST",headers:H,body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})})).status,401);
  assert.equal((await req("/owner",{headers:{cookie:"idc_session="+ok.token}})).status,303);
  assert.equal((await req("/app/v1/state",{headers:{Authorization:"Bearer at-5"}})).status,401);
  assert.equal((await req("/app/v1/state")).status,401);
  // Long poll for notifications: with the current pending hash the call waits; a new AI request wakes it.
  const s0=await (await req("/app/v1/state",{headers:H})).json();
  assert.match(s0.pending_hash,/^[0-9a-f]{64}$/);
  const tw=Date.now();await req("/app/v1/state?wait=2&seen="+s0.pending_hash,{headers:H});
  assert.ok(Date.now()-tw>=1900,"no change: held until the wait ends");
  const tw2=Date.now(),held=req("/app/v1/state?wait=10&seen="+s0.pending_hash,{headers:H});
  await new Promise(r=>setTimeout(r,400));
  await req("/mcp",{method:"POST",headers:{...J,Authorization:"Bearer at-5"},body:JSON.stringify({jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"idc_request_access",arguments:{hours:8,device_id:A}}})});
  const woke=await (await held).json();
  assert.ok(Date.now()-tw2<5000,"woke on a new request");assert.equal(woke.requests.length,1);assert.notEqual(woke.pending_hash,s0.pending_hash);
  assert.equal((await (await req("/app/v1/requests/"+woke.requests[0].id,{method:"POST",headers:H,body:JSON.stringify({decision:"deny"})})).json()).state,"denied");
  // An AI asks for access; the app sees it and allows it.
  const ai=await (await req("/mcp",{method:"POST",headers:{...J,Authorization:"Bearer at-5"},body:JSON.stringify({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"idc_request_access",arguments:{hours:1,phone:true,device_id:A}}})})).json();
  assert.equal(ai.result.isError,false);
  let st=await (await req("/app/v1/state",{headers:H})).json();
  assert.equal(st.devices.length,1);assert.equal(st.devices[0].device_id,A);assert.equal(st.devices[0].shift,null);assert.equal(st.devices[0].online,false);
  // A device waiting for a shift (no grant yet) still counts as online; a wrong device token does not.
  const waitGrant=token=>req("/device-agent/grant",{method:"POST",headers:J,body:JSON.stringify({device_id:A,token})});
  assert.equal((await waitGrant("9".repeat(64))).status,401);
  assert.equal((await (await req("/app/v1/state",{headers:H})).json()).devices[0].online,false);
  assert.equal((await waitGrant("4".repeat(64))).status,200);
  st=await (await req("/app/v1/state",{headers:H})).json();
  assert.equal(st.devices[0].online,true,"waiting device is online");
  assert.equal(st.requests.length,1);
  const r0=st.requests[0];assert.deepEqual([r0.client,r0.device_id,r0.hours,r0.phone],["Claude",A,1,true]);
  const decide=(id,decision)=>req("/app/v1/requests/"+id,{method:"POST",headers:H,body:JSON.stringify({decision})});
  assert.equal((await decide(r0.id,"maybe")).status,400);
  const d1=await (await decide(r0.id,"allow")).json();
  assert.equal(d1.state,"approved");assert.ok(d1.until>Date.now());
  assert.equal((await decide(r0.id,"deny")).status,409,"already decided");
  st=await (await req("/app/v1/state",{headers:H})).json();
  assert.equal(st.requests.length,0);assert.equal(st.devices[0].shift.scope,"terminal-session-android");
  // Close the shift, then open one directly from the app.
  const shift=(body,method="POST")=>req("/app/v1/devices/"+A+"/shift",{method,headers:H,body:body?JSON.stringify(body):undefined});
  assert.equal((await shift(null,"DELETE")).status,200);
  assert.equal((await (await req("/app/v1/state",{headers:H})).json()).devices[0].shift,null);
  assert.equal((await shift(null,"DELETE")).status,409,"nothing to close");
  assert.equal((await shift({hours:5})).status,400);
  await new Promise(r=>setTimeout(r,5));
  for(const bad of [{minutes:4},{minutes:721},{minutes:7.5},{minutes:"7"},{minutes:7,phone:"yes"}])assert.equal((await shift(bad)).status,400);
  const t7=Date.now(),s2=await (await shift({minutes:7,phone:true})).json();
  assert.equal(s2.scope,"terminal-session-android");assert.ok(Math.abs(s2.until-t7-7*60_000)<2000,"any length in minutes");
  assert.equal((await shift({hours:8})).status,409,"one shift at a time");
  // Another owner's device id is refused; the app listing shows the app and revocation stops it.
  assert.equal((await req("/app/v1/devices/55555555-5555-4555-8555-555555555555/shift",{method:"DELETE",headers:H})).status,404);
  assert.match(await (await req("/owner/apps",{headers:cookie})).text(),/Приложение Kassentra IDC.*Pixel/s);
  await req("/owner/apps",{method:"POST",headers:{...cookie,...F},body:form({app:"all"})});
  assert.equal((await req("/app/v1/state",{headers:H})).status,401);
});

test("extension stays in epoch, wakes owner, rate limits AI and respects STOP",async t=>{
  const {req,env,sqlite}=await setup(t);
  const {DeviceRegistry,deviceDigest}=await import("../worker/device-scope.js");
  const device_id="44444444-4444-4444-8444-444444444444",token="4".repeat(64);
  await new DeviceRegistry(env.DB).register(await sha256("owner"),device_id,await deviceDigest(token));
  const app="a".repeat(43),ai="at-5",expiry=Date.now()+600000;
  sqlite.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,expires,created) VALUES(?,'token','owner',?,?)").run(await sha256(app),expiry,Date.now());
  sqlite.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','client-claude','owner',?,0)").run(await sha256(ai),expiry);
  const send=(path,b,key=app)=>req(path,{headers:{"Content-Type":"application/json",Authorization:"Bearer "+key},method:b?"POST":"GET",body:JSON.stringify(b)});
  const state="/app/v1/state",base="/app/v1/devices/"+device_id+"/",extend=base+"extend";
  const ask=async(minutes=60)=> (await send("/mcp",{jsonrpc:"2.0",id:5,method:"tools/call",params:{name:"idc_request_extension",arguments:{device_id,minutes,reason:"finish"}}},ai)).json();
  const {until}=await (await send(base+"shift",{minutes:5})).json();
  assert.ok(until);
  assert.equal((await send(extend,{minutes:60},ai)).status,401);
  for(const minutes of [4,721,5.5,"60"])assert.equal((await send(extend,{minutes})).status,400);
  const seen=(await (await send(state)).json()).pending_hash;
  const held=send(state+"?wait=5&seen="+seen);
  const requestedAt=Date.now();
  assert.equal((await ask(241)).result.isError,true);
  assert.match(JSON.stringify(await ask()),/pending/);
  const woke=await (await held).json();
  assert.notEqual(woke.pending_hash,seen);
  assert.equal(woke.extensions.length,1);
  assert.ok(Date.now()-requestedAt<3000);
  assert.equal(sqlite.prepare("SELECT expires-created AS ttl FROM idc_extensions").get().ttl,600000);
  delete env.localPolls;
  const immediate=Date.now();
  await send(state+"?wait=5&seen="+woke.pending_hash);
  assert.ok(Date.now()-immediate<1000);
  const path="/app/v1/extensions/"+woke.extensions[0].id;
  assert.equal((await send(path,{decision:"allow"})).status,200);
  assert.match(JSON.stringify(await ask()),/approved/);
  assert.equal((await send(path,{decision:"allow"})).status,409);
  assert.equal((await send(extend,{minutes:720})).status,200);
  const grant=await (await send("/device-agent/grant",{device_id,token})).json();
  assert.equal(grant.shift_id,until);
  assert.ok(Math.abs(grant.grant_until-Date.now()-43200000)<3000);
  assert.equal((await send("/app/v1/stop",{})).status,200);
  assert.equal((await send(extend,{minutes:60})).status,409);
});

test("owner forms require CSRF, escape AI text and decide only the pinned request",async t=>{
  const {req,env,sqlite}=await setup(t);
  const {DeviceRegistry,deviceDigest}=await import("../worker/device-scope.js");
  const {LinuxGrant}=await import("../worker/linux-grant.js");
  const id="11111111-1111-4111-8111-111111111111",owner=await sha256("owner"),digest=await deviceDigest("1".repeat(64));
  await new DeviceRegistry(env.DB).register(owner,id,digest);
  const grant=new LinuxGrant(env.DB),epoch=Date.now()+300000;
  assert.ok(await grant.approve(owner,id,digest,1,epoch,"terminal-session"));
  const login=await req("/login",{method:"POST",headers:F,body:form({owner_key:KEY})});
  const cookie={cookie:login.headers.get("set-cookie").split(";")[0]};
  const {ask}=await import("../server/extensions.js");
  const args={device_id:id,minutes:30,reason:"<b>unsafe</b>"};
  const run=()=>ask(env.DB,"owner",owner,"AI",b64url(crypto.getRandomValues(new Uint8Array(32))),args);
  const [a,b]=await Promise.all([run(),run()]);
  assert.equal(a.id,b.id);
  const html=await (await req("/owner",{headers:cookie})).text();
  assert.match(html,/&lt;b&gt;unsafe/);
  const proofs=[...html.matchAll(/action="\/owner\/extend"><input type="hidden" name="csrf" value="([0-9]+[.][a-f0-9]+)"/g)].map(x=>x[1]);
  assert.equal(proofs.length,2);
  const submit=(csrf,rid,decision="deny")=>req("/owner/extend",{method:"POST",headers:{...F,...cookie},body:form({csrf,device:id,epoch,rid,decision,quick:60})});
  assert.equal((await submit("",a.id)).status,403);
  assert.equal((await submit(proofs[0],a.id)).status,403);
  assert.equal((await submit(proofs[1],a.id)).status,303);
  assert.equal((await run()).status,"denied");
  sqlite.prepare("UPDATE idc_extensions SET created=created-600001,expires=expires-600001").run();
  const next=await run();
  assert.notEqual(next.id,a.id);
  sqlite.prepare("UPDATE idc_extensions SET expires=? WHERE id=?").run(Date.now()-1,next.id);
  const {decide}=await import("../server/extensions.js");
  assert.equal((await decide(env.DB,"owner",owner,id,{decision:"allow"},next.id)).error,"expired");
  assert.equal((await ask(env.DB,"owner",owner,"AI","bad",{...args,reason:"x".repeat(201)})).error,"invalid_arguments");
  assert.equal((await submit(proofs[0],"")).status,303);
  assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_linux_journal WHERE op='owner_extend'").get().n,1);
  assert.equal((await grant.current(id,digest)).expires,epoch);
});

test("past original deadline the epoch still fences jobs and cannot be replaced",async t=>{
  const {env,sqlite,req}=await setup(t);
  const {DeviceRegistry,DeviceQueue,deviceDigest}=await import("../worker/device-scope.js");
  const {LinuxGrant}=await import("../worker/linux-grant.js");
  const {decide}=await import("../server/extensions.js");
  const id="11111111-1111-4111-8111-111111111111",owner=await sha256("owner"),token="1".repeat(64),digest=await deviceDigest(token);
  await new DeviceRegistry(env.DB).register(owner,id,digest);
  const grant=new LinuxGrant(env.DB),epoch=Date.now()-1000,end=Date.now()+360000;
  sqlite.prepare("INSERT INTO stage1b_linux_grant_epochs(device,owner,generation,granted,expires,scope,extended_until) VALUES(?,?,1,?,?,'terminal-session',?)").run(id,owner,epoch-300000,epoch,end);
  assert.equal(await grant.approve(owner,id,digest,1,end+60000,"terminal-session"),false);
  const q=new DeviceQueue(env.DB,undefined,undefined,"linux-read",epoch,end,env.IDC_DATA_KEY);
  await q.enqueue(owner,id,crypto.randomUUID(),"rdc_run",{command:"echo ok",background:true});
  const poll=grant_until=>req("/device-agent/poll",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({device_id:id,token,grant_until})});
  assert.equal((await poll(end)).status,401);
  const r=await poll(epoch);
  assert.equal(+r.headers.get("X-IDC-Deadline"),end);
  const {job}=await r.json();
  assert.ok(job.expires>Date.now());
  const updated=await decide(env.DB,"owner",owner,id,{minutes:20,shift_id:epoch});
  assert.equal(updated.state,"approved");
  assert.equal(await q.start(id,digest,job.id,job.lease),true);
  assert.equal(await grant.revoke(owner,id,digest,1,epoch),true);
  assert.equal((await decide(env.DB,"owner",owner,id,{minutes:30})).error,"no_extension");
});

test("C256 owner-only pairing wakes poll, limits guesses, rejects stale and competing decisions",async t=>{
  const {req,sqlite}=await setup(t);
  for(const owner of ["owner","other"])
    sqlite.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,expires,created) VALUES(?,'token',?,?,0)").run(await sha256(owner),owner,Date.now()+600000);
  sqlite.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access','ai','owner',?,0)").run(await sha256("ai"),Date.now()+600000);
  const send=(path,b,key="owner")=>req(path,{headers:{"Content-Type":"application/json",Authorization:"Bearer "+key},method:b?"POST":"GET",body:JSON.stringify(b)});
  const state="/app/v1/state",pair="/app/v1/devices/pair",reject="/app/v1/devices/reject";
  const device_id="0189d6a0-1b2c-4d3e-8f90-0123456789ab",body={device_id,short_code:"E7JN-YEX9",label:"Office"};
  const request={device_id,credential_digest:await sha256("kassentra-device-v1:"+"0123456789abcdef".repeat(4)),code_digest:await sha256("kassentra-pairing-v1:"+"fedcba9876543210".repeat(2))};
  const ask=async()=>assert.equal((await send("/device-pair/request",request)).status,202);
  const snapshot=async()=> (await send(state)).json();
  const before=await snapshot(),held=send(state+"?wait=5&seen="+before.pending_hash);
  await new Promise(resolve=>setTimeout(resolve,50));
  await ask();
  const st=await (await held).json();
  assert.notEqual(st.pending_hash,before.pending_hash);
  const [row]=st.pending_devices;
  assert.deepEqual(row,{device_id,short_code:body.short_code,expires:row.expires});
  for(const key of ["ai","other"]){
    for(const [path,b] of [[state,undefined],[pair,body],[reject,{device_id}]])
      assert.ok([401,403].includes((await send(path,b,key)).status));
  }
  assert.equal((await send(pair,{...body,label:"<>"})).status,400);
  for(let i=0;i<5;i++){
    await ask();
    assert.equal((await send(pair,{...body,short_code:"0000-0000"})).status,409);
    assert.equal((await snapshot()).pending_devices.length,i===4?0:1);
  }
  await ask();
  assert.equal((await send(reject,{device_id})).status,200);
  assert.equal((await send(pair,body)).status,409);
  await ask();
  sqlite.exec("UPDATE stage1b_device_pairing SET expires=0");
  assert.equal((await send(pair,body)).status,409);
  await ask();
  const results=await Promise.all([send(pair,body),send(pair,{...body,label:"Other"})]);
  assert.deepEqual(results.map(r=>r.status).sort(),[200,409]);
  const after=await snapshot();
  assert.equal(after.pending_devices.length,0);
  assert.equal(after.devices[0].label,results[0].ok?"Office":"Other");
  // C400: rename from the app: owner key only, own devices only, same label rules as pairing.
  const ren=(id,body,key="owner")=>req("/app/v1/devices/"+id+"/label",{method:"POST",headers:{Authorization:"Bearer "+key,"Content-Type":"application/json"},body:JSON.stringify(body)});
  for(const key of ["ai","other"])assert.ok([401,403].includes((await ren(device_id,{label:"X"},key)).status));
  for(const bad of [{label:"<b>"},{label:""},{label:"a".repeat(41)},{label:"Ok",extra:1},{name:"Ok"},{label:5}])assert.equal((await ren(device_id,bad)).status,400);
  assert.equal((await ren(device_id.replace("ab","ac"),{label:"X"})).status,404);
  assert.equal((await ren(device_id,{label:" Home PC "})).status,200);
  assert.equal((await snapshot()).devices[0].label,"Home PC");
  // C267: removal needs the owner's app, ends the shift and retires the key for good.
  const one="/app/v1/devices/"+device_id,del=(path,key)=>req(path,{headers:{Authorization:"Bearer "+key},method:"DELETE"});
  assert.equal((await send(one+"/shift",{minutes:60})).status,200);
  for(const key of ["ai","other"])assert.ok([401,403].includes((await del(one,key)).status));
  assert.ok((await snapshot()).devices[0].shift);
  assert.equal((await del("/app/v1/devices/"+device_id.replace("ab","ac"),"owner")).status,404);
  assert.equal((await del(one,"owner")).status,200);
  assert.deepEqual((await snapshot()).devices,[]);
  assert.equal((await del(one,"owner")).status,404);
  assert.equal((await send(one+"/shift",{minutes:60})).status,404);
  assert.equal((await send("/device-pair/request",request)).status,409);
});

test("C256 rolling limits survive rejection, exact retries do not consume quota",async t=>{
  const {req,sqlite}=await setup(t);
  const ask=i=>req("/device-pair/request",{method:"POST",headers:{"Content-Type":"application/json","CF-Connecting-IP":"spoofed"},
    body:JSON.stringify({device_id:String(i).padStart(8,"0")+"-1111-4111-8111-111111111111",credential_digest:String(i).padStart(64,"a"),code_digest:String(i).padStart(64,"b")})});
  for(let i=0;i<8;i++){
    assert.equal((await ask(i)).status,202);
    assert.equal((await ask(i)).status,202);
    sqlite.exec("DELETE FROM stage1b_device_pairing");
  }
  assert.equal((await ask(9)).status,429);
});
