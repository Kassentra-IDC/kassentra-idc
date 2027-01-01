import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import entry,{sha256} from "../server/entry.js";
import {openDatabase} from "../server/node.mjs";
import {DeviceRegistry,DeviceQueue,deviceDigest} from "../worker/device-scope.js";
import {LinuxGrant} from "../worker/linux-grant.js";

const O="https://idc.example.test",KEY="k".repeat(24),F={"Content-Type":"application/x-www-form-urlencoded"},CC="https://claude.ai/oauth/claude-code-client-metadata";
const form=o=>new URLSearchParams(o).toString();
async function setup(t){
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={IDC_DATA_KEY:btoa("k".repeat(32)),DB:db,KASSENTRA_LINUX_READ_MODE:"release",IDC_PUBLIC_ORIGIN:O,IDC_OWNER_KEY_SHA256:await sha256(KEY),KASSENTRA_LINUX_READ_CSRF_KEY:"c".repeat(64),IDC_FETCH_CLIENT_METADATA:"0"};
  return {sqlite,db,env,req:(path,init={})=>entry.fetch(new Request(O+path,{redirect:"manual",...init}),env,{waitUntil(){}})};
}
const verifier="v".repeat(50),challenge=createHash("sha256").update(verifier).digest("base64url");
const ask=redirect_uri=>({response_type:"code",client_id:CC,redirect_uri,code_challenge:challenge,code_challenge_method:"S256",state:"s",resource:O+"/mcp"});

test("C418: Claude Code signs in from any local port and gets a working token",async t=>{
  const {req}=await setup(t);
  for(const port of [3118,54545]){
    const q=ask(`http://localhost:${port}/callback`);
    assert.match(await (await req("/oauth/authorize?"+form(q))).text(),/<b>Claude Code<\/b>/);
    const r=await req("/oauth/authorize",{method:"POST",headers:F,body:form({...q,owner_key:KEY,decision:"allow"})});
    assert.equal(r.status,302);
    const back=new URL(r.headers.get("location"));assert.equal(back.origin+back.pathname,q.redirect_uri);
    const take=redirect_uri=>req("/oauth/token",{method:"POST",headers:F,body:form({grant_type:"authorization_code",code:back.searchParams.get("code"),redirect_uri,client_id:CC,code_verifier:verifier})});
    if(port===3118){const tok=await (await take(q.redirect_uri)).json();assert.ok(tok.access_token);}
    else assert.notEqual((await take("http://localhost:1/callback")).status,200,"the code belongs to the port that asked");
  }
});

test("C418: only the port of a loopback address is free",async t=>{
  const {req}=await setup(t);
  for(const bad of ["http://localhost:3118/other","http://localhost:3118/callback?x=1","https://localhost:3118/callback","http://localhost.evil.example:3118/callback","http://127.0.0.1.evil.example/callback",
    "http://evil@localhost:3118/callback","http://localhost:3118/callback#x","http://[::1]:3118/callback","http://10.0.0.5:3118/callback","https://evil.example/callback","javascript:alert(1)",""]){
    const r=await req("/oauth/authorize?"+form(ask(bad)));
    assert.equal(r.status===302,false,bad);assert.doesNotMatch(await r.text(),/<b>Claude Code<\/b>/,bad);
  }
  // an https client never gains a free port
  const q={...ask("https://claude.ai:8443/api/mcp/auth_callback"),client_id:"https://claude.ai/oauth/mcp-oauth-client-metadata"};
  assert.doesNotMatch(await (await req("/oauth/authorize?"+form(q))).text(),/<b>Claude<\/b>/);
});

test("C418: input of up to 16 KB into a running program is accepted, the size is still limited",async t=>{
  const {db,env}=await setup(t),A="99999999-9999-4999-8999-999999999999",token="9".repeat(64),owner=await sha256("owner"),digest=await deviceDigest(token);
  await new DeviceRegistry(db).register(owner,A,digest);
  const until=Date.now()+3600000,dev=(await new DeviceRegistry(db).auth(A,digest));
  assert.ok(await new LinuxGrant(db).approve(owner,A,digest,dev.generation,until,"terminal-session"));
  const q=new DeviceQueue(db,undefined,undefined,"linux-read",until,until,env.IDC_DATA_KEY);
  const post=(path,b)=>entry.fetch(new Request(O+path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({device_id:A,token,grant_until:until,...b})}),env,{waitUntil(){}});
  for(const [size,ok] of [[16385,true],[16386,false]]){
    const job=await q.enqueue(owner,A,crypto.randomUUID(),"rdc_process_input",{session_id:"s-"+"0".repeat(32),data:"x".repeat(16384),add_newline:true});
    assert.equal(job.kind,"job");
    const lease=await q.claim(A,digest);assert.ok(await q.start(A,digest,lease.id,lease.lease));
    const r=await post("/device-agent/result",{id:lease.id,lease:lease.lease,outcome:{bytes_written:size}});
    const j=await r.json();assert.equal(j.accepted===true,ok,size+" "+JSON.stringify(j));
  }
});
