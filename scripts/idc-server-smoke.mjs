#!/usr/bin/env node
// End-to-end check of a Kassentra IDC server as any MCP client would see it:
// discovery -> dynamic registration -> owner consent (key from a 0600 file) -> PKCE token ->
// tools/list -> idc_request_access. Prints no secrets.
//   node scripts/idc-server-smoke.mjs https://host  ~/.config/kassentra-idc-server/owner-key
import {readFileSync} from "node:fs";
const [base,keyFile]=process.argv.slice(2);
if(!base||!keyFile){console.error("usage: idc-server-smoke.mjs BASE_URL OWNER_KEY_FILE");process.exit(2)}
const key=readFileSync(keyFile,"utf8").trim();
const b64=b=>Buffer.from(b).toString("base64url");
const ok=(c,m)=>{if(!c){console.log("FAIL "+m);process.exit(1)}console.log("OK "+m)};
const anon=await fetch(base+"/mcp",{method:"POST"});
ok(anon.status===401&&/resource_metadata=/.test(anon.headers.get("www-authenticate")||""),"401 with resource metadata");
const as=await (await fetch(base+"/.well-known/oauth-authorization-server")).json();
ok(as.code_challenge_methods_supported?.includes("S256"),"authorization server metadata");
const redirect="http://127.0.0.1:9/cb";
const reg=await (await fetch(as.registration_endpoint,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({client_name:"IDC smoke",redirect_uris:[redirect]})})).json();
ok(reg.client_id,"dynamic registration");
const verifier=b64(crypto.getRandomValues(new Uint8Array(32)));
const challenge=b64(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier)));
const q={response_type:"code",client_id:reg.client_id,redirect_uri:redirect,code_challenge:challenge,code_challenge_method:"S256",state:"s1"};
const consent=await fetch(as.authorization_endpoint,{method:"POST",redirect:"manual",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({...q,owner_key:key,decision:"allow"})});
const loc=new URL(consent.headers.get("location")||"http://x/");
ok(consent.status===302&&loc.searchParams.get("code"),"owner consent -> code");
const tok=await (await fetch(as.token_endpoint,{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"authorization_code",code:loc.searchParams.get("code"),redirect_uri:redirect,client_id:reg.client_id,code_verifier:verifier})})).json();
ok(tok.access_token,"token (PKCE)");
const rpc=(method,params)=>fetch(base+"/mcp",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+tok.access_token,"Idempotency-Key":crypto.randomUUID()},body:JSON.stringify({jsonrpc:"2.0",id:1,method,params})}).then(r=>r.json());
const tools=(await rpc("tools/list",{})).result?.tools||[];
ok(tools.length>=30&&tools.some(t=>t.name==="idc_request_access"),"tools/list: "+tools.length+" tools");
const ra=(await rpc("tools/call",{name:"idc_request_access",arguments:{hours:1}})).result;
console.log("INFO idc_request_access: "+(ra?.isError?"error (expected without paired devices): ":"link issued: ")+(ra?.content?.[0]?.text||"").slice(0,90));
