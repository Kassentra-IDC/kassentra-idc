import {settle,keys,deviceReport,validOffer,check,exact,running,scopeNow} from "./permits.js";
import {seal,unseal} from "./data.js";
import {maskJournal} from "./journal-words.js";
import {deviceDigest} from "../worker/device-scope.js";
// Kassentra IDC server entry (Cloudflare Workers and self-hosted Node share this file).
// One MCP URL for any AI client: standard OAuth 2.1 (PKCE S256, dynamic registration or
// client metadata documents), owner web login, then the existing IDC worker behind it.
// The owner identity header is NEVER taken from the network: it is stripped from every
// request and set only after a valid OAuth bearer token or owner session.
import {issue as formProof,verify as verifyForm} from "../qa/owner-enrollment-entry.js";
import {extensionTool,ask,pending,decide,setPhone,phoneEnd,openAsked} from "./extensions.js";
import {DevicePairing,LABEL,shortCode,pairSource} from "../worker/device-pairing.js";
import idc from "../qa/linux-read-entry.js";
import {LinuxGrant} from "../worker/linux-grant.js";
import {DeviceRegistry,DeviceQueue} from "../worker/device-scope.js";
import {DevicePresence} from "../worker/device-presence.js";
import {CATEGORIES,DETAIL_MAX,classify,detailOf,modeOf,cleanRules,rulesOf,saveRules,cleanDeviceRules,deviceRulesOf,saveDeviceRules,deviceDenial} from "./safety.js";
import {requestTranslator,translator} from "./i18n.js";
import {ICON_PNG_B64} from "./icon.js";

const OWNER_HEADER="oai-authenticated-user-id";
const ACCESS_TTL=3600_000, REFRESH_TTL=30*86400_000, CODE_TTL=300_000, WEB_TTL=12*3600_000;
const MAX_CLIENTS=200;
const sec={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","Strict-Transport-Security":"max-age=31536000"};
const html={...sec,"Content-Type":"text/html; charset=utf-8",
  "Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://localhost:* http://127.0.0.1:*; base-uri 'none'; frame-ancestors 'none'"};
const esc=v=>String(v).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]);
const json=(v,status=200,extra={})=>Response.json(v,{status,headers:{...sec,...extra}});
const oauthError=(error,status=400,description)=>json({error,...(description?{error_description:description}:{})},status);
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
export const sha256=async s=>hex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)));
const b64url=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const random=(n=32)=>b64url(crypto.getRandomValues(new Uint8Array(n)));
function same(a,b){if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
const redirectOk=u=>{try{const x=new URL(u);return !x.hash&&(x.protocol==="https:"||(x.protocol==="http:"&&["localhost","127.0.0.1","[::1]"].includes(x.hostname)))}catch{return false}};
const changed=r=>r?.meta?.changes??r?.meta?.rows_written??0;

function origin(env,url){return env.IDC_PUBLIC_ORIGIN||url.origin}
async function ownerKeyOk(env,key){if(typeof key==="string")key=key.trim();return typeof key==="string"&&key.length>=16&&key.length<=200&&!!env.IDC_OWNER_KEY_SHA256&&same(await sha256(key),env.IDC_OWNER_KEY_SHA256)}

// C337 (audit): at most 5 wrong owner keys per address and 50 in all per 15 minutes; then the key is not even checked.
// C421: past the total only an address without a mistake may still try, so strangers cannot lock the owner out.
const LOGIN_WINDOW=15*60_000,LOGIN_PER_SOURCE=5,LOGIN_TOTAL=50,LOGIN_HARD=1000;
function loginSource(request){
  const h=request.headers;
  // C421: only a header set by the proxy in front counts: Cloudflare's own on Workers, otherwise the last
  // address (the one the tunnel added). IPv6 is counted by its /64 network.
  const ip=(request.cf?h.get("CF-Connecting-IP"):(h.get("X-Forwarded-For")||"").split(",").pop().trim())||"local";
  return (ip.includes(":")&&!ip.includes(".")?ip.split(":").slice(0,4).join(":")+"::":ip).slice(0,64);
}
async function ownerKeyGate(env,request,key){
  const now=Date.now(),src=loginSource(request);
  try{
    await env.DB.prepare("DELETE FROM idc_login_fail WHERE at<=?").bind(now-LOGIN_WINDOW).run();
    const r=await env.DB.prepare("SELECT (SELECT count(*) FROM idc_login_fail WHERE source=?) AS mine,(SELECT count(*) FROM idc_login_fail) AS total").bind(src).first();
    if(!r||r.mine>=LOGIN_PER_SOURCE||r.total>=LOGIN_TOTAL&&r.mine>0||r.total>=LOGIN_HARD)return "locked";
  }catch{return "locked"}
  if(await ownerKeyOk(env,key))return "ok";
  try{await env.DB.prepare("INSERT INTO idc_login_fail(source,at) VALUES(?,?)").bind(src,now).run()}catch{}
  return "wrong";
}
const ownerName=env=>env.IDC_OWNER_NAME||"owner";

// C418: a program on the owner's own computer listens on a new port each time, so for a loopback address the port is not
// compared (RFC 8252, 7.3). Scheme, host, path and query stay exact; every other address must match in full.
const loopback=u=>{try{const x=new URL(u);return x.protocol==="http:"&&["localhost","127.0.0.1","[::1]"].includes(x.hostname)&&!x.username&&!x.password&&!x.hash?x.hostname+x.pathname+x.search:null}catch{return null}};
const redirectAllowed=(list,uri)=>typeof uri==="string"&&(list.includes(uri)||(loopback(uri)!==null&&list.some(u=>loopback(u)===loopback(uri))));

// Fallback for well-known clients whose metadata host may refuse server-side fetches (bot protection).
// Redirects stay pinned to the client's own domain, so this cannot be used to impersonate it.
const KNOWN_CLIENTS={"https://claude.ai/oauth/mcp-oauth-client-metadata":{name:"Claude",redirect_uris:["https://claude.ai/api/mcp/auth_callback"]},
  "https://claude.ai/oauth/claude-code-client-metadata":{name:"Claude Code",redirect_uris:["http://localhost/callback","http://127.0.0.1/callback"]}};
// C421: metadata is read only from public web addresses, in small answers and not too often.
function publicHost(u){
  const h=u.hostname.toLowerCase();
  return u.port===""&&!u.username&&!u.password&&/^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(h)&&!/\.(?:local|localhost|internal|intranet|lan|home|arpa|test|invalid|onion)$/.test(h)&&!h.endsWith(".ts.net");
}
const METADATA_MAX=16384,metadataSeen=[],metadataCache=new Map();
async function metadataText(env,u){
  const now=Date.now(),old=metadataCache.get(u.href);
  if(old&&now-old.at<300_000)return old.value;
  while(metadataSeen.length&&now-metadataSeen[0]>60_000)metadataSeen.shift();
  if(metadataSeen.length>=20)return {status:429,text:""};
  metadataSeen.push(now);
  const headers={Accept:"application/json","User-Agent":"Kassentra-IDC/1 (+MCP client metadata)"};
  let value;
  if(env.fetchMetadata)value=await env.fetchMetadata(u,headers,METADATA_MAX);  // self-hosted: also checks the resolved address
  else{
    const r=await fetch(u,{headers,redirect:"error",signal:AbortSignal.timeout(5000)});
    let text="",size=0;const dec=new TextDecoder();
    if(r.ok&&r.body)for await(const part of r.body){size+=part.length;if(size>METADATA_MAX)return {status:200,text:""};text+=dec.decode(part,{stream:true})}
    value={status:r.status,text:text+dec.decode()};
  }
  if(metadataCache.size>=50)metadataCache.delete(metadataCache.keys().next().value);
  if(value.status===200)metadataCache.set(u.href,{at:now,value});
  return value;
}
async function client(env,id){
  if(typeof id!=="string"||id.length<8||id.length>512)return null;
  const row=await env.DB.prepare("SELECT id,name,redirect_uris,secret_digest FROM idc_oauth_clients WHERE id=?").bind(id).first();
  if(row)return {...row,redirect_uris:JSON.parse(row.redirect_uris)};
  // Client ID Metadata Document: the client_id is an https URL serving its own metadata.
  let u;try{u=new URL(id)}catch{return null}
  if(u.protocol!=="https:"||u.hash)return null;
  const known=KNOWN_CLIENTS[id]?{id,...KNOWN_CLIENTS[id],secret_digest:null,cimd:true}:chatgptClient(id);
  if(env.IDC_FETCH_CLIENT_METADATA==="0")return known;
  if(!publicHost(u))return known;
  try{
    const r=await metadataText(env,u);
    if(r.status!==200){console.log("IDC_CIMD_FETCH",r.status,u.hostname);return known;}
    const text=r.text;if(!text)return null;
    const m=JSON.parse(text);
    if(m.client_id!==id||!Array.isArray(m.redirect_uris)||!m.redirect_uris.length||m.redirect_uris.length>10||!m.redirect_uris.every(redirectOk))return null;
    return {id,name:String(m.client_name||u.hostname).slice(0,100),redirect_uris:m.redirect_uris,secret_digest:null,cimd:true};
  }catch(e){console.log("IDC_CIMD_FETCH_ERR",u.hostname,String(e?.name||e).slice(0,40));return known}
}
// C385: ChatGPT client ids are https://chatgpt.com/oauth/client.json or https://chatgpt.com/oauth/<callback>/client.json;
// their redirect is the fixed ChatGPT callback or https://chatgpt.com/connector/oauth/<callback>. Nothing else is accepted.
function chatgptClient(id){
  const m=/^https:\/\/chatgpt\.com\/oauth\/(?:([A-Za-z0-9_-]{4,64})\/)?client\.json$/.exec(id);
  if(!m)return null;
  const redirect_uris=["https://chatgpt.com/connector_platform_oauth_redirect"];
  if(m[1])redirect_uris.push("https://chatgpt.com/connector/oauth/"+m[1]);
  return {id,name:"ChatGPT",redirect_uris,secret_digest:null,cimd:true};
}

async function register(request,env){
  let m;try{const t=await request.text();if(t.length>8192)throw 0;m=JSON.parse(t)}catch{return oauthError("invalid_client_metadata")}
  const uris=m?.redirect_uris;
  if(!Array.isArray(uris)||!uris.length||uris.length>5||!uris.every(u=>typeof u==="string"&&u.length<=512&&redirectOk(u)))return oauthError("invalid_redirect_uri");
  const method=m.token_endpoint_auth_method||"none";
  if(!["none","client_secret_post","client_secret_basic"].includes(method))return oauthError("invalid_client_metadata","token_endpoint_auth_method");
  const n=(await env.DB.prepare("SELECT count(*) AS n FROM idc_oauth_clients").bind().first()).n;
  // C421: a full list gives up its oldest entry that nobody is signed in with.
  if(n>=MAX_CLIENTS&&!changed(await env.DB.prepare(`DELETE FROM idc_oauth_clients WHERE id=(SELECT c.id FROM idc_oauth_clients c
    WHERE c.created<? AND NOT EXISTS(SELECT 1 FROM idc_oauth_tokens t WHERE t.client=c.id AND t.revoked=0 AND t.expires>?)
    ORDER BY c.created LIMIT 1)`).bind(Date.now()-300_000,Date.now()).run()))return oauthError("temporarily_unavailable",503,"client limit");
  const id="idc-"+random(18),secret=method==="none"?null:random(32);
  const name=String(m.client_name||"MCP client").replace(/[\u0000-\u001f]/g,"").slice(0,100)||"MCP client";
  await env.DB.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,secret_digest,created) VALUES(?,?,?,?,?)").bind(id,name,JSON.stringify(uris),secret?await sha256(secret):null,Date.now()).run();
  return json({client_id:id,...(secret?{client_secret:secret,client_secret_expires_at:0}:{}),client_id_issued_at:Math.floor(Date.now()/1000),
    client_name:name,redirect_uris:uris,grant_types:["authorization_code","refresh_token"],response_types:["code"],token_endpoint_auth_method:method},201);
}

// script: optional inline script for this one page, allowed by a per-response nonce (other pages stay script-free).
function page(title,body,script,tr=translator("en")){const n=script?random(16):null;return new Response(`<!doctype html><html lang="${tr.lang}" dir="${tr.dir}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>body{font:16px system-ui,sans-serif;max-width:30rem;margin:2rem auto;padding:0 1rem;color:#1d1d1f}input,button{font:inherit;padding:.6rem;margin:.3rem 0;width:100%;box-sizing:border-box}button{cursor:pointer}.app{background:#f2f2f5;border-radius:.6rem;padding:.8rem}.no{background:#fff;border:1px solid #999}</style><h1>${esc(title)}</h1>${body}${script?`<script nonce="${n}">${script}</script>`:""}</html>`,{headers:script?{...html,"Content-Security-Policy":html["Content-Security-Policy"]+`; script-src 'nonce-${n}'`}:html})}

const AUTH_FIELDS=["response_type","client_id","redirect_uri","code_challenge","code_challenge_method","state","scope","resource"];
const keyForm=(hidden,tr)=>`<form method="post">${hidden}<input type="password" name="owner_key" autocomplete="current-password" placeholder="${tr.t("owner_key")}" required><button name="decision" value="allow">${tr.t("allow")}</button><button class="no" name="decision" value="deny" formnovalidate>${tr.t("deny")}</button></form>`;
async function authorize(request,env,url,base){
  const tr=requestTranslator(request),t=tr.t;
  const p=request.method==="POST"?Object.fromEntries(new URLSearchParams((await request.text()).slice(0,8192))):Object.fromEntries(url.searchParams);
  const c=await client(env,p.client_id);
  if(!c)return page(t("auth.error_title"),"<p>"+esc(t("auth.unknown_app"))+"</p>",null,tr);
  if(!redirectAllowed(c.redirect_uris,p.redirect_uri))return page(t("auth.error_title"),"<p>"+esc(t("auth.redirect_mismatch"))+"</p>",null,tr);
  const back=params=>{const u=new URL(p.redirect_uri);for(const [k,v] of Object.entries(params))u.searchParams.set(k,v);if(p.state)u.searchParams.set("state",p.state);u.searchParams.set("iss",base);return new Response(null,{status:302,headers:{...sec,Location:u.toString()}})};
  if(p.response_type!=="code")return back({error:"unsupported_response_type"});
  if(p.code_challenge_method!=="S256"||!/^[A-Za-z0-9._~-]{43,128}$/.test(p.code_challenge||""))return back({error:"invalid_request",error_description:"PKCE S256 required"});
  if(p.resource&&p.resource!==base+"/mcp"&&p.resource!==base)return back({error:"invalid_target"});
  const host=new URL(p.redirect_uri).host;
  const hidden=AUTH_FIELDS.filter(k=>p[k]!==undefined).map(k=>`<input type="hidden" name="${k}" value="${esc(p[k])}">`).join("");
  const head=`<p class="app"><b>${esc(c.name)}</b> (${t("auth.unverified")}) · ${esc(t("auth.return_to",{host}))}</p>`;
  if(request.method==="POST"){
    if(p.decision!=="allow")return back({error:"access_denied"});
    const gate=await ownerKeyGate(env,request,p.owner_key);
    if(gate!=="ok")return page(t("auth.consent_title"),head+"<p>"+esc(t(gate==="locked"?"login.locked":"auth.wrong_owner_key"))+"</p>"+keyForm(hidden,tr),null,tr);
    if(c.cimd&&!(await env.DB.prepare("SELECT id FROM idc_oauth_clients WHERE id=?").bind(c.id).first()))
      await env.DB.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,secret_digest,created) VALUES(?,?,?,NULL,?)").bind(c.id,c.name,JSON.stringify(c.redirect_uris),Date.now()).run();
    const code=random(32);
    await env.DB.prepare("INSERT INTO idc_oauth_codes(digest,client,redirect_uri,challenge,owner,expires) VALUES(?,?,?,?,?,?)").bind(await sha256(code),c.id,p.redirect_uri,p.code_challenge,ownerName(env),Date.now()+CODE_TTL).run();
    return back({code});
  }
  return page(t("auth.consent_title"),head+"<p>"+esc(t("auth.consent_text"))+"</p>"+keyForm(hidden,tr),null,tr);
}

// C421: every refresh token belongs to one sign-in ("family") that ends 90 days after the owner's consent.
const FAMILY_TTL=90*86400_000,REUSE_GRACE=60_000;
async function issue(env,clientId,owner,family=random(16),started=Date.now()){
  const access=random(32),refresh=random(32),now=Date.now(),end=started+FAMILY_TTL;
  const add=async(value,kind,ttl)=>env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created,family,started) VALUES(?,?,?,?,?,?,?,?)")
    .bind(await sha256(value),kind,clientId,owner,Math.min(now+ttl,end),now,family,started).run();
  await add(access,"access",ACCESS_TTL);await add(refresh,"refresh",REFRESH_TTL);
  return json({access_token:access,token_type:"Bearer",expires_in:Math.floor(Math.min(ACCESS_TTL,end-now)/1000),refresh_token:refresh,scope:"idc"});
}

async function token(request,env){
  const p=Object.fromEntries(new URLSearchParams((await request.text()).slice(0,8192)));
  let id=p.client_id,secret=p.client_secret;
  const basic=request.headers.get("authorization");
  if(basic?.startsWith("Basic ")){try{const [u,s]=atob(basic.slice(6)).split(":");id=decodeURIComponent(u);secret=decodeURIComponent(s)}catch{return oauthError("invalid_client",401)}}
  const c=await client(env,id);
  if(!c)return oauthError("invalid_client",401);
  if(c.secret_digest&&!(typeof secret==="string"&&same(await sha256(secret),c.secret_digest)))return oauthError("invalid_client",401);
  const now=Date.now();
  if(p.grant_type==="authorization_code"){
    if(typeof p.code!=="string"||typeof p.code_verifier!=="string"||!/^[A-Za-z0-9._~-]{43,128}$/.test(p.code_verifier))return oauthError("invalid_request");
    const d=await sha256(p.code);
    const row=await env.DB.prepare("SELECT redirect_uri,challenge,owner,expires FROM idc_oauth_codes WHERE digest=? AND client=?").bind(d,c.id).first();
    if(!row||row.expires<=now)return oauthError("invalid_grant");
    // C421: a request that does not prove it is the same app changes nothing.
    if(row.redirect_uri!==p.redirect_uri)return oauthError("invalid_grant");
    if(!same(b64url(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(p.code_verifier))),row.challenge))return oauthError("invalid_grant");
    // One-time: a replayed code revokes every token of that client.
    if(!changed(await env.DB.prepare("UPDATE idc_oauth_codes SET used=1 WHERE digest=? AND used=0 AND expires>?").bind(d,now).run())){
      await env.DB.prepare("UPDATE idc_oauth_tokens SET revoked=1 WHERE client=?").bind(c.id).run();return oauthError("invalid_grant")}
    return issue(env,c.id,row.owner);
  }
  if(p.grant_type==="refresh_token"){
    if(typeof p.refresh_token!=="string")return oauthError("invalid_request");
    const d=await sha256(p.refresh_token);
    const row=await env.DB.prepare("SELECT owner,revoked,expires,family,started,rotated FROM idc_oauth_tokens WHERE digest=? AND kind='refresh' AND client=?").bind(d,c.id).first();
    if(!row)return oauthError("invalid_grant");
    const family=row.family||random(16);
    if(row.revoked){
      // Used again later than a lost answer or two parallel requests explain: somebody else has a copy.
      if(row.rotated&&row.family&&now-row.rotated>REUSE_GRACE)await env.DB.prepare("UPDATE idc_oauth_tokens SET revoked=1 WHERE family=?").bind(row.family).run();
      return oauthError("invalid_grant");
    }
    const started=row.started??now;
    if(row.expires<=now||started+FAMILY_TTL<=now)return oauthError("invalid_grant");
    if(!changed(await env.DB.prepare("UPDATE idc_oauth_tokens SET revoked=1,rotated=?,family=?,started=? WHERE digest=? AND revoked=0").bind(now,family,started,d).run()))return oauthError("invalid_grant");
    return issue(env,c.id,row.owner,family,started);
  }
  return oauthError("unsupported_grant_type");
}

async function bearer(request,env){
  const a=request.headers.get("authorization");
  if(!a?.startsWith("Bearer ")||a.length>300)return null;
  return await env.DB.prepare("SELECT t.owner,t.client,c.name FROM idc_oauth_tokens t LEFT JOIN idc_oauth_clients c ON c.id=t.client WHERE t.digest=? AND t.kind='access' AND t.revoked=0 AND t.expires>?").bind(await sha256(a.slice(7)),Date.now()).first();
}
async function session(request,env){
  const m=(request.headers.get("cookie")||"").match(/(?:^|;\s*)idc_session=([A-Za-z0-9_-]{43})(?:;|$)/);
  if(!m)return null;
  return await env.DB.prepare("SELECT owner,digest FROM idc_oauth_tokens WHERE digest=? AND kind='web' AND revoked=0 AND expires>?").bind(await sha256(m[1]),Date.now()).first();
}
// Release mode resolves the device per request; the env "primary" is only a default. A fresh
// server has none yet: use the owner's first device, else an unregistered placeholder that
// authorizes nothing (device auth and grants never match it).
const PLACEHOLDER="00000000-0000-4000-8000-000000000000";
// Tags the journal row the queue creates for this request with the calling AI app.
function taggedDB(db,client){
  return {prepare(sql){
    const st=db.prepare(sql);
    if(!client||!sql.startsWith("INSERT OR IGNORE INTO stage1b_linux_journal("))return st;
    const wrap=args=>{const b=st.bind(...args);return {...b,first:(...x)=>b.first(...x),all:(...x)=>b.all(...x),
      run:async()=>{const r=await b.run();try{await db.prepare("UPDATE stage1b_linux_journal SET client=? WHERE id=? AND client IS NULL").bind(maskJournal(client).slice(0,100),args[args.length-1]).run()}catch{}return r}}};
    return {bind:(...args)=>wrap(args)};
  }};
}
async function envFor(env,owner,client){
  env={...env,IDC_SERVER:"1",sessionOwner:owner,DB:taggedDB(env.DB,client)};
  if(env.KASSENTRA_LINUX_READ_DEVICE)return env;
  const row=owner?await env.DB.prepare("SELECT device,digest FROM stage1b_active_devices WHERE owner=? ORDER BY device LIMIT 1").bind(await sha256(owner)).first():null;
  return {...env,KASSENTRA_LINUX_READ_DEVICE:row?.device??PLACEHOLDER,KASSENTRA_LINUX_READ_DIGEST:row?.digest??"0".repeat(64)};
}
async function forward(request,env,base,owner,client=null){
  const h=new Headers(request.headers);
  h.delete(OWNER_HEADER);h.delete("authorization");h.delete("cookie");
  if(owner)h.set(OWNER_HEADER,owner);
  const u=new URL(request.url);
  const body=["GET","HEAD"].includes(request.method)?undefined:request.body;
  return idc.fetch(new Request(base+u.pathname+u.search,{method:request.method,headers:h,body,...(body?{duplex:"half"}:{})}),await envFor(env,owner,client));
}


// ---- Long poll: an empty device poll/grant is held open (<=25 s) and re-run as soon as there is
// work, so a device costs ~3.5k requests/day instead of ~86k. Between attempts only cheap,
// unauthenticated "anything new?" probes run; every answer still comes from the authenticated route.
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function pause(ms,signal){
  return new Promise(resolve=>{
    const timer=setTimeout(done,ms);
    function done(){
      clearTimeout(timer);
      signal.removeEventListener("abort",done);
      resolve();
    }
    signal.addEventListener("abort",done,{once:true});
  });
}
async function longPoll(request,env,base,path){
  const poll=path==="/device-agent/poll";
  const wait=Math.min(25,Math.max(0,Number(request.headers.get("x-idc-wait"))||0))*1000;
  // Only the single-process SQLite host can enforce one waiter across all requests.
  if(!wait||(poll&&!env.localPolls))return forward(request,env,base,null);
  let deadline=Date.now()+wait;
  const text=await request.text();
  const again=()=>forward(new Request(request.url,{method:"POST",headers:request.headers,body:text}),env,base,null);
  const res=await again();
  if(res.status!==200)return res;
  const data=JSON.parse(text),device=data.device_id;
  if(typeof device!=="string"||device.length!==36)return res;
  const reply=await res.clone().json();
  if(poll?reply.job!==null:reply.grant_until!==null)return res;
  if(poll){
    if(env.localPolls.has(device))return res;
    const end=Number(res.headers.get("X-IDC-Deadline"))||data.grant_until;
    if(Number.isSafeInteger(end))deadline=Math.min(deadline,end-100);
    if(deadline<=Date.now()||request.signal.aborted)return res;
    env.localPolls.add(device);
  }
  try{
    while(!request.signal.aborted && Date.now()<deadline){
      await pause(Math.min(poll?250:1500,deadline-Date.now()),request.signal);
      if(request.signal.aborted)return res;
      const now=Date.now();
      if(now>=deadline){
        const final=await again();
        if(poll)final.headers.set("X-IDC-Waited","1");
        return final;
      }
      const woke=poll
        ?await env.DB.prepare("SELECT 1 AS x WHERE EXISTS(SELECT 1 FROM stage1b_linux_jobs WHERE device=? AND (state='pending' OR (state='leased' AND lease_until<=?)) AND expires>?) OR NOT EXISTS(SELECT 1 FROM stage1b_linux_grant_epochs WHERE device=? AND revoked=0 AND coalesce(extended_until,expires)>? AND granted<=?)").bind(device,now,now,device,now,now).first()
        :await env.DB.prepare("SELECT 1 AS x FROM stage1b_linux_grant_epochs WHERE device=? AND revoked=0 AND coalesce(extended_until,expires)>? AND granted<=? LIMIT 1").bind(device,now,now).first();
      if(woke&&!request.signal.aborted)return again();
    }
    return res;
  }finally{
    if(poll)env.localPolls.delete(device);
  }
}

// ---- Access requests: the AI asks, the owner approves with one tap on a link (works in every client).
const REQUEST_TOOL={name:"idc_request_access",title:"Request access to a device",
  description:"Ask the owner to open a shift on a device so you can work on it. Returns app or link instructions for 1, 8 or 12 hours, optionally with the phone via ADB. Show them to the owner, then check idc_get_access_status. Use when operations are denied because no shift is open.",
  inputSchema:{type:"object",additionalProperties:false,properties:{device_id:{type:"string",pattern:"^[0-9a-f-]{36}$",description:"Device to open: device_id from idc_list_devices. Omit for the primary device."},hours:{type:"integer",enum:[1,8,12],description:"How long to ask for, in hours."},phone:{type:"boolean",description:"true also asks for the Android phone over ADB. Default false."}},required:["hours"]},
  annotations:{readOnlyHint:false,destructiveHint:false,openWorldHint:false},
  // MCP Apps (C174): clients that render ui:// resources (ChatGPT) show the approval card in chat; others use the text link.
  _meta:{ui:{resourceUri:"ui://kassentra/access.html"},"openai/outputTemplate":"ui://kassentra/access.html"}};
const ACCESS_UI_URI="ui://kassentra/access.html",UI_MIME="text/html;profile=mcp-app";
// Static card: shows device/hours from the tool result and opens the owner's approval page. No secrets, no external scripts;
// approval itself stays on the owner page behind the owner key.
function accessUi(tr){
  const t=tr.t;
  const M={loading:t("access.card_loading"),open:t("access.card_open"),approved:t("access.card_approved"),approvedHours:t("access.card_approved_hours"),notApproved:t("access.card_not_approved"),closedHint:t("access.card_closed_hint"),declined:t("access.card_declined"),title:t("access.card_title"),device:t("access.card_device"),instructions:t("access.card_instructions",{allow:t("allow")}),phoneWith:t("phone_with")};
  const json=JSON.stringify(M).replace(/</g,String.fromCharCode(92)+"u003c");
  return `<!doctype html><html lang="${tr.lang}" dir="${tr.dir}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark">
<style>:root{color-scheme:light dark;--f:#111;--b:#fff}@media(prefers-color-scheme:dark){:root{--f:#eee;--b:#1f1f1f}}
:root[data-theme=light]{color-scheme:light;--f:#111;--b:#fff}:root[data-theme=dark]{color-scheme:dark;--f:#eee;--b:#1f1f1f}
body{font:15px system-ui,sans-serif;margin:0;padding:14px;color:var(--f);background:var(--b)}
.t{font-weight:600;margin:0 0 6px}.m{opacity:.75;margin:0 0 12px}button{font:inherit;font-weight:600;padding:10px 16px;border-radius:10px;border:0;background:#0a7d4f;color:#fff;width:100%}
a{display:block;margin-top:8px;font-size:13px;word-break:break-all;color:inherit;opacity:.7}</style></head>
<body><p class="t" id="t">Kassentra IDC</p><p class="m" id="m">${esc(t("access.card_loading"))}</p><button id="b" hidden>${esc(t("access.card_open"))}</button><a id="a" hidden target="_blank" rel="noopener"></a>
<script>
(function(){var M=${json};function T(k,v){var s=M[k]||"";if(v)for(var x in v)s=s.split("{"+x+"}").join(String(v[x]));return s}var url="",n=0;function $(i){return document.getElementById(i)}
function post(m){m.jsonrpc="2.0";try{parent.postMessage(m,"*")}catch(e){}}
var ready=false,closed=false,decided=false;function size(){if(ready&&!closed)post({method:"ui/notifications/size-changed",params:{height:document.body.scrollHeight}})}
function theme(c){if(c&&(c.theme==="dark"||c.theme==="light"))document.documentElement.setAttribute("data-theme",c.theme)}
function show(d){if(closed||decided)return;if(d&&typeof d.approved==="boolean"){decided=true;url="";var ok=d.approved===true;
 $("t").textContent=ok?(d.hours?T("approvedHours",{hours:d.hours}):M.approved):M.notApproved;
 $("m").textContent=ok?M.closedHint:M.declined;
 $("b").hidden=true;$("a").hidden=true;size();return}
 if(d&&d.instructions){
  url="";$("b").hidden=$("a").hidden=true;
  $("t").textContent=T("title",{device:d.device_label,hours:d.hours,phone:d.phone?M.phoneWith:""});
  $("m").textContent=d.instructions;size();return}
 if(!d||typeof d.approval_url!=="string"||d.approval_url.indexOf("https://")!==0)return;url=d.approval_url;
 $("t").textContent=T("title",{device:d.device_label||M.device,hours:d.hours,phone:d.phone?M.phoneWith:""});
 $("m").textContent=M.instructions;
 $("b").hidden=false;$("a").hidden=false;$("a").href=url;$("a").textContent=url;size()}
$("b").onclick=function(){if(!url||closed||decided)return;try{if(window.openai&&window.openai.openExternal){window.openai.openExternal({href:url});return}}catch(e){}
 post({id:++n,method:"ui/open-link",params:{url:url}})};
addEventListener("message",function(e){var m=e.data;if(e.source!==parent||!m||m.jsonrpc!=="2.0")return;
 if(m.method&&m.id!=null){
  if(m.method==="ui/resource-teardown"){closed=true;url="";$("b").hidden=$("a").hidden=true;post({id:m.id,result:{}})}
  else if(m.method==="ping")post({id:m.id,result:{}});
  else post({id:m.id,error:{code:-32601,message:"Method not found"}});
  return}
 if(closed)return;
 if(m.method==="ui/notifications/tool-result")show(m.params&&m.params.structuredContent);
 if(m.method==="ui/notifications/host-context-changed")theme(m.params);
 if(!ready&&m.id===1&&m.result&&!m.method){ready=true;theme(m.result.hostContext);post({method:"ui/notifications/initialized",params:{}});size()}});
function og(){try{show(window.openai&&window.openai.toolOutput)}catch(e){}}og();addEventListener("openai:set_globals",og);
post({id:++n,method:"ui/initialize",params:{protocolVersion:"2026-01-26",appInfo:{name:"Kassentra IDC access",version:"1"},appCapabilities:{}}})})();
</script></body></html>`;
}
function uiResource(id,method,params,tr=translator("en")){
  if(method==="resources/list")return rpc(id,{resources:[{uri:ACCESS_UI_URI,name:"access-card",title:"Access request",mimeType:UI_MIME}]});
  if(params?.uri!==ACCESS_UI_URI)return json({jsonrpc:"2.0",id,error:{code:-32002,message:"Resource not found"}});
  return rpc(id,{contents:[{uri:ACCESS_UI_URI,mimeType:UI_MIME,text:accessUi(tr),_meta:{ui:{prefersBorder:true,csp:{}},"openai/widgetDescription":"Shows how the owner can approve access in the app or on the web."}}]});
}
const rpc=(id,result)=>json({jsonrpc:"2.0",id,result});
const toolText=(id,text,data,isError=false)=>rpc(id,{content:[{type:"text",text}],...(data?{structuredContent:data}:{}),isError});
async function ownerDevices(env,ownerHash){
  const {results}=await env.DB.prepare("SELECT a.device,a.digest,a.generation,l.label FROM stage1b_active_devices a LEFT JOIN stage1b_device_labels l ON l.device=a.device AND l.owner=a.owner WHERE a.owner=? ORDER BY a.device").bind(ownerHash).all();
  return results;
}
const V26="2026-07-28",VERSIONS=[V26,"2025-11-25","2025-06-18","2025-03-26"];
const metaOf=msg=>{const m=msg?.params?._meta;return m&&typeof m==="object"?m:{}};
const isV26=(request,msg)=>metaOf(msg)["io.modelcontextprotocol/protocolVersion"]===V26||request.headers.get("mcp-protocol-version")===V26;
// ChatGPT (client "openai-mcp") declares url elicitation but answers it with -32600 "unsupported MCP input request" (C170 live test): it keeps the text link.
const canUrl=(msg,who)=>{const e=metaOf(msg)["io.modelcontextprotocol/clientCapabilities"]?.elicitation;
  const client=String(metaOf(msg)["io.modelcontextprotocol/clientInfo"]?.name||"");
  if(/^openai-mcp/i.test(client)||/^ChatGPT/i.test(String(who?.name||"")))return false;
  return !!(e&&typeof e==="object"&&e.url&&typeof e.url==="object")};
// MRTR retry of idc_request_access: requestState names our access request; it only reads that owner's own row, so tampering just fails.
async function accessRetry(env,base,who,id,params,t){
  const rid=String(params.requestState).slice(3);
  const r=/^[A-Za-z0-9_-]{43}$/.test(rid)?await env.DB.prepare("SELECT * FROM idc_access_requests WHERE id=? AND owner=?").bind(rid,who.owner).first():null;
  if(!r)return toolText(id,"This access request is unknown or expired. Call idc_request_access again.",null,true);
  const how={device_id:r.device,hours:r.hours,phone:!!r.android};
  if(r.state==="approved")return openedText(env,who.owner,id,how);
  if(r.state!=="pending")return toolText(id,"The owner declined this access request. Do not retry unless the owner asks.",{approved:false,...how},true);
  const instructions=await appInstructions(env,base,who.owner,r.device,null,t);
  if(instructions)return toolText(id,instructions,{instructions,...how,device_label:r.device});
  const act=params.inputResponses?.access?.action;
  if(act==="decline"||act==="cancel")return toolText(id,"The owner did not open the approval link. Ask whether they want to grant access, then call idc_request_access again.",{approved:false,...how},true);
  if(r.expires<Date.now())return toolText(id,"The approval link expired. Call idc_request_access again.",null,true);
  return toolText(id,"Not approved yet: the owner has to tap Allow on the approval page first. Ask them to do it, then call idc_get_access_status.",{approved:false,...how},true);
}
const OPENED={"terminal-session":"the computer","terminal-session-android":"the computer and the phone (ADB)","phone-session":"only the phone (ADB), the computer stays closed","workspace-read":"reading only"};
// The owner may have opened another access than the AI asked for, so the answer tells what is really open.
async function openedText(env,owner,id,how,hint=""){
  const d=(await ownerDevices(env,await sha256(owner))).find(x=>x.device===how.device_id);
  const cur=d&&await new LinuxGrant(env.DB).current(d.device,d.digest),left=cur?cur.deadline-Date.now():0;
  if(!OPENED[cur?.scope]||left<=0)return toolText(id,"The owner answered this request, but no access is open now. Check idc_get_access_status.",{approved:false,...how},true);
  const {hours,...rest}=how,asked=Math.abs(left-hours*3600_000)<300_000;
  return toolText(id,`The owner opened access to ${OPENED[cur.scope]} until ${new Date(cur.deadline).toISOString().slice(0,16)}Z (${Math.ceil(left/60000)} min left). Continue the task on device ${d.device}.${hint}`,
    {approved:true,...rest,...(asked?{hours}:{}),phone:["terminal-session-android","phone-session"].includes(cur.scope),scope:cur.scope,until:cur.deadline});
}
async function appInstructions(env,base,owner,device,label,t){
  if(!(await keys(env.DB,device))?.length)return null;
  const linked=await env.DB.prepare("SELECT 1 FROM idc_owner_apps WHERE owner=? AND kind='token' AND revoked=0 AND expires>? LIMIT 1").bind(owner,Date.now()).first();
  const url=base+"/owner/app-code";
  return (linked?"":t("access.link_app",{url})+" ")+t("access.in_app",{device:label||device,allow:t("allow")});
}
async function requestAccess(env,base,who,id,args,url,t){
  const a=args&&typeof args==="object"?args:{};
  if(Object.keys(a).some(k=>!["device_id","hours","phone"].includes(k))||![1,8,12].includes(a.hours)||(a.phone!==undefined&&typeof a.phone!=="boolean"))return toolText(id,"Invalid arguments: hours must be 1, 8 or 12.",null,true);
  if((await rulesOf(env.DB,who.owner)).stopped)return toolText(id,"STOPPED: the owner paused all AI access in the Kassentra IDC app. Do not ask again until the owner resumes it.",{stopped:true},true);
  const devices=await ownerDevices(env,await sha256(who.owner));
  const list=devices.map(d=>({device_id:d.device,label:d.label||d.device.slice(0,8)}));
  const d=a.device_id?devices.find(x=>x.device===a.device_id):devices.length===1?devices[0]:null;
  if(!d)return toolText(id,devices.length?"Choose a device_id: "+list.map(x=>x.label+" = "+x.device_id).join("; "):"No paired devices. The owner pairs one at "+base+"/owner.",{devices:list},true);
  const open=await new LinuxGrant(env.DB).current(d.device,d.digest);
  if(open&&(open.scope==="terminal-session-android"||open.scope==="terminal-session"&&!a.phone)&&open.deadline>Date.now())
    return openedText(env,who.owner,id,{device_id:d.device,hours:a.hours,phone:!!a.phone}," It was open already, no request was sent. For more time use idc_request_extension.");
  const rid=random(32),now=Date.now(),name=(who.name||"AI client").slice(0,100);
  if((await env.DB.prepare("SELECT count(*) AS n FROM idc_access_requests WHERE owner=? AND state='pending' AND expires>?").bind(who.owner,now).first()).n>=5)
    return toolText(id,"Several access requests already wait for the owner. Wait for an answer before asking again.",null,true);
  await env.DB.prepare("DELETE FROM idc_access_requests WHERE expires<?").bind(now-86400_000).run();
  await env.DB.prepare("INSERT INTO idc_access_requests(id,owner,device,hours,android,client_name,created,expires) VALUES(?,?,?,?,?,?,?,?)").bind(rid,who.owner,d.device,a.hours,a.phone?1:0,name,now,now+1800_000).run();
  const link=base+"/owner/access/"+rid;
  // C421: the owner's app has already shown this request. Wait for its answer instead of opening a second window in the chat.
  const app=await env.DB.prepare("SELECT 1 AS x FROM idc_owner_apps WHERE kind='token' AND owner=? AND revoked=0 AND expires>? AND last_used>? LIMIT 1").bind(who.owner,now,now-3600_000).first();
  if(app){
    const end=now+(env.IDC_ACCESS_HOLD_MS??CONFIRM_HOLD);let state="pending";
    while(true){
      state=(await env.DB.prepare("SELECT state FROM idc_access_requests WHERE id=?").bind(rid).first())?.state;
      if(state!=="pending"||Date.now()>=end)break;
      await sleep(Math.min(1500,end-Date.now()));
    }
    const how={device_id:d.device,hours:a.hours,phone:!!a.phone};
    if(state==="approved")return openedText(env,who.owner,id,how);
    if(state!=="pending")return toolText(id,"The owner declined this access request. Do not retry unless the owner asks.",{approved:false,...how},true);
    url=false;
  }
  const instructions=await appInstructions(env,base,who.owner,d.device,d.label,t);
  if(instructions)return toolText(id,instructions,{instructions,device_label:d.label||d.device,device_id:d.device,hours:a.hours,phone:!!a.phone,expires_in:1800});
  if(url)return rpc(id,{resultType:"input_required",inputRequests:{access:{method:"elicitation/create",params:{mode:"url",url:link,
    message:`${name} asks to work on ${d.label||d.device} for ${a.hours} h${a.phone?" with the phone (ADB)":""}. Open the link, sign in if asked, and tap Allow; then continue here.`}}},requestState:"v1."+rid});
  // The device name comes first so the AI reports the machine the request was actually made for (C173: ChatGPT named another one).
  const label=d.label||d.device.slice(0,8);
  return toolText(id,`Device: ${label} (${d.device}), ${a.hours} h${a.phone?", with phone (ADB)":""}.\nAsk the owner to open this link and approve (valid 30 minutes): ${link}\nThen call idc_get_access_status.`,{device_label:label,approval_url:link,device_id:d.device,hours:a.hours,phone:!!a.phone,expires_in:1800});
}
const CACHEABLE=["server/discover","tools/list","prompts/list","resources/list","resources/templates/list","resources/read"];
// 2026-07-28: every result carries resultType; list results carry cache hints; tools/list also gets the server-added tool.
async function v26Result(res,v26,msg){
  if(!v26)return res;
  try{
    const j=await res.clone().json();
    if(j&&j.result&&typeof j.result==="object"){
      if(!j.result.resultType)j.result.resultType="complete";
      if(msg?.method==="initialize"&&j.result.capabilities&&typeof j.result.capabilities==="object")j.result.capabilities.resources={};
      if(msg?.method==="tools/list"){if(Array.isArray(j.result.tools)&&!j.result.tools.some(t=>t.name===REQUEST_TOOL.name))j.result.tools.push(REQUEST_TOOL,extensionTool)}
      // C423: cache hints are required on every cacheable result; without them Claude refuses to draw the access card.
      if(CACHEABLE.includes(msg?.method)&&j.result.resultType==="complete"){j.result.ttlMs??=60000;j.result.cacheScope??="private"}
    }
    return json(j);
  }catch{return res}
}
// ---- A3 safety: STOP switch and owner confirmation of dangerous actions (rules in safety.js).
const CONFIRM_TTL=120_000,CONFIRM_HOLD=45_000,ALLOW_TTL=600_000;
import {internalName,publicName} from "../worker/device-worker.js";
import {CMD_MAX} from "../worker/device-scope.js";
async function resume(env,owner){if((await rulesOf(env.DB,owner)).stopped)await saveRules(env.DB,owner,{stopped:false})}
async function guard(env,who,msg,request){
  const op=publicName(msg.params.name),args=msg.params.arguments&&typeof msg.params.arguments==="object"?msg.params.arguments:{};
  const rules=await rulesOf(env.DB,who.owner);
  if(rules.stopped&&!["idc_get_access_status","idc_list_devices"].includes(op))
    return toolText(msg.id,"STOPPED: the owner pressed STOP in the Kassentra IDC app, all AI actions are paused. Do not retry or work around it; tell the owner and wait until they resume access.",{stopped:true},true);
  if(typeof args.device_id==="string"&&/^[0-9a-f-]{36}$/.test(args.device_id)){
    const why=deviceDenial(op,args,await deviceRulesOf(env.DB,who.owner,args.device_id));
    if(why)return toolText(msg.id,"DENIED by the owner's limits for this machine ("+why+(why==="read-only"?": only reading tools are allowed":why==="unavailable"?": the limits cannot be read right now, so nothing is allowed":why==="folder"?": file tools may use only the folders the owner allowed":": this kind of command is forbidden here")+"). It was not run. Do not work around it; ask the owner if you need it.",{denied:why},true);
  }
  const cats=classify(op,args,rules);
  if(!cats.length)return null;
  if(!env.IDC_DATA_KEY)return keyRequired(request);
  // C424: what the computer would refuse anyway is not shown to the owner for an answer.
  if(typeof args.command==="string"&&new TextEncoder().encode(args.command).length>CMD_MAX)
    return toolText(msg.id,"NOT RUN: a command may have at most 16 KB. Write the script to a workspace file with idc_write_file and run it, or split it.",{confirmation:"too_long"},true);
  const detail=detailOf(op,args);
  if(detail.length>DETAIL_MAX)return toolText(msg.id,"NOT RUN: this text needs the owner's confirmation but is too long to show in full. Split it into smaller steps.",{confirmation:"too_long"},true);
  // C421: an answer is good for this app and this access only.
  const access=async()=>typeof args.device_id==="string"?String((await env.DB.prepare("SELECT expires FROM stage1b_linux_authorized_devices_v3 WHERE device=? AND owner=?").bind(args.device_id,await sha256(who.owner)).first())?.expires??""):"";
  const epoch=await access();
  const h=await sha256([who.owner,who.client||who.name||"",epoch,internalName(op),JSON.stringify(args)].join("\n"));let now=Date.now();
  const take=()=>env.DB.prepare("UPDATE idc_confirmations SET state='used' WHERE id=(SELECT id FROM idc_confirmations WHERE owner=? AND args_hash=? AND state='allowed' AND expires>? ORDER BY created DESC LIMIT 1) RETURNING id").bind(who.owner,h,Date.now()).first();
  if(await take())return null;
  let row=await env.DB.prepare("SELECT id,expires FROM idc_confirmations WHERE owner=? AND args_hash=? AND state='pending' AND expires>? ORDER BY created DESC LIMIT 1").bind(who.owner,h,now).first();
  if(!row){
    const waiting=(await env.DB.prepare("SELECT count(*) AS n FROM idc_confirmations WHERE owner=? AND state='pending' AND expires>?").bind(who.owner,now).first()).n;
    if(waiting>=5)return toolText(msg.id,"NOT RUN: five actions already wait for the owner's answer. Wait for it before asking for more.",{confirmation:"busy"},true);
    row={id:random(32),expires:now+CONFIRM_TTL};
    await env.DB.prepare("DELETE FROM idc_confirmations WHERE expires<?").bind(now-86400_000).run();
    await env.DB.prepare("INSERT INTO idc_confirmations(id,owner,device,client,tool,detail,mode,categories,args_hash,created,expires,sealed) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
      .bind(row.id,who.owner,typeof args.device_id==="string"?args.device_id.slice(0,36):"",(who.name||"AI").slice(0,100),op.slice(0,64),await seal(env.IDC_DATA_KEY,row.id,"detail",detail),modeOf(op,args),JSON.stringify(cats),h,now,row.expires,1).run();
  }
  // Hold the call while the owner decides, so a quick tap on the phone needs no retry.
  const deadline=Math.min(now+CONFIRM_HOLD,row.expires);let state="pending";
  while(true){
    state=(await env.DB.prepare("SELECT state FROM idc_confirmations WHERE id=?").bind(row.id).first())?.state;
    if(state!=="pending"||Date.now()>=deadline)break;
    await sleep(Math.min(1500,deadline-Date.now()));
  }
  const what="This action ("+cats.join(", ")+") needs the owner's confirmation in the Kassentra IDC app";
  if(state==="allowed"&&await access()!==epoch)return toolText(msg.id,"NOT RUN: the access changed while the owner was answering. Ask again.",{confirmation:"expired"},true);
  if(state==="allowed"&&await take())return null;
  if(state==="denied"||state==="used")return toolText(msg.id,"DENIED: the owner refused this action. It was not run. Do not run it another way; ask the owner what to do instead.",{confirmation:"denied"},true);
  if(Date.now()>=row.expires){
    await env.DB.prepare("UPDATE idc_confirmations SET state='denied' WHERE id=? AND state='pending'").bind(row.id).run();
    return toolText(msg.id,"NOT CONFIRMED: the owner did not answer within 2 minutes, the action was not run. Ask the owner before trying again.",{confirmation:"expired"},true);
  }
  return toolText(msg.id,what+". The owner has been notified. Call the same tool again with exactly the same arguments: it will run as soon as the owner taps Allow (the request expires in "+Math.ceil((row.expires-Date.now())/1000)+" s).",{confirmation:"pending",expires:row.expires},true);
}
// C386: the icon clients show next to the server (MCP Implementation.icons, favicon).
const icons=base=>[{src:base+"/icon.png",mimeType:"image/png",sizes:["256x256"]}];
let iconBytes=null;
function iconResponse(request){
  iconBytes??=Uint8Array.from(atob(ICON_PNG_B64),c=>c.charCodeAt(0));
  return new Response(request.method==="HEAD"?null:iconBytes,{headers:{...sec,"Content-Type":"image/png","Cache-Control":"public, max-age=86400"}});
}
async function mcp(request,env,base,who){
  const text=await request.text();
  let msg;try{msg=JSON.parse(text)}catch{msg=null}
  const v26=isV26(request,msg);
  if(msg?.jsonrpc==="2.0"&&(["server/discover","tools/list","resources/list","resources/read"].includes(msg.method)||(msg.method==="tools/call"&&msg.params?.name==="idc_request_access")))
    try{console.log("IDC_CLIENT_CALL "+JSON.stringify({app:(who.name||"AI").slice(0,60),method:msg.method,v26,client:metaOf(msg)["io.modelcontextprotocol/clientInfo"]?.name||null,caps:metaOf(msg)["io.modelcontextprotocol/clientCapabilities"]||null}).slice(0,600))}catch{}
  if(msg?.jsonrpc==="2.0"&&msg.method==="server/discover")
    return rpc(msg.id,{resultType:"complete",supportedVersions:VERSIONS,capabilities:{tools:{},resources:{}},_meta:{"io.modelcontextprotocol/serverInfo":{name:"Kassentra IDC",version:"0.3.1-u3",icons:icons(base)}},ttlMs:300000,cacheScope:"private"});
  if(msg?.jsonrpc==="2.0"&&msg.method==="tools/call"&&msg.params?.name==="idc_request_access"){
    if(typeof msg.params.requestState==="string"&&msg.params.requestState.startsWith("v1."))return accessRetry(env,base,who,msg.id,msg.params,requestTranslator(request));
    return v26Result(await requestAccess(env,base,who,msg.id,msg.params.arguments,v26&&canUrl(msg,who),requestTranslator(request)),v26,msg);
  }
  if(msg?.jsonrpc==="2.0"&&(msg.method==="resources/list"||msg.method==="resources/read"))
    return v26Result(uiResource(msg.id,msg.method,msg.params,requestTranslator(request)),v26,msg);
  if(msg?.jsonrpc==="2.0"&&msg.method==="tools/call"&&typeof msg.params?.name==="string"){
    if(msg.params.name===extensionTool.name){
      const data=await ask(env.DB,who.owner,await sha256(who.owner),(who.name||"AI").slice(0,100),random(32),msg.params.arguments);
      if(data.status==="pending"){
        const device=msg.params.arguments.device_id;
        const d=(await ownerDevices(env,await sha256(who.owner))).find(x=>x.device===device);
        const instructions=await appInstructions(env,base,who.owner,device,d?.label,requestTranslator(request));
        if(instructions)data.instructions=instructions;
      }
      return v26Result(toolText(msg.id,JSON.stringify(data),data,!!data.error),v26,msg);
    }
    if(!env.IDC_DATA_KEY&&!["idc_get_access_status","idc_list_devices","idc_list_tasks","idc_cancel_task"].includes(publicName(msg.params.name)))return keyRequired(request);
    const held=await guard(env,who,msg,request);
    if(held)return v26Result(held,v26,msg);
  }
  // What each AI client can show in chat (elicitation forms/URLs); names and capability keys only, no secrets.
  if(msg?.method==="initialize")try{const p=msg.params||{};console.log("IDC_CLIENT_INIT "+JSON.stringify({app:(who.name||"AI").slice(0,60),client:String(p.clientInfo?.name||"").slice(0,60),version:String(p.clientInfo?.version||"").slice(0,30),protocol:String(p.protocolVersion||"").slice(0,20),caps:p.capabilities||{}}).slice(0,600))}catch{}
  const res=await forward(new Request(request.url,{method:"POST",headers:request.headers,body:text}),env,base,who.owner,(who.name||"AI").slice(0,100));
  if(v26&&res.status===200&&(res.headers.get("content-type")||"").includes("application/json"))return v26Result(res,true,msg);
  if(!["tools/list","initialize"].includes(msg?.method)||res.status!==200)return res;
  try{
    const j=await res.json();
    if(Array.isArray(j?.result?.tools))j.result.tools.push(REQUEST_TOOL,extensionTool);
    if(j?.result?.capabilities&&typeof j.result.capabilities==="object")j.result.capabilities.resources={};
    // The catalog tag must change with the server-added tool, so clients that cache tools by version refresh.
    if(j?.result?.serverInfo?.version)j.result.serverInfo.version+="-u3";
    if(j?.result?.serverInfo&&typeof j.result.serverInfo==="object")j.result.serverInfo.icons=icons(base);
    return json(j);
  }catch{return res}
}
async function accessPage(request,env,base,rid,s){
  const tr=requestTranslator(request),t=tr.t;
  const r=await env.DB.prepare("SELECT * FROM idc_access_requests WHERE id=? AND owner=?").bind(rid,s.owner).first();
  if(!r)return page(t("access.request_title"),"<p>"+esc(t("access.not_found"))+"</p>",null,tr);
  const ownerHash=await sha256(s.owner);
  const d=(await ownerDevices(env,ownerHash)).find(x=>x.device===r.device);
  const what=`<p class="app">${t("access.request_line",{client:`<b>${esc(r.client_name)}</b>`,device:`<b>${esc(d?.label||r.device)}</b>`,hours:r.hours,phone:r.android?t("access.phone_and"):""})}</p>`;
  if(r.state!=="pending")return page(t("access.request_title"),what+`<p>${r.state==="approved"?t("access.already_approved"):t("access.already_denied")}</p>`,null,tr);
  if(r.expires<Date.now()||!d)return page(t("access.request_title"),what+`<p>${t("access.expired")}</p>`,null,tr);
  if(request.method==="POST"){
    // Browsers send Origin "null" for forms under no-referrer; the SameSite=Strict session cookie is the CSRF guard.
    const o=request.headers.get("origin");if(o&&o!=="null"&&o!==base)return json({error:"origin_denied"},403);
    const p=Object.fromEntries(new URLSearchParams((await request.text()).slice(0,512)));
    if(p.decision!=="allow"){await env.DB.prepare("UPDATE idc_access_requests SET state='denied' WHERE id=? AND state='pending'").bind(rid).run();return page(t("access.request_title"),what+`<p>${t("access.denied")}</p>`,null,tr)}
    const until=Date.now()+r.hours*3600_000;
    const grant=new LinuxGrant(env.DB);
    if((await keys(env.DB,d.device))?.length)return permitError("permit_required");
    const ok=await openAsked(env.DB,grant,s.owner,ownerHash,d,until,!!r.android,rid);
    // C413: an access is open already and only the phone is missing: Allow adds the phone for the asked hours.
    const cur=ok||!r.android?null:await grant.current(d.device,d.digest);
    const added=cur?.scope==="terminal-session"&&cur.deadline>Date.now()?await setPhone(env.DB,s.owner,ownerHash,d.device,{minutes:r.hours*60,shift_id:cur.expires},rid):null;
    if(!ok&&!added?.phone_until)return page(t("access.request_title"),what+`<p>${t("access.shift_busy")}</p><p><a href="/owner">${t("owner_page_link")}</a></p>`,null,tr);
    const tz=env.KASSENTRA_OWNER_TZ||"Asia/Jerusalem";
    const when=esc(new Date(added?added.phone_until:until).toLocaleTimeString(tr.locale,{timeZone:tz,hour:"2-digit",minute:"2-digit",hour12:false}));
    const link=`<a href="/owner">${t("owner_page_link_inline")}</a>`;
    return page(t("access.opened_title"),what+`<p>${t("access.opened_until",{time:when})} ${t("access.close_hint",{link})}</p>`,null,tr);
  }
  const instructions=await appInstructions(env,base,s.owner,d.device,d.label,t);
  if(instructions)return page(t("access.request_title"),what+`<p>${esc(instructions)}</p><form method="post"><button class="no" name="decision" value="deny">${t("deny")}</button></form>`,null,tr);
  return page(t("access.request_title"),what+`<form method="post"><button name="decision" value="allow">${t("allow")}</button><button class="no" name="decision" value="deny">${t("deny")}</button></form>`,null,tr);
}


// ---- Connected AI apps: list and revoke (owner session).
async function appsPage(request,env,base,s){
  const tr=requestTranslator(request),t=tr.t;
  if(request.method==="POST"){
    const o=request.headers.get("origin");if(o&&o!=="null"&&o!==base)return json({error:"origin_denied"},403);
    const p=Object.fromEntries(new URLSearchParams((await request.text()).slice(0,1024)));
    if(typeof p.client==="string"&&p.client.length<=512)
      await env.DB.prepare("UPDATE idc_oauth_tokens SET revoked=1 WHERE client=? AND owner=? AND kind IN ('access','refresh')").bind(p.client,s.owner).run();
    if(p.app==="all")await env.DB.prepare("UPDATE idc_owner_apps SET revoked=1 WHERE owner=?").bind(s.owner).run();
    else if(typeof p.app==="string"&&/^[0-9a-f]{64}$/.test(p.app))await env.DB.prepare("UPDATE idc_owner_apps SET revoked=1 WHERE owner=? AND digest=? AND kind='token'").bind(s.owner,p.app).run();
  }
  const now=Date.now();
  const {results}=await env.DB.prepare("SELECT c.id,c.name,c.redirect_uris,MAX(t.created) AS last,SUM(t.revoked=0 AND t.expires>?) AS live FROM idc_oauth_clients c JOIN idc_oauth_tokens t ON t.client=c.id AND t.kind IN ('access','refresh') AND t.owner=? GROUP BY c.id ORDER BY last DESC").bind(now,s.owner).all();
  const tz=env.KASSENTRA_OWNER_TZ||"Asia/Jerusalem",fmt=new Intl.DateTimeFormat(tr.locale,{timeZone:tz,day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"});
  const rows=results.map(r=>{
    let host="";try{host=new URL(JSON.parse(r.redirect_uris)[0]||r.id).host}catch{}
    const bridge=r.id==="idc-bridge-chatgpt";
    return `<div class="app"><b>${esc(r.name)}</b>${host?" · "+esc(host):""}<br>${t("apps.last_signin",{time:esc(fmt.format(new Date(r.last)))})} · ${r.live?t("apps.connected"):t("apps.revoked")}${r.live?`<form method="post"><input type="hidden" name="client" value="${esc(r.id)}"><button class="no">${t("apps.revoke")}</button></form>${bridge?`<small>${t("apps.bridge_hint")}</small>`:""}`:""}</div><br>`;
  }).join("");
  const {results:apps}=await env.DB.prepare("SELECT digest,name,created,last_used FROM idc_owner_apps WHERE owner=? AND kind='token' AND revoked=0 AND expires>? ORDER BY created DESC LIMIT 20").bind(s.owner,now).all();
  const appRows=apps.map(a=>`<div class="app"><b>${t("apps.owner_app")}</b> · ${esc(a.name)}<br>${t("apps.connected_since",{time:esc(fmt.format(new Date(a.created)))})}${a.last_used?" · "+esc(t("apps.last_signin",{time:fmt.format(new Date(a.last_used))})):""}<form method="post"><input type="hidden" name="app" value="${esc(a.digest)}"><button class="no">${t("apps.disconnect")}</button></form></div><br>`).join("");
  return page(t("apps.title"),(rows||appRows?rows+appRows:`<p>${t("apps.none")}</p>`)+`<p><a href="/owner/app-code">${t("nav.connect_phone")}</a></p><p><a href="/owner">${t("owner_back_link")}</a></p>`,null,tr);
}


// ---- Owner app (Android, C175): a one-time code from /owner pairs the app once; its token works only on /app/v1/*.
// It is neither an AI token (bearer() accepts kind 'access' only) nor an owner web session (session() accepts 'web' only),
// and AI tokens cannot use /app/v1, so an AI can never approve its own access request.
const APP_TTL=90*86400_000,APP_MAX=365*86400_000,APP_CODE_TTL=600_000,CODE_ALPHA="ABCDEFGHJKLMNPQRSTUVWXYZ23456789",SHIFT_HOURS=[1,8,12];
const normCode=c=>typeof c==="string"?c.toUpperCase().replace(/[^A-Z0-9]/g,""):"";
const codeDigest=c=>sha256("app-code:"+normCode(c));
function newCode(){return Array.from(crypto.getRandomValues(new Uint8Array(10)),x=>CODE_ALPHA[x&31]).join("").replace(/^(.{5})/,"$1-")}
async function jsonBody(request,max=2048){
  try{
    const reader=request.body.getReader(),decoder=new TextDecoder("utf-8",{fatal:true});
    let text="",size=0;
    for(;;){
      const {done,value}=await reader.read();
      if(done)return JSON.parse(text+decoder.decode());
      if((size+=value.length)>max){void reader.cancel();return null}
      text+=decoder.decode(value,{stream:true});
    }
  }catch{return null}
}
const permitError=error=>json({error},error==="invalid_arguments"?400:409);
// Copy buttons: clipboard API, falling back to selecting the text for a manual copy.
function copyJs(tr){
  const selected=JSON.stringify(tr.t("copy.selected")).replace(/</g,String.fromCharCode(92)+"u003c");
  const copied=JSON.stringify(tr.t("copy.copied")).replace(/</g,String.fromCharCode(92)+"u003c");
  return 'document.querySelectorAll("[data-copy]").forEach(function(b){b.addEventListener("click",function(){var el=document.getElementById(b.dataset.copy),t=el.textContent,label=b.textContent;function sel(){var r=document.createRange();r.selectNodeContents(el);var x=getSelection();x.removeAllRanges();x.addRange(r);b.textContent='+selected+'}if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(t).then(function(){b.textContent='+copied+';setTimeout(function(){b.textContent=label},2000)},sel);else sel()})})';
}
async function appCodePage(request,env,base,s){
  const tr=requestTranslator(request),t=tr.t;
  if(request.method==="POST"){
    const o=request.headers.get("origin");if(o&&o!=="null"&&o!==base)return json({error:"origin_denied"},403);
    const code=newCode(),now=Date.now();
    await env.DB.prepare("DELETE FROM idc_owner_apps WHERE kind='code' AND expires<?").bind(now).run();
    await env.DB.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,created,expires) VALUES(?,'code',?,?,?)").bind(await codeDigest(code),s.owner,now,now+APP_CODE_TTL).run();
    return page(t("app_code.title"),`<p>${t("app_code.open_app")}</p><p>${t("app_code.server_address",{addr:`<b id="addr">${esc(base)}</b>`})}</p><button type="button" data-copy="addr">${t("app_code.copy_address")}</button><p>${t("app_code.code_line",{code:`<b><code id="pair">${code}</code></b>`})}</p><button type="button" data-copy="pair">${t("app_code.copy_code")}</button><p>${t("app_code.hint_one_time")}</p><p><a href="/owner/apps">${t("nav.connected_apps")}</a> · <a href="/owner">${t("owner_page_link")}</a></p>`,copyJs(tr),tr);
  }
  return page(t("app_code.title"),`<p>${t("app_code.once_hint")}</p><form method="post"><button>${t("app_code.get_code")}</button></form><p><a href="/owner">${t("owner_back_link")}</a></p>`,null,tr);
}
async function pairApp(request,env,base){
  const b=await jsonBody(request,1024);const code=normCode(b?.code);
  if(code.length!==10)return json({error:"invalid_code"},403);
  const now=Date.now();
  const row=await env.DB.prepare("UPDATE idc_owner_apps SET revoked=1 WHERE digest=? AND kind='code' AND revoked=0 AND expires>? RETURNING owner").bind(await codeDigest(code),now).first();
  if(!row)return json({error:"invalid_code"},403);
  const token=random(32),name=String(b?.name||"").replace(/[\u0000-\u001f\u007f]/g,"").trim().slice(0,60)||"Android";
  await env.DB.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,name,created,expires,rolling) VALUES(?,'token',?,?,?,?,1)").bind(await sha256(token),row.owner,name,now,now+APP_TTL).run();
  return json({token,server:"Kassentra IDC",origin:base});
}
// C396 (audit): before the app sends its token to a changed server address, the new address proves that it
// is the same server: it knows the token's digest. The app sends a 32-hex prefix of that digest and a nonce and
// gets back HMAC-SHA256(digest, nonce). Nothing here authenticates anybody or reveals the digest.
async function appProve(request,env){
  const b=await jsonBody(request);
  if(!b||Object.keys(b).sort().join(",")!=="id,nonce"||!/^[0-9a-f]{32}$/.test(b.id)||!/^[0-9a-f]{64}$/.test(b.nonce))return json({error:"invalid_arguments"},400);
  const rows=(await env.DB.prepare("SELECT digest FROM idc_owner_apps WHERE digest>=? AND digest<? AND kind='token' AND revoked=0 AND expires>? LIMIT 2").bind(b.id,b.id+"g",Date.now()).all()).results||[];
  if(rows.length!==1)return json({error:"unknown"},404);
  const k=await crypto.subtle.importKey("raw",new TextEncoder().encode(rows[0].digest),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  return json({proof:hex(await crypto.subtle.sign("HMAC",k,new TextEncoder().encode(b.nonce)))});
}
async function appAuth(request,env){
  const a=request.headers.get("authorization");
  if(!a?.startsWith("Bearer ")||a.length>100)return null;
  const d=await sha256(a.slice(7)),now=Date.now();
  return env.DB.prepare(`UPDATE idc_owner_apps SET last_used=?,expires=CASE WHEN rolling=1 THEN min(created+?,max(expires,?)) ELSE expires END
    WHERE digest=? AND kind='token' AND revoked=0 AND expires>? AND owner=? RETURNING owner`)
    .bind(now,APP_MAX,now+APP_TTL,d,now,ownerName(env)).first();
}
const unpaired=`FROM stage1b_device_pairing p WHERE p.expires>?
  AND NOT EXISTS(SELECT 1 FROM stage1b_device_credentials c WHERE c.device=p.device)`;
// A single snapshot for all pending items and the ten-minute reminder threshold.
async function pendingHash(env,owner,hash){
  const now=Date.now();
  const {results}=await env.DB.prepare(`SELECT 'access:'||id AS event FROM idc_access_requests
    WHERE owner=? AND state='pending' AND expires>?
    UNION ALL SELECT 'pair:'||p.device||':'||p.expires ${unpaired}
    UNION ALL SELECT 'confirm:'||id FROM idc_confirmations WHERE owner=? AND state='pending' AND expires>?
    UNION ALL SELECT 'extend:'||r.id FROM idc_extensions r JOIN stage1b_linux_authorized_devices_v3 a
      ON a.device=r.device AND a.generation=r.generation AND a.expires=r.epoch
      WHERE r.owner=? AND r.state='pending' AND r.expires>?
    UNION ALL SELECT 'shift:'||device||':'||expires||':'||deadline||':'||(deadline<=?)
      FROM stage1b_linux_authorized_devices_v3 WHERE owner=? ORDER BY event`)
    .bind(owner,now,now,owner,now,owner,now,now+600000,hash).all();
  // A query of its own: D1 takes at most five parts in one compound SELECT.
  const left=(await env.DB.prepare("SELECT 'left:'||device||':'||epoch AS event FROM idc_leftovers WHERE owner=? AND seen=0 ORDER BY event").bind(hash).all()).results;
  return sha256([...results,...left].map(r=>r.event).join("|"));
}
const formKeys=env=>({KASSENTRA_OWNER_ENROLL_CSRF_KEY:env.KASSENTRA_LINUX_READ_CSRF_KEY});
async function extensionPage(env,s,tr=translator("en")){
  const t=tr.t;
  const hash=await sha256(s.owner),grant=new LinuxGrant(env.DB);
  const requests=await pending(env.DB,s.owner,Date.now());
  let html="";
  for(const d of await ownerDevices(env,hash)){
    const cur=await grant.current(d.device,d.digest);
    if(!cur?.scope.startsWith("terminal-session")&&cur?.scope!=="phone-session")continue;
    const start=async rid=>{
      const csrf=await formProof(formKeys(env),s.digest,d.device,"extend:"+rid,cur.expires);
      return `<form method="post" action="/owner/extend"><input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="device" value="${d.device}"><input type="hidden" name="epoch" value="${cur.expires}">
        <input type="hidden" name="rid" value="${rid}">`;
    };
    html+=`<section><h2>${t("extend.heading",{device:esc(d.label||d.device)})}</h2>${await start("")}
      <p>${t("extend.new_term_hint")}</p>
      <button name="quick" value="15">${t("extend.quick_15")}</button><button name="quick" value="60">${t("extend.quick_60")}</button>
      <button name="quick" value="240">${t("extend.quick_240")}</button>
      <input type="number" min="5" max="720" name="minutes" placeholder="${esc(t("extend.minutes_placeholder"))}"><button>${t("extend.button")}</button></form>`;
    for(const r of requests.filter(x=>x.device_id===d.device))
      html+=`${await start(r.id)}<p>${t("extend.request_line",{client:esc(r.client),minutes:r.minutes,reason:esc(r.reason)})}</p>
        <button name="decision" value="allow">${t("extend.button")}</button><button name="decision" value="deny">${t("extend.no")}</button></form>`;
    html+="</section>";
  }
  return html;
}
async function extensionForm(request,env,base,s){
  const tr=requestTranslator(request),t=tr.t;
  const origin=request.headers.get("origin");
  const site=request.headers.get("sec-fetch-site");
  if(site&&site!=="same-origin"&&site!=="none")return json({error:"csrf"},403);
  if(!request.headers.get("content-type")?.startsWith("application/x-www-form-urlencoded"))return json({error:"form"},400);
  const p=new URLSearchParams((await request.text()).slice(0,2048));
  const device=p.get("device"),epoch=Number(p.get("epoch")),rid=p.get("rid");
  if((origin&&origin!=="null"&&origin!==base)||
    !await verifyForm(formKeys(env),s.digest,device,"extend:"+rid,epoch,p.get("csrf")))return json({error:"csrf"},403);
  const result=await decide(env.DB,s.owner,await sha256(s.owner),device,
    {shift_id:epoch,minutes:Number(p.get("quick")||p.get("minutes")),decision:p.get("decision")},rid||null);
  if(result.error==="permit_required")return permitError(result.error);
  if(result.error)return page(t("extend.error_title"),`<p>${t("extend.error_text")}</p><a href="/owner">${t("back_link")}</a>`,null,tr);
  return new Response(null,{status:303,headers:{...sec,Location:"/owner"}});
}
async function appApi(request,env,path,owner){
  if(env.IDC_SERVER!=="1"||owner!==ownerName(env))return json({error:"forbidden"},403);
  const priorStop=request.method==="POST"&&path.endsWith("/shift")?
    await env.DB.prepare("SELECT updated FROM idc_owner_safety WHERE owner=? AND stopped=1").bind(owner).first():null;
  const ownerHash=await sha256(owner);
  if(request.method==="POST"&&["/app/v1/devices/pair","/app/v1/devices/reject"].includes(path)){
    const b=await jsonBody(request),pair=path.endsWith("/pair");
    const label=pair&&typeof b?.label==="string"?b.label.trim():null;
    if(!b||Object.keys(b).sort().join(",")!==(pair?"device_id,label,short_code":"device_id")||
      (pair&&(!label||!LABEL.test(label))))return json({error:"invalid_arguments"},400);
    const ok=await new DevicePairing(env.DB).decide(ownerHash,b.device_id,b.short_code,label);
    return ok?json({state:pair?"paired":"rejected"}):json({error:"invalid_pairing"},409);
  }
  if(path==="/app/v1/state"&&request.method==="GET"){
    const q=new URL(request.url).searchParams,wait=Math.min(25,Math.max(0,Number(q.get("wait"))||0))*1000,seen=q.get("seen")||"";
    if(env.localPolls&&wait&&/^[0-9a-f]{64}$/.test(seen)){
      const deadline=Date.now()+wait;
      while(!request.signal.aborted&&Date.now()<deadline&&await pendingHash(env,owner,ownerHash)===seen)
        await pause(Math.min(500,Math.max(1,deadline-Date.now())),request.signal);
      if((await appAuth(request,env))?.owner!==owner)return json({error:"unauthorized"},401);
    }
  }
  const now=Date.now(),grant=new LinuxGrant(env.DB);
  const devices=await ownerDevices(env,ownerHash);
  const offer=path.match(/^\/app\/v1\/devices\/([0-9a-f-]{36})\/owner-key$/);
  if(offer&&request.method==="PUT"){
    if(!devices.some(d=>d.device===offer[1]))return json({error:"not_found"},404);
    const b=await jsonBody(request);
    if(!await validOffer(b))return json({error:"invalid_arguments"},400);
    const {spki,name,by}=b;
    await env.DB.prepare("INSERT INTO idc_keys(device,offer) VALUES(?,?) ON CONFLICT(device) DO UPDATE SET offer=excluded.offer")
      .bind(offer[1],JSON.stringify({spki,name,by:by&&{key:by.key,sig:by.sig}})).run();
    return json({stored:true});
  }
  if(path==="/app/v1/leftovers/seen"&&request.method==="POST"){
    const b=await jsonBody(request);
    if(typeof b?.device_id!=="string"||!Number.isSafeInteger(b.epoch))return json({error:"invalid_arguments"},400);
    await env.DB.prepare("UPDATE idc_leftovers SET seen=1,changes='[]' WHERE owner=? AND device=? AND epoch=?").bind(ownerHash,b.device_id,b.epoch).run();
    return new Response(null,{status:204,headers:sec});
  }
  if(path==="/app/v1/pairing/window"&&request.method==="POST"){
    const b=await jsonBody(request),hash=b?.short_code_hash;
    if(typeof hash!=="string"||!/^[a-f0-9]{64}$/.test(hash))return json({error:"invalid_arguments"},400);
    await env.DB.prepare("DELETE FROM idc_pair_window WHERE expires<=?").bind(now).run();
    await env.DB.prepare("INSERT OR REPLACE INTO idc_pair_window VALUES(?,?)").bind(hash,now+600000).run();
    return json({until:now+600000});
  }
  // What the AI did on one of the owner's machines: the owner's own journal, newest first. Results are codes, the app words them.
  // C326: the device service bundle this self-hosted server keeps, for "Update the service" (Cloudflare has none).
  if(path==="/app/v1/device-bundle"&&request.method==="GET"){
    const win=new URL(request.url).searchParams.get("os")==="windows";
    const b=typeof env.deviceBundle==="function"?env.deviceBundle(win?"windows":"linux"):null;
    if(!b)return json({error:"not_available"},404);
    return new Response(b.bytes,{status:200,headers:{"Content-Type":win?"application/octet-stream":"application/gzip","Cache-Control":"no-store","X-IDC-Bundle-Name":b.name,"X-IDC-Bundle-Sha256":b.sha256,...(b.signature?{"X-IDC-Bundle-Signature":b.signature}:{}),"X-Content-Type-Options":"nosniff"}});
  }
  if(path==="/app/v1/journal"&&request.method==="GET"){
    const search=new URL(request.url).searchParams,id=search.get("device")||"";
    if(!devices.some(d=>d.device===id))return json({error:"unknown_device"},404);
    // One access only: the review of what was left after it.
    const epoch=/^\d{1,16}$/.test(search.get("epoch")||"")?Number(search.get("epoch")):null;
    const rows=await new DeviceQueue(env.DB,undefined,undefined,"linux-read").journal(ownerHash,id,100,epoch);
    const code=r=>r==="{running}"||r==="выполняется"?"running":r==="{no_result}"||r==="без результата"?"no_result":typeof r==="string"?r.slice(0,40):"unknown";
    return json({entries:rows.map(r=>({created:r.created,op:publicName(r.op),summary:typeof r.summary==="string"?r.summary.slice(0,300):"",
      ...(r.client?{client:String(r.client).slice(0,100)}:{}),result:code(r.result)}))});
  }
  if(path==="/app/v1/state"&&request.method==="GET"){
    const pending_hash=await pendingHash(env,owner,ownerHash);
    const presence=Object.fromEntries((await new DevicePresence(env.DB).list(ownerHash)).map(p=>[p.device_id,p]));
    const out=[];
    for(const d of devices){
      const cur=await grant.current(d.device,d.digest);
      // A device holds its long poll ~25 s between contacts (measured C175), so "online" for the app means contact within 60 s.
      const last=presence[d.device]?.last_contact_ms??null;
      const {permit_issued}=await env.DB.prepare("SELECT max(json_extract(permit,'$.issued')) AS permit_issued FROM stage1b_linux_grant_epochs WHERE owner=? AND device=? AND permit IS NOT NULL").bind(ownerHash,d.device).first();
      out.push({device_id:d.device,permit_issued,owner_keys:await keys(env.DB,d.device),label:d.label||d.device.slice(0,8),online:Number.isSafeInteger(last)&&now-last>=0&&now-last<=60_000,last_contact:last,
        shift:cur&&cur.deadline>now?{until:cur.deadline,shift_id:cur.expires,scope:cur.scope,phone:["terminal-session-android","phone-session"].includes(cur.scope),phone_only:cur.scope==="phone-session",phone_until:phoneEnd(cur,now),readonly:cur.scope==="workspace-read"}:null,
        rules:await deviceRulesOf(env.DB,owner,d.device)});
    }
    const {results}=await env.DB.prepare("SELECT id,client_name,device,hours,android,created,expires FROM idc_access_requests WHERE owner=? AND state='pending' AND expires>? ORDER BY created DESC LIMIT 20").bind(owner,now).all();
    const label=id=>devices.find(x=>x.device===id)?.label||id.slice(0,8);
    const conf=(await env.DB.prepare("SELECT id,client,device,tool,detail,sealed,mode,categories,created,expires FROM idc_confirmations WHERE owner=? AND state='pending' AND expires>? ORDER BY created DESC LIMIT 20").bind(owner,now).all()).results;
    const rules=await rulesOf(env.DB,owner);
    const rows=await env.DB.prepare("SELECT p.* "+unpaired+" ORDER BY p.expires").bind(now).all();
    const pending_devices=await Promise.all(rows.results.map(async row=>({
      device_id:row.device,short_code:await shortCode(row),expires:row.expires
    })));
    for(const c of conf)if(c.sealed)c.detail=env.IDC_DATA_KEY?await unseal(env.IDC_DATA_KEY,c.id,"detail",c.detail):requestTranslator(request)("data.required");
    const leftovers=(await env.DB.prepare("SELECT device AS device_id,epoch,ended,changes,created FROM idc_leftovers WHERE owner=? AND seen=0 ORDER BY created LIMIT 50").bind(ownerHash).all()).results;
    for(const item of leftovers)item.changes=JSON.parse(await unseal(env.IDC_DATA_KEY,item.device_id+":"+item.epoch,"changes",item.changes).catch(()=>"[]"));
    return json({...(env.IDC_DATA_KEY?{}:{warning:requestTranslator(request)("data.required")}),leftovers,phone_only:true,pending_devices,devices:out,requests:results.map(r=>({id:r.id,client:r.client_name,device_id:r.device,device_label:label(r.device),hours:r.hours,phone:!!r.android,created:r.created,expires:r.expires})),
      confirmations:conf.map(c=>({id:c.id,client:c.client,device_id:c.device,device_label:c.device?label(c.device):"",tool:c.tool,detail:c.detail,mode:c.mode,categories:JSON.parse(c.categories),created:c.created,expires:c.expires})),
      stopped:rules.stopped,safety:{off:rules.off,custom:rules.custom,categories:[...CATEGORIES.map(c=>({id:c.id,name:c.ru})),{id:"custom",name:"Свои слова"}]},
      pending_hash,now,extensions:(await pending(env.DB,owner,now)).map(r=>({...r,device_label:label(r.device_id)}))});
  }
  const direct=path.match(/^\/app\/v1\/devices\/([0-9a-f-]{36})\/extend$/);
  const extension=path.match(/^\/app\/v1\/extensions\/([A-Za-z0-9_-]{43})$/);
  if((direct||extension)&&request.method==="POST"){
    const result=await decide(env.DB,owner,ownerHash,direct?.[1],await jsonBody(request),extension?.[1]);
    return json(result,result.error==="invalid_arguments"?400:result.error?409:200);
  }
  // C413: add the phone to an open access for a time of its own, or take it away.
  const phoneOf=path.match(/^\/app\/v1\/devices\/([0-9a-f-]{36})\/phone$/);
  if(phoneOf&&request.method==="POST"){
    if(!devices.some(d=>d.device===phoneOf[1]))return json({error:"not_found"},404);
    const result=await setPhone(env.DB,owner,ownerHash,phoneOf[1],await jsonBody(request));
    return json(result,result.error==="invalid_arguments"?400:result.error?409:200);
  }
  let m=path.match(/^\/app\/v1\/requests\/([A-Za-z0-9_-]{43})$/);
  if(m&&request.method==="POST"){
    const b=await jsonBody(request);if(!["allow","deny"].includes(b?.decision))return json({error:"bad_decision"},400);
    // On approval the owner may add the phone (ADB) to what the AI asked for; never the other way round from the AI side.
    if(b.phone!==undefined&&typeof b.phone!=="boolean")return json({error:"bad_request"},400);
    const r=await env.DB.prepare("SELECT * FROM idc_access_requests WHERE id=? AND owner=?").bind(m[1],owner).first();
    if(!r)return json({error:"not_found"},404);
    if(r.state!=="pending")return json({error:"already_"+r.state},409);
    const d=devices.find(x=>x.device===r.device);
    if(r.expires<now||!d)return json({error:"expired"},410);
    if(b.decision==="deny"){await env.DB.prepare("UPDATE idc_access_requests SET state='denied' WHERE id=? AND state='pending'").bind(r.id).run();return json({state:"denied"})}
    const scope=(r.android||b.phone===true)?"terminal-session-android":"terminal-session";
    const existing=await grant.current(d.device,d.digest);
    // An open access is not opened again: nothing to sign, except for the phone, and setPhone checks that itself.
    const open=existing&&existing.scope!=="phone-session"&&existing.deadline>now;
    const until=open?existing.deadline:exact(b,now+r.hours*3600_000);
    const error=open?null:await check(env.DB,d.device,b.permit,until,scope);
    if(error)return permitError(error);
    if(open||!await openAsked(env.DB,grant,owner,ownerHash,d,until,scope==="terminal-session-android",r.id,b.permit)){
      // C362: the machine already has an open access: the AI has what it asked for, so the request is answered
      // and leaves the list instead of hanging there with an error after every "Allow".
      const cur=await grant.current(d.device,d.digest);
      if(!cur||cur.deadline<=now)return json({error:"shift_busy"},409);
      // C413: the phone was asked for (or ticked by the owner) and this access has none: add it for the asked hours.
      if(cur.scope==="phone-session"||cur.scope==="workspace-read")return json({error:"shift_busy"},409);
      if((r.android||b.phone===true)&&cur.scope==="terminal-session"){
        const result=await setPhone(env.DB,owner,ownerHash,d.device,{minutes:r.hours*60,shift_id:cur.expires,permit:b.permit,...(b.permit?{until:b.until}:{})},r.id);
        if(result.error)return permitError(result.error);
      }else if(!await env.DB.prepare(`UPDATE idc_access_requests SET state='approved' WHERE id=? AND owner=? AND state='pending' AND expires>? AND ${running}
        AND EXISTS(SELECT 1 FROM stage1b_linux_authorized_devices_v3 WHERE device=? AND expires=?) RETURNING id`)
        .bind(r.id,owner,Date.now(),owner,d.device,cur.expires).first())return json({error:"expired"},409);
      await settle(env.DB,d.device);
      return json({state:"approved",until:cur.deadline,already:true});
    }
    return json({state:"approved",until,scope});
  }
  // C325: the owner's limits for one machine (read-only, forbidden kinds of commands, allowed folders).
  m=path.match(/^\/app\/v1\/devices\/([0-9a-f-]{36})\/rules$/);
  if(m&&["GET","PUT"].includes(request.method)){
    const d=devices.find(x=>x.device===m[1]);if(!d)return json({error:"not_found"},404);
    if(request.method==="GET")return json(await deviceRulesOf(env.DB,owner,d.device));
    const b=await jsonBody(request,8192),r=cleanDeviceRules(b);if(!r)return json({error:"bad_request"},400);
    const cur=await grant.current(d.device,d.digest),old=await deviceRulesOf(env.DB,owner,d.device);
    const looser=old.readonly&&!r.readonly||old.workspace_only&&!r.workspace_only||!old.files_home&&r.files_home||
      !old.readonly_screen&&r.readonly_screen||old.deny.some(k=>!r.deny.includes(k))||
      old.folders.length&&(!r.folders.length||r.folders.some(f=>!old.folders.some(x=>f===x||f.startsWith(x+"/"))));
    if(cur&&(looser||b.permit!==undefined)){
      const error=await check(env.DB,d.device,b.permit,cur.deadline,scopeNow(cur));
      if(error)return permitError(error);
      if(b.permit&&!await env.DB.prepare(`UPDATE stage1b_linux_grant_epochs SET permit=? WHERE device=? AND owner=? AND generation=? AND expires=?
        AND revoked=0 AND coalesce(extended_until,expires)=? AND ${running} RETURNING device`)
        .bind(JSON.stringify(b.permit),d.device,ownerHash,d.generation,cur.expires,cur.deadline,owner).first())return json({error:"no_shift"},409);
    }
    await saveDeviceRules(env.DB,owner,d.device,r);
    // C421: what waits in the queue is checked again when it starts; an "Allow" given before is void.
    await env.DB.prepare("UPDATE idc_confirmations SET state='denied' WHERE owner=? AND device=? AND state='allowed'").bind(owner,d.device).run();
    return json({readonly_screen:false,...r});
  }
  m=path.match(/^\/app\/v1\/devices\/([0-9a-f-]{36})\/shift$/);
  if(m&&["POST","DELETE"].includes(request.method)){
    const d=devices.find(x=>x.device===m[1]);if(!d)return json({error:"not_found"},404);
    if(request.method==="DELETE"){
      const cur=await grant.current(d.device,d.digest);
      if(!cur||cur.deadline<=now||!await grant.revoke(ownerHash,d.device,d.digest,d.generation,cur.expires))return json({error:"no_shift"},409);
      return json({closed:true});
    }
    const b=await jsonBody(request);
    // The owner's app may choose any length from 5 minutes to 12 hours (the grant's own ceiling); hours 1/8/12 still accepted.
    const minutes=b?.minutes!==undefined?b.minutes:SHIFT_HOURS.includes(b?.hours)?b.hours*60:null;
    // C325: readonly=true opens the read-only access (files and health only) for up to 30 days.
    const readonly=b?.readonly===true;
    if(!Number.isInteger(minutes)||minutes<5||minutes>(readonly?43200:720)||(b.phone!==undefined&&typeof b.phone!=="boolean")||(b.readonly!==undefined&&typeof b.readonly!=="boolean")||(readonly&&b.phone===true)||(b.phone_only!==undefined&&typeof b.phone_only!=="boolean")||(b.phone_only===true&&(readonly||b.phone===false)))return json({error:"bad_request"},400);
    const until=exact(b,now+minutes*60_000),scope=readonly?"workspace-read":b.phone_only===true?"phone-session":b.phone?"terminal-session-android":"terminal-session";
    const error=await check(env.DB,d.device,b.permit,until,scope);
    if(error)return permitError(error);
    // Only a direct app opening can resume a stop already observed at the start of this request.
    if(!await grant.approve(ownerHash,d.device,d.digest,d.generation,until,scope,null,{owner,priorStop,permit:b.permit}))return json({error:"shift_busy"},409);
    return json({until,scope});
  }
  // C400: the owner renames one of their computers from the app (same rules as the owner page).
  m=path.match(/^\/app\/v1\/devices\/([0-9a-f-]{36})\/label$/);
  if(m&&request.method==="POST"){
    const d=devices.find(x=>x.device===m[1]);if(!d)return json({error:"not_found"},404);
    const b=await jsonBody(request),label=typeof b?.label==="string"?b.label.trim():null;
    if(!b||Object.keys(b).join(",")!=="label"||!label||!LABEL.test(label))return json({error:"invalid_arguments"},400);
    await env.DB.prepare("INSERT OR REPLACE INTO stage1b_device_labels(device,owner,label) VALUES(?,?,?)").bind(d.device,ownerHash,label).run();
    return json({device_id:d.device,label});
  }
  // The owner removes a computer: its shift ends and its key never works again (history blocks reuse).
  m=path.match(/^\/app\/v1\/devices\/([0-9a-f-]{36})$/);
  if(m&&request.method==="DELETE"){
    const d=devices.find(x=>x.device===m[1]);if(!d)return json({error:"not_found"},404);
    const cur=await grant.current(d.device,d.digest);
    if(cur&&cur.deadline>now)await grant.revoke(ownerHash,d.device,d.digest,d.generation,cur.expires);
    if(!await new DeviceRegistry(env.DB).revoke(ownerHash,d.device,d.generation))return json({error:"not_removed"},409);
    await env.DB.prepare("UPDATE stage1b_linux_jobs SET expires=? WHERE device=? AND state='pending'").bind(now,d.device).run();
    for(const table of ["idc_access_requests","idc_confirmations","idc_extensions"])
      await env.DB.prepare(`UPDATE ${table} SET state='denied' WHERE owner=? AND device=? AND state='pending'`).bind(owner,d.device).run();
    return json({state:"removed"});
  }
  // A3: the owner answers a dangerous-action confirmation; "allow" lets exactly one identical call through within 10 minutes.
  m=path.match(/^\/app\/v1\/confirmations\/([A-Za-z0-9_-]{43})$/);
  if(m&&request.method==="POST"){
    const b=await jsonBody(request);if(!["allow","deny"].includes(b?.decision))return json({error:"bad_decision"},400);
    // Without the key the owner has not seen what is asked.
    if(b.decision==="allow"&&!env.IDC_DATA_KEY)return keyRequired(request);
    const r=await env.DB.prepare("UPDATE idc_confirmations SET state=?,expires=? WHERE id=? AND owner=? AND state='pending' AND expires>? AND "+running+" RETURNING id")
      .bind(b.decision==="allow"?"allowed":"denied",b.decision==="allow"?now+ALLOW_TTL:now,m[1],owner,now,owner).first();
    return r?json({state:b.decision==="allow"?"allowed":"denied"}):json({error:"not_pending"},409);
  }
  // A3 STOP: close every shift, refuse waiting requests/confirmations, drop queued jobs; AI stays blocked until the owner resumes.
  if(path==="/app/v1/stop"&&request.method==="POST"){
    await saveRules(env.DB,owner,{stopped:true});
    await env.DB.prepare("UPDATE idc_extensions SET state='denied' WHERE owner=? AND state='pending'").bind(owner).run();
    let closed=0;
    for(const d of devices){
      const cur=await grant.current(d.device,d.digest);
      if(cur&&cur.deadline>now&&await grant.revoke(ownerHash,d.device,d.digest,d.generation,cur.expires))closed++;
      await env.DB.prepare("UPDATE stage1b_linux_jobs SET expires=? WHERE device=? AND state='pending'").bind(now,d.device).run();
    }
    await env.DB.prepare("UPDATE idc_access_requests SET state='denied' WHERE owner=? AND state='pending'").bind(owner).run();
    await env.DB.prepare("UPDATE idc_confirmations SET state='denied' WHERE owner=? AND state IN ('pending','allowed')").bind(owner).run();
    return json({stopped:true,closed});
  }
  if(path==="/app/v1/stop"&&request.method==="DELETE"){await resume(env,owner);return json({stopped:false})}
  if(path==="/app/v1/safety"&&request.method==="PUT"){
    const r=cleanRules(await jsonBody(request,8192));if(!r)return json({error:"bad_request"},400);
    const n=await saveRules(env.DB,owner,r);return json({off:n.off,custom:n.custom});
  }
  return json({error:"not_found"},404);
}

const keyRequired=request=>json({error:"data_key_required",message:requestTranslator(request)("data.required")},503);
export default {async fetch(request,env){
  const url=new URL(request.url),base=origin(env,url),path=url.pathname;
  if(path==="/.well-known/oauth-protected-resource"||path==="/.well-known/oauth-protected-resource/mcp")
    return json({resource:base+"/mcp",authorization_servers:[base],scopes_supported:["idc"],bearer_methods_supported:["header"],resource_name:"Kassentra IDC"});
  if(path==="/.well-known/oauth-authorization-server")return json({issuer:base,
    authorization_endpoint:base+"/oauth/authorize",token_endpoint:base+"/oauth/token",registration_endpoint:base+"/oauth/register",
    response_types_supported:["code"],grant_types_supported:["authorization_code","refresh_token"],code_challenge_methods_supported:["S256"],
    token_endpoint_auth_methods_supported:["none","client_secret_post","client_secret_basic"],scopes_supported:["idc"],client_id_metadata_document_supported:true});
  if((path==="/icon.png"||path==="/favicon.ico")&&["GET","HEAD"].includes(request.method))return iconResponse(request);
  if(!env.DB)return json({error:"not_configured"},503);
  if(!env.IDC_DATA_KEY&&["/device-agent/poll","/device-agent/result","/device-agent/blob","/device-agent/leftovers"].includes(path))return keyRequired(request);
  if(path==="/oauth/register"&&request.method==="POST")return register(request,env);
  if(path==="/oauth/authorize"&&["GET","POST"].includes(request.method))return authorize(request,env,url,base);
  if(path==="/oauth/token"&&request.method==="POST")return token(request,env);
  if(path==="/mcp"){
    const who=await bearer(request,env);
    if(!who)return new Response("Unauthorized",{status:401,headers:{...sec,"WWW-Authenticate":`Bearer resource_metadata="${base}/.well-known/oauth-protected-resource/mcp", scope="idc"`}});
    if(request.method!=="POST")return forward(request,env,base,who.owner);
    return mcp(request,env,base,who);
  }
  if(path==="/app/pair"&&request.method==="POST")return pairApp(request,env,base);
  if(path==="/app/prove"&&request.method==="POST")return appProve(request,env);
  if(path.startsWith("/app/v1/")){
    const a=await appAuth(request,env);
    if(!a)return json({error:"unauthorized"},401);
    return appApi(request,{IDC_SERVER:"1",...env},path,a.owner);
  }
  if(path==="/login"){
    const tr=requestTranslator(request),t=tr.t;
    if(request.method==="POST"){
      const p=Object.fromEntries(new URLSearchParams((await request.text()).slice(0,2048)));
      const gate=await ownerKeyGate(env,request,p.owner_key);
      if(gate!=="ok")return page(t("login.title"),`<p>${t(gate==="locked"?"login.locked":"login.wrong_key")}</p><form method="post"><input type="password" name="owner_key" autocomplete="current-password" required><button>${t("login.submit")}</button></form>`,null,tr);
      const s=random(32),now=Date.now();
      await env.DB.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'web','owner-web',?,?,?)").bind(await sha256(s),ownerName(env),now+WEB_TTL,now).run();
      const next=/^\/owner\/access\/[A-Za-z0-9_-]{43}$/.test(p.next||"")?p.next:"/owner";
      return new Response(null,{status:303,headers:{...sec,Location:next,"Set-Cookie":`idc_session=${s}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${WEB_TTL/1000}`}});
    }
    const nx=/^\/owner\/access\/[A-Za-z0-9_-]{43}$/.test(url.searchParams.get("next")||"")?`<input type="hidden" name="next" value="${esc(url.searchParams.get("next"))}">`:"";
    return page(t("login.title"),`${env.IDC_DATA_KEY?"":"<p>"+t("data.required")+"</p>"}<form method="post">${nx}<input type="password" name="owner_key" autocomplete="current-password" placeholder="${t("owner_key")}" required><button>${t("login.submit")}</button></form>`,null,tr);
  }
  if(path==="/owner"||path.startsWith("/owner/")){
    const s=await session(request,env);
    const m=path.match(/^\/owner\/access\/([A-Za-z0-9_-]{43})$/);
    if(!s)return request.method==="GET"?new Response(null,{status:303,headers:{...sec,Location:"/login"+(m?"?next="+encodeURIComponent(path):"")}}):json({error:"login_required"},401);
    if(m&&["GET","POST"].includes(request.method))return accessPage(request,env,base,m[1],s);
    if(path==="/owner/apps"&&["GET","POST"].includes(request.method))return appsPage(request,env,base,s);
    if(path==="/owner/app-code"&&["GET","POST"].includes(request.method))return appCodePage(request,env,base,s);
    if(path==="/owner/extend"&&request.method==="POST")return extensionForm(request,env,base,s);
    const res=await forward(request,env,base,s.owner);
    if(!["/owner","/owner/approve","/owner/revoke","/owner/pair","/owner/label"].includes(path)||res.status!==200||!(res.headers.get("content-type")||"").includes("text/html"))return res;
    const tr=requestTranslator(request),t=tr.t;
    const html=(await res.text()).replace("</h1>",'</h1><p><a href="/owner/apps">'+esc(t("nav.connected_apps"))+'</a> · <a href="/owner/app-code">'+esc(t("nav.connect_phone"))+'</a></p>');
    const forms=(env.IDC_DATA_KEY?"":"<p>"+t("data.required")+"</p>")+await extensionPage(env,s,tr);
    return new Response(html.replace("</h1>",()=>"</h1>"+forms),{status:200,headers:res.headers});
  }
  if(request.method==="POST"&&["/device-agent/owner-key","/device-agent/leftovers"].includes(path)){
    const report=path.endsWith("/leftovers"),b=await jsonBody(request,report?131072:8192);
    if(!b)return json({error:"bad_request"},400);
    let digest;
    try{digest=await deviceDigest(b.token)}catch{return json({error:"unauthorized"},401)}
    const auth=await new DeviceRegistry(env.DB).auth(b.device_id,digest);
    if(!auth)return json({error:"unauthorized"},401);
    const result=await deviceReport(env,auth,b,report);
    if(!result)return json({error:"invalid_arguments"},400);
    return report?new Response(null,{status:204,headers:sec}):json(result);
  }
  // Device routes authenticate with their own credentials, never with an owner identity.
  if((path==="/device-agent/poll"||path==="/device-agent/grant")&&request.method==="POST")return longPoll(request,env,base,path);
  if(path==="/device-pair/request"){
    return forward(request,{...env,pairSource:await pairSource(request)},base,null);
  }
  if(path.startsWith("/device-agent/"))return forward(request,env,base,null);
  return json({error:"not_found"},404);
}};
