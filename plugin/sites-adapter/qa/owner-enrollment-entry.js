// C41 isolated owner-supervised contact-only pilot. No MCP, job, result or general approval route.
import {DevicePairing} from "../worker/device-pairing.js";
import {DeviceRegistry,deviceDigest} from "../worker/device-scope.js";
import {DevicePresence} from "../worker/device-presence.js";
import pairing from "../worker/pairing-worker.js";
import {pickLanguage,translator} from "../server/i18n.js";
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const hash=/^[a-f0-9]{64}$/;
const security={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"same-origin","Strict-Transport-Security":"max-age=31536000",
  "Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"};
const json=(v,status=200)=>Response.json(v,{status,headers:security});
export async function owner(req){
  const id=req.headers.get("oai-authenticated-user-id");
  if(!id||id.length>256)return null;
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(id))),x=>x.toString(16).padStart(2,"0")).join("");
}
export async function read(req,limit){
  if(!req.body)throw Error("body");
  const reader=req.body.getReader(),decoder=new TextDecoder();let n=0,s="";
  try{for(;;){const {done,value}=await reader.read();if(done)break;n+=value.length;
    if(n>limit){await reader.cancel();throw Error("limit")}s+=decoder.decode(value,{stream:true});
  }return s+decoder.decode()}finally{reader.releaseLock()}
}
const exact=(v,keys)=>v&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
async function object(req,keys){
  if(!req.headers.get("content-type")?.startsWith("application/json"))throw Error("type");
  const data=JSON.parse(await read(req,2048));if(!exact(data,keys))throw Error("keys");return data;
}
// Signed form proof: independent runtime key, verified visitor, pinned device,
// intended action, enrollment window and short expiry. Never accepted from URL.
const officialOrigin=null; // C396 (audit): the old hosted QA site is no longer a trusted form origin
const hexBytes=v=>new Uint8Array(v.match(/../g).map(x=>parseInt(x,16)));
const encode=v=>new TextEncoder().encode(v);
async function csrfKey(env){
  const key=env.KASSENTRA_OWNER_ENROLL_CSRF_KEY;
  if(!hash.test(key??""))throw Error("csrf key");
  return crypto.subtle.importKey("raw",hexBytes(key),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);
}
const formMessage=(who,id,action,until,expiry)=>encode(JSON.stringify(["kassentra-owner-form-v1",who,id,action,until,expiry]));
export async function issue(env,who,id,action,until){
  const expiry=Date.now()+300000;
  const sig=await crypto.subtle.sign("HMAC",await csrfKey(env),formMessage(who,id,action,until,expiry));
  return expiry+"."+Array.from(new Uint8Array(sig),x=>x.toString(16).padStart(2,"0")).join("");
}
export async function verify(env,who,id,action,until,token){
  const parsed=/^([0-9]{13})\.([a-f0-9]{64})$/.exec(token??"");
  if(!parsed)return false;
  const expiry=Number(parsed[1]),now=Date.now();
  if(expiry<=now||expiry>now+300000)return false;
  return crypto.subtle.verify("HMAC",await csrfKey(env),hexBytes(parsed[2]),formMessage(who,id,action,until,expiry));
}
function page(id,state,csrf=null,status=200,lang="en"){
  const tr=translator(lang),t=tr.t;
  const copy=t("enroll."+state);
  const action=csrf?(state==="pending"?"approve":state==="approved"?"revoke":null):null;
  return new Response(`<!doctype html><html lang="${tr.lang}" dir="${tr.dir}"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${t("enroll.title")}</title><style>body{font:17px system-ui;background:#0b1420;color:#eaf0f6;margin:0}main{max-width:460px;margin:10vh auto;padding:24px;border:1px solid #334354;border-radius:15px;background:#132130}h1{font-size:24px}h1 span{color:#00dce7}p{line-height:1.5}code{overflow-wrap:anywhere;color:#a7b9c9}button{display:block;width:100%;padding:14px;background:#00dce7;color:#081522;border:0;border-radius:8px;font:700 16px system-ui;cursor:pointer}a{color:#00dce7}</style><main><h1>Kassentra <span>IDC</span></h1><h2>Home server</h2><p>${copy}</p><p><code>${id}</code></p>${action?`<form method="post" action="/owner-enroll/${action}"><input type="hidden" name="csrf" value="${csrf}"><button name="confirm" value="yes">${action==="approve"?t("enroll.approve"):t("enroll.revoke")}</button></form>`:""}<p><a href="/owner-enroll">${t("enroll.refresh")}</a></p></main></html>`,{status,headers:{...security,"Content-Type":"text/html; charset=utf-8"}});
}
export default {async fetch(req,env){
  const u=new URL(req.url),path=u.pathname,lang=pickLanguage(req.headers.get("accept-language"));
  if(path==="/owner-pair/devices")return pairing.fetch(req,env);
  if(!["/owner-enroll","/owner-enroll/request","/owner-enroll/approve","/owner-enroll/revoke","/device-agent/poll"].includes(path)||u.search)return json({error:"not_found"},404);
  const id=env.KASSENTRA_OWNER_ENROLL_DEVICE,digest=env.KASSENTRA_OWNER_ENROLL_DIGEST,cd=env.KASSENTRA_OWNER_ENROLL_CODE_HASH,until=Number(env.KASSENTRA_OWNER_ENROLL_UNTIL);
  if(!uuid.test(id??"")||!hash.test(digest??"")||!hash.test(cd??"")||!Number.isSafeInteger(until)||!env.DB)return json({error:"unavailable"},503);
  const open=Date.now()<until;
  const p=new DevicePairing(env.DB),reg=new DeviceRegistry(env.DB);
  try{
    if(path==="/owner-enroll/request"){
      if(req.method!=="POST")return json({error:"not_found"},404);
      if(!open)return json({error:"closed"},403);
      let data;try{data=await object(req,["device_id","credential_digest","code_digest"])}catch{return json({error:"bad_request"},400)}
      if(data.device_id!==id||data.credential_digest!==digest||data.code_digest!==cd)return json({error:"denied"},403);
      const ok=await p.request(id,digest,cd);return json({pending:ok},ok?202:409);
    }
    if(path==="/device-agent/poll"){
      if(req.method!=="POST")return json({error:"not_found"},404);
      if(!open)return json({error:"closed"},403);
      let data,got;try{data=await object(req,["device_id","token"]);got=await deviceDigest(data.token)}catch{return json({error:"unauthorized"},401)}
      if(data.device_id!==id||got!==digest||!await new DevicePresence(env.DB).touch(id,got))return json({error:"unauthorized"},401);
      return json({job:null}); // Intentionally no dispatch path.
    }
    const who=await owner(req);if(!who)return json({error:"not_authorized"},401);
    if(path==="/owner-enroll"){
      if(req.method!=="GET")return json({error:"not_found"},404);
      const active=await reg.auth(id,digest);
      if(active?.owner===who)return page(id,"approved",await issue(env,who,id,"revoke",until),200,lang);
      const pending=await env.DB.prepare("SELECT device FROM stage1b_device_pairing WHERE device=? AND credential_digest=? AND code_digest=? AND expires>?").bind(id,digest,cd,Date.now()).first();
      return open&&pending&&!active?page(id,"pending",await issue(env,who,id,"approve",until),200,lang):page(id,"unavailable",null,200,lang);
    }
    if(req.method!=="POST")return json({error:"not_found"},404);
    const origin=req.headers.get("origin"),site=req.headers.get("sec-fetch-site");
    // Sites dispatch may strip browser metadata or forward an opaque Origin.
    // Explicit unrelated origins/cross-site remain denied, even with a valid proof.
    if((origin&&origin!=="null"&&origin!==officialOrigin&&origin!==u.origin)||(site&&site!=="same-origin"&&site!=="none"))
      return json({error:"origin_denied",origin:!origin?"missing":origin==="null"?"opaque":origin===officialOrigin||origin===u.origin?"matched":"other",
        fetch_site:!site?"missing":site==="same-origin"?"same-origin":site==="none"?"none":"other"},403);
    if(path==="/owner-enroll/approve"&&!open)return json({error:"closed"},403);
    let form;try{form=new URLSearchParams(await read(req,512))}catch{return json({error:"bad_request"},400)}
    if(!req.headers.get("content-type")?.startsWith("application/x-www-form-urlencoded")||[...form.keys()].length!==2||form.get("confirm")!=="yes"||!form.has("csrf"))return json({error:"bad_request"},400);
    const action=path.endsWith("/approve")?"approve":"revoke";
    if(!await verify(env,who,id,action,until,form.get("csrf")))return json({error:"csrf_denied"},403);
    if(path==="/owner-enroll/approve"){
      const ok=await p.approve(who,id,cd,digest);
      return ok?page(id,"approved",await issue(env,who,id,"revoke",until),200,lang):json({error:"not_approved"},409);
    }
    const ok=await reg.revoke(who,id,1);
    return ok?page(id,"revoked",null,200,lang):json({error:"not_revoked"},409);
  }catch{return json({error:"unavailable"},503)}
}};
