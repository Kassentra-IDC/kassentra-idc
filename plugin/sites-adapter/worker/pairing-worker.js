// Candidate for a private Site. Never expose owner approval as an MCP tool.
import candidate from "./device-worker.js";
import {pairingPage} from "./pairing-page.js";
import {pickLanguage} from "../server/i18n.js";
import {DevicePairing,pairingDigest,pairSource} from "./device-pairing.js";
import {DeviceRegistry,deviceDigest} from "./device-scope.js";
import {DevicePresence} from "./device-presence.js";
const reply=(v,status)=>Response.json(v,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
async function owner(request){
  const user=request.headers.get("oai-authenticated-user-id");
  if(!user||user.length>256)return null;
  const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(user));
  return Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,"0")).join("");
}
async function body(request){
  if(!request.headers.get("content-type")?.toLowerCase().startsWith("application/json")||!request.body)throw Error("body");
  let size=0,text="";const reader=request.body.getReader(),decoder=new TextDecoder();
  try{for(;;){
    const {done,value}=await reader.read();if(done)break;size+=value.length;
    if(size>2048){await reader.cancel();throw Error("size")}
    text+=decoder.decode(value,{stream:true});
  }const x=JSON.parse(text+decoder.decode());
    if(!x||typeof x!=="object"||Array.isArray(x))throw Error("object");
    return x;
  }finally{reader.releaseLock()}
}
const exact=(body,keys)=>Object.keys(body).length===keys.length&&keys.every(k=>Object.hasOwn(body,k));
export default {async fetch(request,env){
  const u=new URL(request.url),path=u.pathname;
  if(path==="/owner-pair/devices"){
    if(u.search||request.method!=="GET")return reply({error:"not_found"},404);
    const who=await owner(request);
    if(!who)return reply({error:"not_authorized"},401);
    if(!env.DB)return reply({error:"unavailable"},503);
    try{return reply({devices:await new DevicePresence(env.DB).list(who)},200)}
    catch{return reply({error:"unavailable"},503)}
  }
  if(path==="/device-agent/poll"){
    if(u.search||request.method!=="POST")return reply({error:"not_found"},404);
    if(!env.DB)return reply({error:"unavailable"},503);
    let data;try{data=await body(request)}catch{return reply({error:"bad_request"},400)}
    if(!exact(data,["device_id","token"]))return reply({error:"bad_request"},400);
    let digest;try{digest=await deviceDigest(data.token)}catch{return reply({error:"unauthorized"},401)}
    try{
      if(!await new DevicePresence(env.DB).touch(data.device_id,digest))return reply({error:"unauthorized"},401);
      return candidate.fetch(new Request(request.url,{method:"POST",headers:request.headers,body:JSON.stringify(data),signal:request.signal}),env);
    }catch{return reply({error:"unavailable"},503)}
  }
  if(path==="/pair"||path==="/pair/app.js"){
    if(u.search||request.method!=="GET")return reply({error:"not_found"},404);
    if(!await owner(request))return reply({error:"not_authorized"},401);
    return pairingPage(path,pickLanguage(request.headers.get("accept-language")));
  }
  if(!["/device-pair/request","/owner-pair/approve","/owner-pair/revoke"].includes(path))
    return candidate.fetch(request,env);
  if(u.search||request.method!=="POST")return reply({error:"not_found"},404);
  if(!env.DB)return reply({error:"unavailable"},503);
  let who=null;
  if(path.startsWith("/owner-pair/")){
    // Sites must supply the actual authenticated visitor, not caller input.
    who=await owner(request);
    if(!who)return reply({error:"not_authorized"},401);
    // Browser same-origin policy and explicit Fetch Metadata gate. Actual
    // dispatch treatment of service-supplied identity headers needs QA.
    if(request.headers.get("origin")!==u.origin||request.headers.get("sec-fetch-site")!=="same-origin")
      return reply({error:"origin_denied"},403);
  }
  let data;try{data=await body(request)}catch{return reply({error:"bad_request"},400)}
  const p=new DevicePairing(env.DB);
  try{
    if(path==="/device-pair/request"){
      if(!exact(data,["device_id","credential_digest","code_digest"]))return reply({error:"bad_request"},400);
      const ok=await p.limitedRequest(data.device_id,data.credential_digest,data.code_digest,await pairSource(request),null,false);
      if(ok===null)return reply({error:"rate_limited"},429);
      return reply({pending:ok},ok?202:409);
    }
    if(path==="/owner-pair/approve"){
      if(!exact(data,["device_id","code"]))return reply({error:"bad_request"},400);
      let digest;try{digest=await pairingDigest(data.code)}catch{return reply({error:"bad_request"},400)}
      const ok=await p.approve(who,data.device_id,digest);
      return reply({approved:ok},ok?200:409);
    }
    if(!exact(data,["device_id","generation"]))return reply({error:"bad_request"},400);
    const ok=await new DeviceRegistry(env.DB).revoke(who,data.device_id,data.generation);
    return reply({revoked:ok},ok?200:409);
  }catch{return reply({error:"unavailable"},503)}
}};
