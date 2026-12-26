// QA Site only: fixed synthetic registrations and time-limited control.
import scoped from "../worker/device-worker.js";
import {DeviceRegistry} from "../worker/device-scope.js";
import prior from "./transport-entry.js";
const reply=(v,status=200)=>Response.json(v,{status,headers:{"Cache-Control":"no-store"}});
const hex=/^[a-f0-9]{64}$/;
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function equal(got,expected){
  if(typeof expected!=="string"||!hex.test(expected))return false;
  let diff=got.length^expected.length;
  for(let i=0;i<expected.length;i++)diff|=(got.charCodeAt(i)||0)^expected.charCodeAt(i);
  return diff===0;
}
async function ownerHash(){
  const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode("c37-synthetic-owner"));
  return Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,"0")).join("");
}
export default {async fetch(request,env){
  const u=new URL(request.url);
  const scopedPaths=["/qa-scoped/mcp","/qa-scoped/control","/device-agent/poll","/device-agent/result"];
  if(!scopedPaths.includes(u.pathname))return prior.fetch(request,env);
  if(u.search||request.method!=="POST")return reply({error:"not_found"},404);
  const until=Number(env.KASSENTRA_SCOPED_QA_UNTIL);
  if(!Number.isSafeInteger(until)||Date.now()>=until)return reply({error:"qa_closed"},403);
  const a=env.KASSENTRA_SCOPED_QA_A,b=env.KASSENTRA_SCOPED_QA_B;
  if(!uuid.test(a??"")||!uuid.test(b??"")||a===b||!env.DB)return reply({error:"unavailable"},503);
  if(u.pathname.startsWith("/device-agent/")){
    // Limit the test adapter to the two environment-bound synthetic identities.
    let body;try{
      const reader=request.body.getReader();
      let total=0,text="";const decoder=new TextDecoder();
      try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.length;
        if(total>4096){await reader.cancel();return reply({error:"bad_request"},400)}
        text+=decoder.decode(value,{stream:true})}
        body=JSON.parse(text+decoder.decode());
      }finally{reader.releaseLock()}
    }catch{return reply({error:"bad_request"},400)}
    if(![a,b].includes(body?.device_id))return reply({error:"unauthorized"},401);
    return scoped.fetch(new Request(request.url,{method:"POST",headers:request.headers,body:JSON.stringify(body),signal:request.signal}),env);
  }
  if(!equal(request.headers.get("X-Kassentra-QA")??"",env.KASSENTRA_SCOPED_QA_TOKEN))
    return reply({error:"not_authorized"},401);
  if(u.pathname==="/qa-scoped/mcp"){
    u.pathname="/mcp";
    const forward=new Request(u,request);
    forward.headers.set("oai-authenticated-user-id","c37-synthetic-owner");
    forward.headers.delete("X-Kassentra-QA");
    return scoped.fetch(forward,env);
  }
  // No caller-supplied identity or key: only fixed QA action names.
  const action=request.headers.get("X-Kassentra-QA-Action");
  const h=await ownerHash(),r=new DeviceRegistry(env.DB);
  try{
    if(action==="setup"){
      const da=env.KASSENTRA_SCOPED_QA_A_HASH,db=env.KASSENTRA_SCOPED_QA_B_HASH;
      if(!hex.test(da??"")||!hex.test(db??"")||da===db)return reply({error:"unavailable"},503);
      const oka=await r.register(h,a,da),okb=await r.register(h,b,db);
      return reply({registered:oka&&okb},oka&&okb?200:409);
    }
    if(action==="rotate-a"){
      const c=env.KASSENTRA_SCOPED_QA_ROTATED_HASH;
      if(!hex.test(c??""))return reply({error:"unavailable"},503);
      const ok=await r.rotate(h,a,1,c);return reply({rotated:ok},ok?200:409);
    }
    if(action==="revoke-a"){
      const ok=await r.revoke(h,a,2);return reply({revoked:ok},ok?200:409);
    }
    if(action==="revoke-b"){
      const ok=await r.revoke(h,b,1);return reply({revoked:ok},ok?200:409);
    }
    return reply({error:"not_found"},404);
  }catch{return reply({error:"unavailable"},503)}
}};
