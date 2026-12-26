// C39 isolated pairing QA. Never route actual owner endpoints.
import scopedQA from "./scoped-entry.js";
import pairing from "../worker/pairing-worker.js";
const json=(data,status=200)=>Response.json(data,{status,headers:{"Cache-Control":"no-store"}});
const hex=/^[a-f0-9]{64}$/;
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
function equal(a,b){
  if(!hex.test(b??""))return false;
  let n=a.length^b.length;for(let i=0;i<b.length;i++)n|=(a.charCodeAt(i)||0)^b.charCodeAt(i);
  return n===0;
}
async function read(req){
  if(!req.body||!req.headers.get("content-type")?.startsWith("application/json"))throw Error("body");
  const r=req.body.getReader(),d=new TextDecoder();let s="",n=0;
  try{for(;;){const {done,value}=await r.read();if(done)break;
    n+=value.length;if(n>4096){await r.cancel();throw Error("size")}s+=d.decode(value,{stream:true});
  }const v=JSON.parse(s+d.decode());if(!v||Array.isArray(v)||typeof v!=="object")throw Error("object");return v}
  finally{r.releaseLock()}
}
export default {async fetch(req,env){
  const u=new URL(req.url),path=u.pathname;
  const routes={"/qa-pair/request":"/device-pair/request","/qa-pair/approve":"/owner-pair/approve",
    "/qa-pair/revoke":"/owner-pair/revoke","/qa-pair/mcp":"/mcp",
    "/device-agent/poll":"/device-agent/poll","/device-agent/result":"/device-agent/result"};
  // Real signed-in browser identity is tested only on the read-only inventory.
  // No real pairing approval or device credentials may enter the QA instance.
  if(path==="/owner-pair/devices")return pairing.fetch(req,env);
  const inventory=path==="/qa-pair/inventory";
  const isAgent=path.startsWith("/device-agent/");
  if(!inventory&&path!=="/qa-pair/identity"&&!Object.hasOwn(routes,path))return scopedQA.fetch(req,env);
  if(u.search||req.method!=="POST")return json({error:"not_found"},404);
  const until=Number(env.KASSENTRA_PAIR_QA_UNTIL);
  if(!Number.isSafeInteger(until)||Date.now()>=until)return json({error:"qa_closed"},403);
  const a=env.KASSENTRA_PAIR_QA_A,b=env.KASSENTRA_PAIR_QA_B;
  if(!uuid.test(a??"")||!uuid.test(b??"")||a===b||!env.DB)return json({error:"unavailable"},503);
  if(!isAgent&&!equal(req.headers.get("X-Kassentra-QA")??"",env.KASSENTRA_PAIR_QA_TOKEN))
    return json({error:"not_authorized"},401);
  if(path==="/qa-pair/identity"){
    const h=req.headers.get("oai-authenticated-user-id");
    return json({present:Boolean(h),spoofed:h==="c39-identity-probe"});
  }
  if(inventory){
    u.pathname="/owner-pair/devices";
    return pairing.fetch(new Request(u,{method:"GET",headers:{"oai-authenticated-user-id":"c39-synthetic-owner"}}),env);
  }
  let data;try{data=await read(req)}catch{return json({error:"bad_request"},400)}
  const device=path==="/qa-pair/mcp"?data.params?.arguments?.device_id??data.params?.device_id:data.device_id;
  if(![a,b].includes(device))return json({error:"unauthorized"},401);
  // Reconstruct forwarding metadata; caller identity is never reused.
  const headers=new Headers({"content-type":"application/json"});
  if(!isAgent){
    headers.set("oai-authenticated-user-id","c39-synthetic-owner");
    headers.set("origin",u.origin);headers.set("sec-fetch-site","same-origin");
    const key=req.headers.get("Idempotency-Key");if(key)headers.set("Idempotency-Key",key);
  }
  u.pathname=routes[path];
  return pairing.fetch(new Request(u,{method:"POST",headers,body:JSON.stringify(data),signal:req.signal}),env);
}};
