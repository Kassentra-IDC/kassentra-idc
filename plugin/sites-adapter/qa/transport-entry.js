// Owner-private QA only. Never expose /mcp or install an MCP plugin here.
import adapter from "../worker/index.js";
import d1QA from "./worker-entry.js";
const qaJson=(body,status)=>Response.json(body,{status,headers:{"Cache-Control":"no-store"}});
const same=(a,b)=>{
  if(typeof b!=="string"||!/^[a-f0-9]{64}$/.test(b))return false;
  let diff=a.length^b.length;
  for(let i=0;i<b.length;i++)diff|=(a.charCodeAt(i)||0)^b.charCodeAt(i);
  return diff===0;
};
export default {async fetch(request,env){
  const url=new URL(request.url);
  if(url.pathname==="/qa"||url.pathname==="/")return d1QA.fetch(request,env);
  if(url.search||request.method!=="POST")return qaJson({error:"not_found"},404);
  if(!["/qa-mcp","/pilot-agent/poll","/pilot-agent/result"].includes(url.pathname))return qaJson({error:"not_found"},404);
  if(!Number.isSafeInteger(Number(env.KASSENTRA_TRANSPORT_QA_UNTIL))||
      Date.now()>=Number(env.KASSENTRA_TRANSPORT_QA_UNTIL))
    return qaJson({error:"qa_closed"},403);
  // Separate client authorization from bridge authorization. Service auth
  // supplies no visitor identity; this deliberately tests only a synthetic owner.
  if(url.pathname==="/qa-mcp"){
    if(!same(request.headers.get("X-Kassentra-QA")??"",env.KASSENTRA_TRANSPORT_QA_TOKEN))
      return qaJson({error:"not_authorized"},401);
    url.pathname="/mcp";
    const forward=new Request(url,request);
    const headers=forward.headers;
    headers.set("oai-authenticated-user-id","c34-synthetic-owner");
    headers.delete("X-Kassentra-QA");
    return adapter.fetch(forward,env);
  }
  return adapter.fetch(request,env);
}};
