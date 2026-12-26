// ChatGPT-hosted bridge to a Kassentra IDC server (C155).
// The private ChatGPT site keeps its native app/plugin, but stores and executes nothing:
// every MCP request of the owner is forwarded to the IDC server with the bridge token.
// Env: IDC_SERVER_ORIGIN (https), IDC_BRIDGE_TOKEN (secret), IDC_BRIDGE_OWNER (optional:
// SHA-256 hex of the owner's ChatGPT user id; when set, any other ChatGPT user is refused).
const sec={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"};
const deny=(status,error)=>Response.json({error},{status,headers:sec});
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
const PASS=["content-type","accept","idempotency-key","mcp-session-id","mcp-protocol-version","last-event-id"];
export default {async fetch(request,env){
  const url=new URL(request.url);
  if(url.pathname!=="/mcp")return deny(404,"not_found");
  if(!/^https:\/\/[a-z0-9.-]+(:\d+)?$/.test(env.IDC_SERVER_ORIGIN||"")||!env.IDC_BRIDGE_TOKEN)return deny(503,"bridge_not_configured");
  const user=request.headers.get("oai-authenticated-user-id");
  if(!user||user.length>256)return deny(401,"unauthorized");
  if(env.IDC_BRIDGE_OWNER){
    const h=hex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(user)));
    if(h!==env.IDC_BRIDGE_OWNER)return deny(403,"not_owner");
  }
  if(!["POST","GET","DELETE"].includes(request.method))return deny(405,"method_not_allowed");
  const headers=new Headers({Authorization:"Bearer "+env.IDC_BRIDGE_TOKEN});
  for(const k of PASS){const v=request.headers.get(k);if(v)headers.set(k,v)}
  let r;
  try{
    r=await fetch(env.IDC_SERVER_ORIGIN+"/mcp",{method:request.method,headers,body:request.method==="POST"?await request.text():undefined,redirect:"manual",signal:AbortSignal.timeout(60000)});
  }catch{return deny(502,"idc_server_unreachable")}
  if(r.status===401)return deny(502,"bridge_token_rejected");
  const out=new Headers(sec);
  for(const k of ["content-type","mcp-session-id","mcp-protocol-version"]){const v=r.headers.get(k);if(v)out.set(k,v)}
  return new Response(r.body,{status:r.status,headers:out});
}};
