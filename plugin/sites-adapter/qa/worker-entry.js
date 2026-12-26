import { runD1Checks } from "./d1-check.mjs";
const reply=(value,status=200)=>Response.json(value,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
export default {async fetch(request,env){
  const u=new URL(request.url);
  if(u.pathname==="/"&&request.method==="GET")return new Response("Kassentra IDC: isolated synthetic D1 QA. No device access.",{headers:{"Content-Type":"text/plain; charset=utf-8","Cache-Control":"no-store"}});
  if(u.pathname!=="/qa"||u.search||request.method!=="POST")return reply({error:"not_found"},404);
  const expected=env.KASSENTRA_QA_TOKEN;
  if(typeof expected!=="string"||!/^([a-f0-9]{64})$/.test(expected))return reply({error:"unavailable"},503);
  const supplied=request.headers.get("X-Kassentra-QA")??"";
  let diff=supplied.length^expected.length;
  for(let i=0;i<expected.length;i++)diff|=(supplied.charCodeAt(i)||0)^expected.charCodeAt(i);
  if(diff)return reply({error:"not_authorized"},401);
  try{return reply(await runD1Checks(env.DB));}catch{return reply({state:"unavailable"},503);}
}};
