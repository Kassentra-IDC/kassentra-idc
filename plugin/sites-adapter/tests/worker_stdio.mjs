// Test-only transport over stdio: no listener, credentials or external network.
import { createInterface } from "node:readline";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import worker from "../worker/index.js";

const db=new DatabaseSync(":memory:");
for(const file of ["0000_pilot.sql","0001_stage1b.sql"])
  db.exec(readFileSync(new URL("../drizzle/"+file,import.meta.url),"utf8"));
const fixtureToken="e".repeat(64);
const env={KASSENTRA_PILOT_TOKEN:fixtureToken,DB:{prepare(sql){
  return {bind(...args){
    const st=db.prepare(sql);
    return {async first(){return st.get(...args)??null;},async run(){return {meta:st.run(...args)};}};
  }};
}}};
const signals=new Map();
const stdin=createInterface({input:process.stdin});
stdin.on("line",async line=>{
  let msg;
  try{
    msg=JSON.parse(line);
    if(msg.abort!==undefined){
      signals.get(msg.abort)?.abort();
      process.stdout.write(JSON.stringify({id:msg.id,body:{ok:true}})+"\n");
      return;
    }
    const ac=new AbortController();
    signals.set(msg.id,ac);
    const req=new Request("https://stage1b.test"+msg.path,{method:"POST",signal:ac.signal,
      headers:{"Content-Type":"application/json",...msg.headers},
      body:JSON.stringify(msg.path.startsWith("/pilot-agent/")?{...msg.body,token:fixtureToken}:msg.body)});
    try {
      const r=await worker.fetch(req,env);
      const body=await r.text();
      process.stdout.write(JSON.stringify({id:msg.id,status:r.status,body:body?JSON.parse(body):null})+"\n");
    } finally {
      signals.delete(msg.id);
    }
  }catch{process.stdout.write(JSON.stringify({id:msg?.id,status:500,body:{error:"test_transport"}})+"\n");}
});
