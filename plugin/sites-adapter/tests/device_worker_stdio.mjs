// Isolated test process only: synthetic credentials and internal revoke hook.
import {createInterface} from "node:readline";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {DeviceRegistry,deviceDigest} from "../worker/device-scope.js";
import worker from "../worker/device-worker.js";
const sqlite=new DatabaseSync(":memory:");
sqlite.exec(readFileSync(new URL("../drizzle/0002_device_scope.sql",import.meta.url),"utf8"));
const db={prepare(sql){return {bind(...args){const s=sqlite.prepare(sql);return {async first(){return s.get(...args)??null},async run(){return {meta:s.run(...args)}}}}}}};
const registry=new DeviceRegistry(db);
const owner=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode("fixture-owner"))),v=>v.toString(16).padStart(2,"0")).join("");
const A="11111111-1111-4111-8111-111111111111",B="22222222-2222-4222-8222-222222222222";
for(const [device,token] of [[A,"1".repeat(64)],[B,"2".repeat(64)]])
  if(!await registry.register(owner,device,await deviceDigest(token)))throw Error("fixture registration");
const stdin=createInterface({input:process.stdin});
stdin.on("line",async line=>{
  let msg;
  try{
    msg=JSON.parse(line);
    if(msg.revoke===A){
      process.stdout.write(JSON.stringify({id:msg.id,status:200,body:{revoked:await registry.revoke(owner,A,1)}})+"\n");return;
    }
    const request=new Request("https://fixture.invalid"+msg.path,{method:"POST",headers:{"Content-Type":"application/json",...msg.headers},body:JSON.stringify(msg.body)});
    const r=await worker.fetch(request,{DB:db}),body=await r.text();
    process.stdout.write(JSON.stringify({id:msg.id,status:r.status,body:body?JSON.parse(body):null})+"\n");
  }catch{process.stdout.write(JSON.stringify({id:msg?.id,status:500,body:{error:"test_transport"}})+"\n")}
});
