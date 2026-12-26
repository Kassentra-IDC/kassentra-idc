import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {DeviceRegistry,DeviceQueue,deviceDigest} from "../worker/device-scope.js";
const A="11111111-1111-4111-8111-111111111111",B="22222222-2222-4222-8222-222222222222";
const owner="a".repeat(64),other="b".repeat(64),ta="1".repeat(64),tb="2".repeat(64),tc="3".repeat(64);
const OP="rdc_read_test_marker";
function fixture(t){
  const sqlite=new DatabaseSync(":memory:");
  sqlite.exec(readFileSync(new URL("../drizzle/0002_device_scope.sql",import.meta.url),"utf8"));
  t.after(()=>sqlite.close());
  const db={prepare(sql){return {bind(...args){const s=sqlite.prepare(sql);return {async first(){return s.get(...args)??null},async run(){return {meta:s.run(...args)}}}}}}};
  let now=100000;
  return {db,registry:new DeviceRegistry(db),q:new DeviceQueue(db,()=>now),advance:ms=>now+=ms};
}
async function paired(t){
  const f=fixture(t), a=await deviceDigest(ta),b=await deviceDigest(tb);
  assert.equal(await f.registry.register(owner,A,a),true);
  assert.equal(await f.registry.register(other,B,b),true);
  return {...f,a,b};
}
test("immutable identity, secret reuse and ownership",async t=>{
  const {registry,a,b}=await paired(t);
  assert.equal(await registry.register(other,A,b),false);
  assert.equal(await registry.register(owner,"33333333-3333-4333-8333-333333333333",a),false);
  assert.equal(await registry.auth(A,b),null);
  assert.equal((await registry.auth(A,a)).owner,owner);
  assert.equal(await registry.rotate(other,A,1,await deviceDigest(tc)),false);
  assert.equal(await registry.revoke(other,A,1),false);
});
test("device-scoped claim and owner-scoped enqueue",async t=>{
  const {q,a,b}=await paired(t);
  assert.equal((await q.enqueue(owner,B,"x",OP)).kind,"denied");
  const aj=(await q.enqueue(owner,A,"x",OP)).row;
  const bj=(await q.enqueue(other,B,"x",OP)).row;
  const l=await q.claim(A,a);
  assert.equal(l.id,aj.id);
  assert.equal((await q.claim(B,b)).id,bj.id);
  assert.equal(await q.start(B,b,l.id,l.lease),false);
  assert.equal(await q.start(A,a,l.id,l.lease),true);
  assert.equal(await q.finish(B,b,l.id,l.lease,{fixture:true}),false);
  assert.equal(await q.finish(A,a,l.id,l.lease,{fixture:true}),true);
  assert.equal(await q.get(other,aj.id),null);
});
test("rotation fences pending, leased and started generations; no retired token reuse",async t=>{
  const {q,registry,a}=await paired(t);
  const started=(await q.enqueue(owner,A,"started",OP)).row;
  const l=await q.claim(A,a);assert.equal(await q.start(A,a,l.id,l.lease),true);
  const leased=(await q.enqueue(owner,A,"leased",OP)).row, ll=await q.claim(A,a);
  const pending=(await q.enqueue(owner,A,"pending",OP)).row;
  const c=await deviceDigest(tc);
  assert.equal(await registry.rotate(owner,A,1,c),true);
  assert.equal(await registry.auth(A,a),null);
  assert.equal(await registry.rotate(owner,A,2,a),false);
  assert.equal(await q.start(A,a,ll.id,ll.lease),false);
  assert.equal(await q.start(A,c,ll.id,ll.lease),false);
  assert.equal(await q.finish(A,a,l.id,l.lease,{fixture:true}),false);
  assert.equal(await q.claim(A,c),null);
  assert.equal((await q.get(owner,started.id)).state,"unknown");
  assert.equal((await q.get(owner,leased.id)).state,"cancelled");
  assert.equal((await q.get(owner,pending.id)).state,"cancelled");
  assert.equal((await q.enqueue(owner,A,"started",OP)).row.id,started.id);
  const fresh=(await q.enqueue(owner,A,"fresh",OP)).row;
  assert.equal((await q.claim(A,c)).id,fresh.id);
});
test("revocation denies next poll/START/result and cannot be silently reopened",async t=>{
  const {q,registry,a}=await paired(t);
  const ljob=(await q.enqueue(owner,A,"job",OP)).row,l=await q.claim(A,a);
  assert.equal(await registry.revoke(owner,A,1),true);
  assert.equal(await registry.auth(A,a),null);
  assert.equal(await q.claim(A,a),null);
  assert.equal(await q.start(A,a,l.id,l.lease),false);
  assert.equal(await q.finish(A,a,l.id,l.lease,{fixture:true}),false);
  assert.equal((await q.get(owner,ljob.id)).state,"cancelled");
  assert.equal((await q.enqueue(owner,A,"new",OP)).kind,"denied");
  assert.equal(await registry.rotate(owner,A,1,await deviceDigest(tc)),false);
});
test("normal lease and idempotency in scoped transport",async t=>{
  const {q,a,advance}=await paired(t);
  const first=(await q.enqueue(owner,A,"same",OP)).row;
  assert.equal((await q.enqueue(owner,A,"same",OP)).row.id,first.id);
  assert.equal((await q.enqueue(owner,A,"same","rdc_list_devices")).kind,"conflict");
  const l=await q.claim(A,a);advance(8000);const n=await q.claim(A,a);
  assert.notEqual(l.lease,n.lease);
  assert.equal(await q.start(A,a,l.id,l.lease),false);
  assert.equal(await q.start(A,a,n.id,n.lease),true);
  assert.equal(await q.start(A,a,n.id,n.lease),false);
  assert.equal(await q.finish(A,a,n.id,n.lease,{fixture:true}),true);
  assert.equal(await q.finish(A,a,n.id,n.lease,{fixture:true}),true);
  assert.equal(await q.finish(A,a,n.id,n.lease,{fixture:false}),false);
});
test("device-specific cancellation and pre-enqueue tombstone",async t=>{
  const {q,a}=await paired(t);
  assert.equal(await q.cancel(owner,B,"cancel"),false);
  assert.equal(await q.cancel(owner,A,"cancel"),true);
  const row=(await q.enqueue(owner,A,"cancel",OP)).row;
  assert.equal(row.state,"cancelled");
  assert.equal(await q.claim(A,a),null);
});

import worker from "../worker/device-worker.js";
async function userHash(user){
  const bytes=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(user));
  return Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,"0")).join("");
}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
test("candidate worker enforces owner and per-device authentication on every hop",async t=>{
  const {db,registry}=fixture(t),user="qa-owner",who=await userHash(user);
  const a=await deviceDigest(ta),b=await deviceDigest(tb);
  assert.equal(await registry.register(who,A,a),true);
  assert.equal(await registry.register(who,B,b),true);
  const post=(path,body,headers={})=>worker.fetch(new Request("https://qa.invalid"+path,{
    method:"POST",headers:{"Content-Type":"application/json",...headers},body:JSON.stringify(body)
  }),{DB:db});
  const call=(device,id=1)=>({jsonrpc:"2.0",id,method:"tools/call",params:{name:OP,arguments:{device_id:device}}});
  const h={"oai-authenticated-user-id":user,"Idempotency-Key":crypto.randomUUID()};
  assert.equal((await post("/admin/register",{})).status,404);
  assert.equal((await post("/pilot-agent/poll",{token:ta})).status,404);
  assert.equal((await (await post("/mcp",call(A))).json()).result.isError,true);
  assert.equal((await (await post("/mcp",call(A),{"oai-authenticated-user-id":"not-owner"})).json()).result.isError,true);
  assert.equal((await post("/device-agent/poll",{device_id:A,token:tb})).status,401);
  const client=post("/mcp",call(A),h);
  const poll=async (device_id,token)=>(await (await post("/device-agent/poll",{device_id,token})).json()).job;
  let job;
  for(let i=0;i<50&&!job;i++){job=await poll(A,ta);if(!job)await sleep(10)}
  assert.ok(job);
  assert.equal(await poll(B,tb),null);
  const body={id:job.id,lease:job.lease};
  const response=async (device_id,token,extra)=>(await (await post("/device-agent/result",{...body,device_id,token,...extra})).json());
  assert.deepEqual(await response(B,tb,{start:true}),{execute:false});
  assert.deepEqual(await response(A,ta,{start:true}),{execute:true});
  const marker="KASSENTRA_SITES_PILOT_OK:0123456789abcdef";
  const outcome={fixture:true,device_id:"local-lab",content:marker};
  assert.deepEqual(await response(A,ta,{outcome:{...outcome,device_id:B}}),{error:"bad_result"});
  assert.deepEqual(await response(A,ta,{outcome}),{accepted:true});
  const got=await (await client).json();
  assert.equal(JSON.parse(got.result.content[0].text).device_id,A);
  assert.equal((await (await post("/mcp",call(B),h)).json()).result.isError,true);
  const next=post("/mcp",call(A,2),{...h,"Idempotency-Key":crypto.randomUUID()});
  job=null;for(let i=0;i<50&&!job;i++){job=await poll(A,ta);if(!job)await sleep(10)}
  assert.ok(job);
  assert.equal(await registry.revoke(who,A,1),true);
  assert.equal((await post("/device-agent/result",{device_id:A,token:ta,id:job.id,lease:job.lease,start:true})).status,401);
  assert.equal((await (await next).json()).result.isError,true);
  assert.equal(await poll(B,tb),null);
});
test("generation CAS allows only one rotation for the same version",async t=>{
  const {registry}=await paired(t);
  const c=await deviceDigest(tc),d=await deviceDigest("4".repeat(64));
  const results=await Promise.all([registry.rotate(owner,A,1,c),registry.rotate(owner,A,1,d)]);
  assert.equal(results.filter(Boolean).length,1);
  assert.equal((await registry.auth(A,results[0]?c:d)).generation,2);
  assert.equal(await registry.auth(A,results[0]?d:c),null);
});
