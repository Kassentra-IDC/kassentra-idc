import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {DeviceRegistry,deviceDigest} from "../worker/device-scope.js";
import {DevicePresence} from "../worker/device-presence.js";
import worker from "../worker/pairing-worker.js";
const A="11111111-1111-4111-8111-111111111111", B="22222222-2222-4222-8222-222222222222";
const ta="1".repeat(64),tb="2".repeat(64),tc="3".repeat(64);
async function setup(t){
  const sqlite=new DatabaseSync(":memory:");
  for(const f of ["0002_device_scope.sql","0003_device_pairing.sql","0004_device_presence.sql"])
    sqlite.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8"));
  t.after(()=>sqlite.close());
  const db={prepare(sql){return {bind(...args){const s=sqlite.prepare(sql);return {async first(){return s.get(...args)??null},async all(){return {results:s.all(...args)}},async run(){return {meta:s.run(...args)}}}}}}};
  const hash=async v=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(v))),x=>x.toString(16).padStart(2,"0")).join("");
  const owner=await hash("fixture-owner"),other=await hash("fixture-other");
  const a=await deviceDigest(ta),b=await deviceDigest(tb),c=await deviceDigest(tc);
  const reg=new DeviceRegistry(db);
  assert.equal(await reg.register(owner,A,a),true);
  assert.equal(await reg.register(other,B,b),true);
  let now=100000;
  return {db,reg,a,b,c,owner,other,p:new DevicePresence(db,()=>now),advance:ms=>now+=ms};
}
test("presence is owner scoped, initially unknown and expires",async t=>{
  const {p,a,b,owner,other,advance}=await setup(t);
  assert.deepEqual(await p.list(owner),[{device_id:A,generation:1,last_contact_ms:null,recent_contact:false}]);
  assert.equal(await p.touch(A,b),false);
  assert.equal(await p.touch(A,a),true);
  assert.deepEqual(await p.list(owner),[{device_id:A,generation:1,last_contact_ms:100000,recent_contact:true}]);
  assert.deepEqual(await p.list(other),[{device_id:B,generation:1,last_contact_ms:null,recent_contact:false}]);
  advance(15001);
  assert.equal((await p.list(owner))[0].recent_contact,false);
});
test("frequent polls coalesce writes; old clocks cannot extend freshness",async t=>{
  const {p,a,owner,advance}=await setup(t);
  assert.equal(await p.touch(A,a),true);
  advance(1000);assert.equal(await p.touch(A,a),true);
  assert.equal((await p.list(owner))[0].last_contact_ms,100000);
  advance(4000);assert.equal(await p.touch(A,a),true);
  assert.equal((await p.list(owner))[0].last_contact_ms,105000);
  advance(-10000);assert.equal(await p.touch(A,a),true);
  assert.equal((await p.list(owner))[0].recent_contact,false);
});
test("rotation and revocation fence past presence",async t=>{
  const {p,reg,a,c,owner}=await setup(t);
  assert.equal(await p.touch(A,a),true);
  assert.equal(await reg.rotate(owner,A,1,c),true);
  assert.equal(await p.touch(A,a),false);
  assert.deepEqual(await p.list(owner),[{device_id:A,generation:2,last_contact_ms:null,recent_contact:false}]);
  assert.equal(await p.touch(A,c),true);
  assert.equal(await reg.revoke(owner,A,2),true);
  assert.equal(await p.touch(A,c),false);
  assert.deepEqual(await p.list(owner),[]);
});
test("actual worker poll updates only valid credentials; owner GET returns no secret",async t=>{
  const {db}=await setup(t);
  const req=(path,method,body,headers={})=>worker.fetch(new Request("https://fixture.invalid"+path,{method,headers:{"Content-Type":"application/json",...headers},...(body?{body:JSON.stringify(body)}:{})}),{DB:db});
  const list=async(user)=>req("/owner-pair/devices","GET",null,user?{"oai-authenticated-user-id":user}:{});
  assert.equal((await list(null)).status,401);
  assert.equal((await req("/device-agent/poll","POST",{device_id:A,token:tb})).status,401);
  assert.equal((await (await list("fixture-owner")).json()).devices[0].recent_contact,false);
  assert.equal((await req("/device-agent/poll","POST",{device_id:A,token:ta})).status,200);
  const response=await list("fixture-owner"), data=await response.json();
  assert.equal(response.headers.get("cache-control"),"no-store");
  assert.deepEqual(Object.keys(data.devices[0]).sort(),["device_id","generation","last_contact_ms","recent_contact"]);
  assert.equal(data.devices[0].recent_contact,true);
  assert.equal((await (await list("fixture-other")).json()).devices[0].recent_contact,false);
  assert.equal((await req("/owner-pair/devices?owner=fixture-other","GET",null,{"oai-authenticated-user-id":"fixture-owner"})).status,404);
});
