import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {DevicePairing,pairingDigest} from "../worker/device-pairing.js";
import {DeviceRegistry,deviceDigest} from "../worker/device-scope.js";
import worker from "../worker/pairing-worker.js";
const A="11111111-1111-4111-8111-111111111111",B="22222222-2222-4222-8222-222222222222";
const owner="a".repeat(64),other="b".repeat(64),code="e".repeat(32),token="1".repeat(64);
function fixture(t){
  const sqlite=new DatabaseSync(":memory:");
  for(const f of ["0002_device_scope.sql","0003_device_pairing.sql","0032_device_pairing.sql"])
    sqlite.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8"));
  t.after(()=>sqlite.close());
  const db={prepare(sql){return {bind(...args){const s=sqlite.prepare(sql);return {async first(){return s.get(...args)??null},async run(){return {meta:s.run(...args)}}}}}}};
  let now=100000;return {db,p:new DevicePairing(db,()=>now),r:new DeviceRegistry(db),advance:ms=>now+=ms};
}
test("pairing request cannot authorize execution; correct one-time approval binds owner",async t=>{
  const {p,r}=fixture(t),digest=await deviceDigest(token),cd=await pairingDigest(code);
  assert.equal(await p.request(A,digest,cd),true);
  assert.equal(await r.auth(A,digest),null);
  assert.equal(await p.approve(owner,A,await pairingDigest("f".repeat(32))),false);
  assert.equal(await p.approve(owner,A,cd),true);
  assert.deepEqual({...await r.auth(A,digest)},{owner,device:A,generation:1});
  assert.equal(await p.approve(other,A,cd),false);
  assert.equal(await p.request(A,digest,cd),false);
});
test("expiry and pending overwrite are denied",async t=>{
  const {p,r,advance}=fixture(t),d=await deviceDigest(token),c=await pairingDigest(code);
  assert.equal(await p.request(A,d,c),true);
  assert.equal(await p.request(A,await deviceDigest("2".repeat(64)),await pairingDigest("f".repeat(32))),false);
  advance(600001);
  assert.equal(await p.approve(owner,A,c),false);
  assert.equal(await r.auth(A,d),null);
  assert.equal(await p.request(A,d,c),true);
});
test("two owners cannot both approve the same code; digest cannot be registered twice",async t=>{
  const {p,r}=fixture(t),d=await deviceDigest(token),c=await pairingDigest(code);
  await p.request(A,d,c);
  const answers=await Promise.all([p.approve(owner,A,c),p.approve(other,A,c)]);
  assert.equal(answers.filter(Boolean).length,1);
  assert.equal((await r.auth(A,d)).owner,answers[0]?owner:other);
  assert.equal(await p.request(B,d,await pairingDigest("1".repeat(32))),false);
});
test("owner browser approval requires trusted identity, origin, exact parameters",async t=>{
  const {db,r}=fixture(t),d=await deviceDigest(token),c=await pairingDigest(code);
  const post=(path,body,headers={})=>worker.fetch(new Request("https://test.invalid"+path,{method:"POST",headers:{"Content-Type":"application/json",...headers},body:JSON.stringify(body)}),{DB:db});
  const headers={origin:"https://test.invalid","sec-fetch-site":"same-origin","oai-authenticated-user-id":"user-one"};
  assert.equal((await post("/device-pair/request",{device_id:A,credential_digest:d,code_digest:c,owner:"fake"})).status,400);
  assert.equal((await post("/device-pair/request",{device_id:A,credential_digest:d,code_digest:c})).status,202);
  assert.equal((await post("/owner-pair/approve",{device_id:A,code},{origin:"https://test.invalid","sec-fetch-site":"same-origin"})).status,401);
  assert.equal((await post("/owner-pair/approve",{device_id:A,code},{...headers,origin:"https://evil.invalid"})).status,403);
  assert.equal((await post("/owner-pair/approve",{device_id:A,code,owner:"fake"},headers)).status,400);
  assert.equal((await post("/owner-pair/approve",{device_id:A,code},headers)).status,200);
  assert.ok(await r.auth(A,d));
  assert.equal((await post("/owner-pair/revoke",{device_id:A,generation:1},{...headers,"oai-authenticated-user-id":"user-two"})).status,409);
  assert.equal((await post("/owner-pair/revoke",{device_id:A,generation:1},headers)).status,200);
  assert.equal(await r.auth(A,d),null);
});

test("trusted Cloudflare source is limited independently, retries preserve the pending row",async t=>{
  const {db}=fixture(t);
  const send=(n,ip)=>{
    const request=new Request("https://test.invalid/device-pair/request",{method:"POST",
      headers:{"Content-Type":"application/json","CF-Connecting-IP":ip},
      body:JSON.stringify({device_id:n+A.slice(1),credential_digest:String(n).repeat(64),code_digest:String(n).repeat(64)})});
    Object.defineProperty(request,"cf",{value:{}});
    return worker.fetch(request,{DB:db});
  };
  for(const n of [1,2,3,1])assert.equal((await send(n,"192.0.2.1")).status,202);
  assert.equal((await send(4,"192.0.2.1")).status,429);
  assert.equal((await send(4,"192.0.2.2")).status,202);
});
