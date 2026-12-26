import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {deviceDigest} from "../worker/device-scope.js";
import {pairingDigest,DevicePairing} from "../worker/device-pairing.js";
import worker from "../qa/owner-enrollment-entry.js";
const A="11111111-1111-4111-8111-111111111111", token="1".repeat(64), code="2".repeat(32);
const origin="https://fixture.invalid";
async function setup(t){
 const sqlite=new DatabaseSync(":memory:");
 for(const f of ["0002_device_scope.sql","0003_device_pairing.sql","0004_device_presence.sql"])sqlite.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8"));
 t.after(()=>sqlite.close());
 const db={prepare(sql){return {bind(...args){const s=sqlite.prepare(sql);return {async first(){return s.get(...args)??null},async all(){return {results:s.all(...args)}},async run(){return {meta:s.run(...args)}}}}}}};
 const digest=await deviceDigest(token),cd=await pairingDigest(code);
 const env={DB:db,KASSENTRA_OWNER_ENROLL_DEVICE:A,KASSENTRA_OWNER_ENROLL_DIGEST:digest,KASSENTRA_OWNER_ENROLL_CODE_HASH:cd,KASSENTRA_OWNER_ENROLL_UNTIL:String(Date.now()+600000),KASSENTRA_OWNER_ENROLL_CSRF_KEY:"a".repeat(64)};
 const visitor={"oai-authenticated-user-id":"owner","origin":origin,"sec-fetch-site":"same-origin"};
 const request=(path,body,headers={})=>worker.fetch(new Request(origin+path,{method:body===undefined?"GET":"POST",headers:{"content-type":typeof body==="string"?"application/x-www-form-urlencoded":"application/json",...headers},...(body!==undefined?{body:typeof body==="string"?body:JSON.stringify(body)}:{})}),env);
 const form=async(headers=visitor)=>{
   const r=await request("/owner-enroll",undefined,headers),html=await r.text();
   const m=html.match(/name="csrf" value="([^"]+)"/);assert.ok(m);
   return "confirm=yes&csrf="+m[1];
 };
 const registration={device_id:A,credential_digest:digest,code_digest:cd};
 return {db,env,visitor,request,registration,form};
}
test("pinned request, human owner approval, read-only contact and revoke",async t=>{
 const {request,visitor,registration,form}=await setup(t);
 assert.equal((await request("/owner-enroll")).status,401);
 assert.equal((await request("/owner-enroll/request",{...registration,credential_digest:"3".repeat(64)})).status,403);
 assert.equal((await request("/owner-enroll/request",registration)).status,202);
 assert.equal((await request("/device-agent/poll",{device_id:A,token})).status,401);
 assert.equal((await request("/owner-enroll/approve","confirm=yes")).status,401);
 assert.equal((await request("/owner-enroll/approve","confirm=yes",{...visitor,origin:"https://wrong.invalid"})).status,403);
 assert.equal((await request("/owner-enroll/approve","confirm=yes&owner=other",visitor)).status,400);
 assert.match(await (await request("/owner-enroll",undefined,visitor)).text(),/Home server/);
 const proof=await form();
 assert.equal((await request("/owner-enroll/approve","confirm=yes",visitor)).status,400);
 assert.equal((await request("/owner-enroll/approve",proof+"0",visitor)).status,403);
 assert.equal((await request("/owner-enroll/approve",proof,{...visitor,"oai-authenticated-user-id":"other"})).status,403);
 assert.equal((await request("/owner-enroll/approve",proof,{...visitor,"sec-fetch-site":"cross-site"})).status,403);
 // Actual dispatch can omit metadata. A valid signed proof remains necessary.
 assert.equal((await request("/owner-enroll/approve",proof,{"oai-authenticated-user-id":"owner","origin":"null"})).status,200);
 assert.equal((await request("/owner-enroll/approve",proof,visitor)).status,409);
 assert.equal((await request("/device-agent/poll",{device_id:A,token})).status,200);
 assert.equal((await request("/device-agent/result",{device_id:A,token})).status,404);
 assert.equal((await request("/mcp",{})).status,404);
 const revoke=await form();
 assert.equal((await request("/owner-enroll/revoke",proof,visitor)).status,403);
 assert.equal((await request("/owner-enroll/revoke",revoke,{...visitor,"oai-authenticated-user-id":"other"})).status,403);
 assert.equal((await request("/owner-enroll/revoke",revoke,visitor)).status,200);
 assert.equal((await request("/device-agent/poll",{device_id:A,token})).status,401);
});
test("preexisting pending credential mismatch cannot approve, even with matching code hash",async t=>{
 const {db,request,visitor,registration}=await setup(t);
 const pair=new DevicePairing(db);
 assert.equal(await pair.request(A,"4".repeat(64),registration.code_digest),true);
 assert.equal(await pair.approve("a".repeat(64),A,registration.code_digest,registration.credential_digest),false);
 assert.equal((await request("/owner-enroll/approve","confirm=yes",visitor)).status,400);
});
test("expired pilot denies new approval and contact",async t=>{
 const {env,request,visitor,registration}=await setup(t);
 env.KASSENTRA_OWNER_ENROLL_UNTIL=String(Date.now()-1);
 assert.equal((await request("/owner-enroll/request",registration)).status,403);
 assert.equal((await request("/owner-enroll/approve","confirm=yes",visitor)).status,403);
 assert.equal((await request("/device-agent/poll",{device_id:A,token})).status,403);
});
