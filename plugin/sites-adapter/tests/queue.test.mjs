import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Queue, TTL_MS } from "../worker/queue.js";
import worker from "../worker/index.js";

const schema = ["0000_pilot.sql","0001_stage1b.sql"]
  .map(f=>readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8")).join("\n");
const LIST="rdc_list_devices", READ="rdc_read_test_marker";
const db = sqlite => ({prepare(sql) {
  return {bind(...args) {
    const st=sqlite.prepare(sql);
    return {async first(){return st.get(...args)??null;},
      async run(){return {meta:st.run(...args)};}};
  }};
}});
function env(t) {
  const sqlite=new DatabaseSync(":memory:");sqlite.exec(schema);
  t.after(()=>sqlite.close());
  let time=100_000;
  return {sqlite,d1:db(sqlite),q:new Queue(db(sqlite),()=>time,undefined,"1".repeat(64)),advance:ms=>{time+=ms;}};
}

test("retry returns the same job per owner; key cannot change operation",async t=>{
  const {q}=env(t);
  const a=await q.enqueue("one","key",LIST);
  const b=await q.enqueue("one","key",LIST);
  assert.equal(a.row.id,b.row.id);
  assert.equal((await q.enqueue("one","key",READ)).kind,"conflict");
  assert.notEqual((await q.enqueue("two","key",READ)).row.id,a.row.id);
});

test("queue capacity never blocks replay of an existing key",async t=>{
  const {q}=env(t);
  const requests=await Promise.all(Array.from({length:9},(_,i)=>q.enqueue("one","k"+i,LIST)));
  assert.equal(requests.filter(r=>r.kind==="job").length,8);
  const i=requests.findIndex(r=>r.kind==="job");
  assert.equal((await q.enqueue("one","k"+i,LIST)).row.id,requests[i].row.id);
  assert.equal((await q.enqueue("two","another",LIST)).kind,"full");
});

test("concurrent claims choose one winner; expired unstarted lease recovers",async t=>{
  const {q,advance}=env(t);
  const job=(await q.enqueue("one","k",LIST)).row;
  const leases=(await Promise.all([q.claim(),q.claim(),q.claim()])).filter(Boolean);
  assert.equal(leases.length,1);
  advance(8000);
  const current=await q.claim();
  assert.equal(current.id,job.id);
  assert.notEqual(current.lease,leases[0].lease);
  assert.equal(await q.start(job.id,leases[0].lease),false);
  assert.equal(await q.start(job.id,current.lease),true);
});

test("start is one-shot and only the same saved result can be acknowledged again",async t=>{
  const {q,advance}=env(t);
  await q.enqueue("one","k",LIST);
  const job=await q.claim();
  const permits=await Promise.all([q.start(job.id,job.lease),q.start(job.id,job.lease)]);
  assert.deepEqual(permits.sort(),[false,true]);
  advance(8000);
  assert.equal(await q.claim(),null);
  assert.equal(await q.finish(job.id,"other",{fixture:true}),false);
  assert.equal(await q.finish(job.id,job.lease,{fixture:true}),true);
  assert.equal(await q.finish(job.id,job.lease,{fixture:true}),true);
  assert.equal(await q.finish(job.id,job.lease,{fixture:false}),false);
  assert.equal((await q.get("one",job.id)).state,"done");
});

test("TTL distinguishes never started from unknown and preserves deduplication until purge",async t=>{
  const {q,advance}=env(t);
  const old=(await q.enqueue("one","a",LIST)).row;
  const started=await q.claim();
  assert.equal(await q.start(started.id,started.lease),true);
  const queued=(await q.enqueue("one","b",READ)).row;
  advance(TTL_MS);
  assert.equal(await q.claim(),null);
  assert.equal((await q.get("one",old.id)).state,"unknown");
  assert.equal((await q.get("one",queued.id)).state,"expired");
  assert.equal(await q.finish(old.id,started.lease,{fixture:true}),false);
  assert.equal((await q.enqueue("one","a",LIST)).row.id,old.id);
  advance(300000);
  assert.notEqual((await q.enqueue("one","a",LIST)).row.id,old.id);
});

test("owner-scoped cancellation fences results and unstarted tasks",async t=>{
  const {q}=env(t);
  let row=(await q.enqueue("one","k",LIST)).row;
  assert.equal(await q.cancel("two","k"),true);
  assert.equal((await q.get("one",row.id)).state,"pending");
  assert.equal(await q.cancel("one","k"),true);
  assert.equal(await q.claim(),null);
  assert.equal((await q.get("one",row.id)).state,"cancelled");
  assert.equal(await q.get("two",row.id),null);
  row=(await q.enqueue("one","next",READ)).row;
  const l=await q.claim();
  assert.equal(await q.start(row.id,l.lease),true);
  assert.equal(await q.cancel("one","next"),true);
  assert.equal(await q.finish(row.id,l.lease,{fixture:true}),false);
});

test("reopen SQLite file recovers queued work and will not replay a started job",async t=>{
  const dir=mkdtempSync(join(tmpdir(),"stage1b-queue-"));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  let time=0;
  const name=join(dir,"db.sqlite");
  let sqlite=new DatabaseSync(name);sqlite.exec(schema);
  t.after(()=>sqlite?.close());
  let q=new Queue(db(sqlite),()=>time,undefined,"1".repeat(64));
  await q.enqueue("one","k",LIST);
  const old=await q.claim();
  sqlite.close();
  sqlite=new DatabaseSync(name);q=new Queue(db(sqlite),()=>time,undefined,"1".repeat(64));
  time+=8000;
  const retry=await q.claim();
  assert.equal(retry.id,old.id);
  assert.notEqual(retry.lease,old.lease);
  assert.equal(await q.start(retry.id,retry.lease),true);
  sqlite.close();
  sqlite=new DatabaseSync(name);q=new Queue(db(sqlite),()=>time,undefined,"1".repeat(64));
  time+=8000;
  assert.equal(await q.claim(),null);
  assert.equal(await q.finish(retry.id,retry.lease,{fixture:true}),true);
});

test("worker roundtrip with existing routes: auth, lease fence and fixture result",async t=>{
  const {d1}=env(t);
  const token="a".repeat(64);
  const workerEnv={DB:d1,KASSENTRA_PILOT_TOKEN:token};
  const post=(path,body,headers={})=>worker.fetch(new Request("https://fixture.invalid"+path,{
    method:"POST",body:JSON.stringify(body),headers:{"content-type":"application/json",...headers}
  }),workerEnv);
  const call={jsonrpc:"2.0",id:1,method:"tools/call",params:{name:READ,arguments:{}}};
  assert.equal((await (await post("/mcp",call)).json()).result.isError,true);
  assert.equal((await post("/pilot-agent/poll",{token:"b".repeat(64)})).status,401);
  const headers={"oai-authenticated-user-id":"test-owner","Idempotency-Key":"11111111-1111-4111-8111-111111111111"};
  const client=post("/mcp",call,headers);
  let job;
  for(let i=0;i<50&&!job;i++){
    ({job}=await (await post("/pilot-agent/poll",{token},{"X-IDC-Operations":"idc"})).json());
    if(!job)await new Promise(r=>setTimeout(r,5));
  }
  assert.ok(job);
  assert.equal(job.op,"idc_read_test_marker");
  const body={token,id:job.id,lease:job.lease};
  const agent=async data=>(await post("/pilot-agent/result",{...body,...data})).json();
  assert.deepEqual(await agent({start:true}),{execute:true});
  assert.deepEqual(await agent({start:true}),{execute:false});
  assert.deepEqual(await agent({outcome:{fixture:true,device_id:"local-lab",content:"wrong"}}),{error:"bad_result"});
  const outcome={fixture:true,device_id:"local-lab",content:"KASSENTRA_SITES_PILOT_OK:0123456789abcdef"};
  assert.deepEqual(await agent({outcome}),{accepted:true});
  assert.deepEqual(await agent({outcome}),{accepted:true});
  const got=await (await client).json();
  assert.equal(JSON.parse(got.result.content[0].text).content,outcome.content);
  assert.deepEqual(await (await post("/mcp",call,headers)).json(),got);
  assert.equal((await post("/pilot-agent/new-route",{token})).status,404);
});

test("worker cancellation with same scoped key and cancellation before start",async t=>{
  const {d1}=env(t);
  const token="b".repeat(64);
  const workerEnv={DB:d1,KASSENTRA_PILOT_TOKEN:token};
  const key="22222222-2222-4222-8222-222222222222";
  const post=(path,body,user)=>worker.fetch(new Request("https://fixture.invalid"+path,{
    method:"POST",body:JSON.stringify(body),headers:{"content-type":"application/json",
      ...(user?{"oai-authenticated-user-id":user,"Idempotency-Key":key}:{})}
  }),workerEnv);
  const call={jsonrpc:"2.0",id:3,method:"tools/call",params:{name:LIST,arguments:{}}};
  const pending=post("/mcp",call,"owner");
  let job;
  for(let i=0;i<50&&!job;i++){
    ({job}=await (await post("/pilot-agent/poll",{token})).json());
    if(!job)await new Promise(r=>setTimeout(r,5));
  }
  assert.ok(job);
  const cancel={jsonrpc:"2.0",method:"notifications/cancelled",params:{requestId:3}};
  assert.equal((await post("/mcp",cancel,"other")).status,202);
  assert.equal((await post("/mcp",cancel,"owner")).status,202);
  const start=await post("/pilot-agent/result",{token,id:job.id,lease:job.lease,start:true});
  assert.deepEqual(await start.json(),{execute:false});
  assert.equal((await (await pending).json()).result.content[0].text,"Задача отменена.");
});

test("cancellation preceding enqueue leaves an owner-scoped tombstone",async t=>{
  const {q}=env(t);
  await q.cancel("owner","key");
  const job=(await q.enqueue("owner","key",LIST)).row;
  assert.equal(job.state,"cancelled");
  assert.equal(await q.claim(),null);
  const other=(await q.enqueue("other","key",LIST)).row;
  assert.equal((await q.claim()).id,other.id);
});

test("credential rotation fences old leases and old started results",async t=>{
  const {d1}=env(t);
  const q=new Queue(d1);
  const token="a".repeat(64), next="b".repeat(64);
  let current=token;
  const post=async (path,body,credential=current)=>worker.fetch(new Request("https://fixture.invalid"+path,{
    method:"POST",body:JSON.stringify({token:credential,...body}),headers:{"content-type":"application/json"}
  }),{DB:d1,KASSENTRA_PILOT_TOKEN:current});
  await q.enqueue("owner","k1",LIST);
  const {job:l}=await (await post("/pilot-agent/poll",{})).json();
  const key={id:l.id,lease:l.lease};
  current=next;
  assert.equal((await post("/pilot-agent/result",{...key,start:true},token)).status,401);
  assert.deepEqual(await (await post("/pilot-agent/result",{...key,start:true})).json(),{execute:false});
  await q.enqueue("owner","k2",LIST);
  const {job:m}=await (await post("/pilot-agent/poll",{})).json();
  const other={id:m.id,lease:m.lease};
  assert.deepEqual(await (await post("/pilot-agent/result",{...other,start:true})).json(),{execute:true});
  current=token;
  assert.deepEqual(await (await post("/pilot-agent/result",{...other,outcome:{error:true}})).json(),{accepted:false});
});

test("cancellation refuses rather than falsely acknowledging a full tombstone store",async t=>{
  const {sqlite,d1}=env(t);
  const now=Date.now();
  const insert=sqlite.prepare("INSERT INTO stage1b_jobs(id,owner,idem,created,expires,purge,state) VALUES(?,?,?,?,?,?,'cancelled')");
  for(let i=0;i<512;i++)insert.run("id"+i,"owner","key"+i,now,now+30000,now+330000);
  const cancel={jsonrpc:"2.0",method:"notifications/cancelled",params:{requestId:1}};
  const res=await worker.fetch(new Request("https://fixture.invalid/mcp",{
    method:"POST",body:JSON.stringify(cancel),headers:{"content-type":"application/json",
       "oai-authenticated-user-id":"owner","Idempotency-Key":"33333333-3333-4333-8333-333333333333"}
  }),{DB:d1,KASSENTRA_PILOT_TOKEN:"a".repeat(64)});
  assert.equal(res.status,409);
});
