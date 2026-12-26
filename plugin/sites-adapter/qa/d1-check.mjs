import { Queue, TTL_MS } from "../worker/queue.js";

const READ = "rdc_read_test_marker", LIST = "rdc_list_devices";
const A = "a".repeat(64), B = "b".repeat(64);
const check = (value, name) => { if (!value) throw new Error(name); };

// Runs only in a separate QA database. Do not bind the active pilot database.
export async function runD1Checks(db) {
  const guard = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='kassentra_c32_qa'").first();
  check(guard?.name === "kassentra_c32_qa", "qa_guard_missing");
  const run = await db.prepare("INSERT INTO kassentra_c32_qa(id,state) VALUES(1,'running') ON CONFLICT(id) DO NOTHING RETURNING id").first();
  if (!run) {
    const old = await db.prepare("SELECT state,report FROM kassentra_c32_qa WHERE id=1").first();
    return old?.report ? JSON.parse(old.report) : {state:old?.state ?? "unknown"};
  }
  const passed=[];
  let now=Date.now(), phase="initial";
  const qa = "qa:c32:"+crypto.randomUUID();
  const q = new Queue(db,()=>now,undefined,A);
  const changed = new Queue(db,()=>now,undefined,B);
  const ok = (v,name)=>{ phase=name; check(v,name); passed.push(name); };
  let result;
  try {
    const jobs=await Promise.all(Array.from({length:8},()=>q.enqueue(qa,"one",READ)));
    const id=jobs[0].row.id;
    ok(jobs.every(x=>x.kind==="job"&&x.row.id===id),"concurrent_idempotency");
    ok((await q.enqueue(qa,"one",LIST)).kind==="conflict","operation_conflict");
    ok(await q.get(qa+":other",id)===null,"owner_isolation");
    const leases=(await Promise.all(Array.from({length:8},()=>q.claim()))).filter(Boolean);
    ok(leases.length===1&&leases[0].id===id,"concurrent_claim");
    let lease=leases[0].lease;
    ok(await changed.start(id,lease)===false,"rotated_credential_denied");
    now+=8000;
    const reclaim=await changed.claim();
    ok(reclaim?.id===id&&reclaim.lease!==lease,"expired_lease_reclaimed");
    ok(await q.start(id,lease)===false,"old_lease_denied");
    lease=reclaim.lease;
    const permits=await Promise.all(Array.from({length:8},()=>changed.start(id,lease)));
    ok(permits.filter(Boolean).length===1,"single_execution_permit");
    ok(await changed.claim()===null,"started_never_reclaimed");
    ok(await q.finish(id,lease,{fixture:true})===false,"wrong_authority_finish_denied");
    ok(await changed.finish(id,lease,{fixture:true}),"persist_result");
    const reopened=new Queue(db,()=>now,undefined,B);
    ok(await reopened.finish(id,lease,{fixture:true}),"idempotent_result_ack");
    ok(await reopened.finish(id,lease,{fixture:false})===false,"changed_result_denied");
    ok((await reopened.get(qa,id)).state==="done","durable_result_visible");
    const cancelKey="cancel";
    ok(await q.cancel(qa,cancelKey),"cancel_tombstone");
    const cancelled=await q.enqueue(qa,cancelKey,READ);
    ok(cancelled.row.state==="cancelled"&&await q.claim()===null,"cancel_prevents_execution");
    const late=(await q.enqueue(qa,"late",READ)).row;
    const lateLease=await q.claim();
    ok(await q.start(late.id,lateLease.lease),"start_before_expiry");
    const unstarted=(await q.enqueue(qa,"unstarted",LIST)).row;
    now+=TTL_MS;
    ok(await q.claim()===null,"expired_not_claimed");
    ok((await q.get(qa,late.id)).state==="unknown","started_expiry_unknown");
    ok((await q.get(qa,unstarted.id)).state==="expired","unstarted_expiry");
    ok(await q.finish(late.id,lateLease.lease,{fixture:true})===false,"late_result_denied");
    result={state:"passed",passed,failed:[]};
  } catch {
    result={state:"failed",passed,failed:[phase]};
  }
  // Remove only this synthetic run's jobs; preserve the one-time report.
  await db.prepare("DELETE FROM stage1b_jobs WHERE owner=?").bind(qa).run();
  await db.prepare("UPDATE kassentra_c32_qa SET state=?,report=? WHERE id=1").bind(result.state,JSON.stringify(result)).run();
  return result;
}
