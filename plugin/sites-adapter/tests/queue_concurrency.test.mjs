import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Queue } from "../worker/queue.js";

const FIXTURE="rdc_read_test_marker";
const NOW=1000;
function queueOn(sqlite){
  return new Queue({prepare(sql){return {bind(...args){
    const st=sqlite.prepare(sql);
    return {async first(){return st.get(...args)??null;},async run(){return {meta:st.run(...args)};}};
  }};}},()=>NOW,undefined,"1".repeat(64));
}

if(!isMainThread){
  const sqlite=new DatabaseSync(workerData.path);
  sqlite.exec("PRAGMA busy_timeout=3000");
  const q=queueOn(sqlite);
  const barrier=new Int32Array(workerData.barrier);
  Atomics.add(barrier,1,1);
  Atomics.notify(barrier,1);
  Atomics.wait(barrier,0,0,6000);
  try{
    const value=await q[workerData.method](...workerData.args);
    parentPort.postMessage({ok:true,value});
  }catch(e){
    parentPort.postMessage({ok:false,name:e.name,code:e.code});
  }finally{sqlite.close();}
}else{
  async function simultaneous(t,path,calls){
    const buffer=new SharedArrayBuffer(8);
    const barrier=new Int32Array(buffer);
    const workers=[];
    const until=Date.now()+5000;
    const result=Promise.all(calls.map(({method,args})=>new Promise((resolve,reject)=>{
      const w=new Worker(new URL(import.meta.url),{workerData:{path,barrier:buffer,method,args}});
      workers.push(w);
      w.once("message",m=>m.ok?resolve(m.value):reject(Error(JSON.stringify(m))));
      w.once("error",reject);
      w.once("exit",code=>{if(code)reject(Error("worker exit "+code));});
    })));
    // Register a rejection observer immediately; the result is still awaited below.
    result.catch(()=>{});
    t.after(()=>Promise.all(workers.map(w=>w.terminate())));
    while(Atomics.load(barrier,1)<calls.length&&Date.now()<until)
      await new Promise(r=>setTimeout(r,10));
    assert.equal(Atomics.load(barrier,1),calls.length);
    Atomics.store(barrier,0,1);
    Atomics.notify(barrier,0);
    return result;
  }

  test("independent SQLite writers fence concurrent claims and starts",{timeout:15000},async t=>{
    const dir=mkdtempSync(join(tmpdir(),"stage1b-claims-"));
    t.after(()=>rmSync(dir,{recursive:true,force:true}));
    const path=join(dir,"db.sqlite");
    const sqlite=new DatabaseSync(path);
    t.after(()=>sqlite.close());
    sqlite.exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000");
    sqlite.exec(readFileSync(new URL("../drizzle/0001_stage1b.sql",import.meta.url),"utf8"));
    const q=queueOn(sqlite);
    const row=(await q.enqueue("owner","key",FIXTURE)).row;
    const claim=await simultaneous(t,path,Array.from({length:4},()=>({method:"claim",args:[]})));
    const winners=claim.filter(Boolean);
    assert.equal(winners.length,1);
    assert.equal(winners[0].id,row.id);
    const starts=await simultaneous(t,path,Array.from({length:4},()=>({method:"start",args:[row.id,winners[0].lease]})));
    assert.equal(starts.filter(Boolean).length,1);
    assert.equal((await q.get("owner",row.id)).state,"started");
  });
}
