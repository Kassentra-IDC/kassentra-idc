import test from "node:test";
import assert from "node:assert/strict";
import entry,{sha256} from "../server/entry.js";
import {openDatabase} from "../server/node.mjs";

const O="https://idc.example.test";
test("app journal: owner sees what the AI did on own machine only",async t=>{
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={DB:db,KASSENTRA_LINUX_READ_MODE:"release",IDC_PUBLIC_ORIGIN:O,IDC_OWNER_KEY_SHA256:await sha256("k".repeat(24)),KASSENTRA_LINUX_READ_CSRF_KEY:"c".repeat(64),IDC_FETCH_CLIENT_METADATA:"0"};
  const req=(path,headers={})=>entry.fetch(new Request(O+path,{headers}),env);
  const {DeviceRegistry,deviceDigest}=await import("../worker/device-scope.js");
  const A="77777777-7777-4777-8777-777777777777",B="88888888-8888-4888-8888-888888888888";
  const oh=await sha256("owner"),other=await sha256("someone");
  await new DeviceRegistry(env.DB).register(oh,A,await deviceDigest("7".repeat(64)));
  await new DeviceRegistry(env.DB).register(other,B,await deviceDigest("8".repeat(64)));
  await env.DB.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,name,created,expires) VALUES(?,'token','owner','Phone',0,?)").bind(await sha256("app-j"),Date.now()+600000).run();
  const now=Date.now();
  await env.DB.prepare("INSERT INTO stage1b_linux_journal(id,owner,device,epoch,created,op,summary,state) VALUES('j1',?,?,1,?,'rdc_run','ls -la','done')").bind(oh,A,now-120000).run();
  await env.DB.prepare("INSERT INTO stage1b_linux_journal(id,owner,device,epoch,created,op,summary,state) VALUES('j2',?,?,1,?,'rdc_run','secret','done')").bind(other,B,now).run();
  const H={Authorization:"Bearer app-j"};
  assert.equal((await req("/app/v1/journal?device="+A)).status,401);
  const r=await req("/app/v1/journal?device="+A,H);assert.equal(r.status,200);
  const j=await r.json();
  assert.equal(j.entries.length,1);
  assert.equal(j.entries[0].op,"idc_run");
  assert.equal(j.entries[0].summary,"ls -la");
  assert.equal(j.entries[0].result,"no_result");
  // Another owner's machine is not visible, even by its id.
  assert.equal((await req("/app/v1/journal?device="+B,H)).status,404);
  assert.equal((await req("/app/v1/journal",H)).status,404);
  // Migration 0034: search and document jobs are allowed by the jobs table.
  for(const op of ["rdc_search","rdc_doc_read"])
    await env.DB.prepare("INSERT INTO stage1b_linux_jobs(id,owner,device,generation,idem,op,created,expires,purge,state,request_args) VALUES(?,?,?,1,?,?,?,?,?,'pending','{}')").bind("job-"+op,oh,A,"idem-"+op,op,now,now+60000,now+120000).run();
});
