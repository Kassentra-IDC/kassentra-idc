import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {DeviceRegistry,DeviceQueue,deviceDigest,runArgs,sessionArgs,batchHash} from "../worker/device-scope.js";
import {LinuxGrant} from "../worker/linux-grant.js";
import {MIGRATIONS} from "../server/migrations.js";
import {cleanDeviceRules,deviceDenial,classify} from "../server/safety.js";
const A="11111111-1111-4111-8111-111111111111";
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))),v=>v.toString(16).padStart(2,"0")).join("");

async function fixture(t){
  const sqlite=new DatabaseSync(":memory:");
  for(const f of MIGRATIONS)sqlite.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8").replaceAll("--> statement-breakpoint",""));
  t.after(()=>sqlite.close());
  const db={prepare(sql){return {bind(...args){const s=sqlite.prepare(sql);return {async first(){return s.get(...args)??null},async all(){return {results:s.all(...args)}},async run(){return {meta:s.run(...args)}}}}}}};
  const digest=await deviceDigest("1".repeat(64)),owner=await hash("owner");
  assert.ok(await new DeviceRegistry(db).register(owner,A,digest));
  return {db,digest,owner};
}

test("read-only access lasts up to 30 days and lets through only reading tools", async t=>{
  const f=await fixture(t);
  const g=new LinuxGrant(f.db);
  assert.equal(await g.approve(f.owner,A,f.digest,1,Date.now()+20*86400000,"terminal-session"),false,"a working shift stays within 12 h");
  const until=Date.now()+20*86400000;
  assert.equal(await g.approve(f.owner,A,f.digest,1,until,"workspace-read"),true);
  const q=new DeviceQueue(f.db,undefined,undefined,"linux-read",until);
  for(const [op,a] of [["rdc_read_lines",{path:"a.txt",tail:5}],["rdc_search",{path:".",pattern:"x",mode:"filename",max_results:5}],["rdc_system_health",{}],["rdc_system_info",null]])
    assert.equal((await q.enqueue(f.owner,A,crypto.randomUUID(),op,a)).kind,"job",op);
  for(const [op,a] of [["rdc_run",{command:"ls"}],["rdc_write_file",{path:"a",content:"x",create_dirs:false}],["rdc_edit_lines",{path:"a",start_line:1,end_line:1,new_text:""}],["rdc_screen_screenshot",{}],["rdc_batch",{commands:["ls"]}]])
    assert.notEqual((await q.enqueue(f.owner,A,crypto.randomUUID(),op,a)).kind,"job",op);
});

test("new tools take only exact arguments", async()=>{
  assert.deepEqual(runArgs({command:"make",wait_seconds:40}),{command:"make",wait_seconds:40});
  assert.equal(runArgs({command:"make",wait_seconds:40,background:true}),null);
  assert.equal(runArgs({command:"make",background:false}),null);
  assert.equal(sessionArgs("rdc_read_lines",{path:"../a",tail:5}),null);
  assert.equal(sessionArgs("rdc_edit_lines",{path:"a",start_line:3,end_line:1,new_text:""}),null);
  assert.equal(sessionArgs("rdc_batch",{commands:Array(11).fill("ls")}),null);
  assert.equal(sessionArgs("rdc_restore",{backup_id:"b-1;rm"}),null);
  assert.match(await batchHash(["ls","pwd"]),/^[0-9a-f]{64}$/);
});

test("machine limits refuse writes, forbidden commands and other folders", ()=>{
  assert.equal(cleanDeviceRules({readonly:true,deny:["nope"],folders:[]}),null);
  assert.equal(cleanDeviceRules({readonly:false,deny:[],folders:["../x"]}),null);
  const r=cleanDeviceRules({readonly:false,deny:["delete","sudo"],folders:["projects/app/"]});
  assert.deepEqual(r,{readonly:false,workspace_only:false,files_home:false,deny:["delete","sudo"],folders:["projects/app"]});
  assert.equal(deviceDenial("idc_run",{command:"rm -rf build"},r),"delete");
  assert.equal(deviceDenial("idc_batch",{commands:["ls","sudo apt update"]},r),"sudo");
  assert.equal(deviceDenial("idc_run",{command:"ls"},r),null);
  assert.equal(deviceDenial("idc_file_read",{path:"projects/app/src/a.kt",offset_bytes:0},r),null);
  assert.equal(deviceDenial("idc_file_read",{path:"secrets/a",offset_bytes:0},r),"folder");
  assert.equal(deviceDenial("idc_search",{path:".",pattern:"x",mode:"content",max_results:5},r),"folder");
  const ro={readonly:true,deny:[],folders:[]};
  assert.equal(deviceDenial("idc_write_file",{path:"a",content:"",create_dirs:false},ro),"read-only");
  assert.equal(deviceDenial("idc_read_lines",{path:"a"},ro),null);
  assert.deepEqual(classify("idc_batch",{commands:["ls","rm -rf x"]},{off:[],custom:[]}),["delete"]);
});
