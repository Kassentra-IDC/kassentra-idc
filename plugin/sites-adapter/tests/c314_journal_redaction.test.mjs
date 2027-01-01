import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import entry,{sha256} from "../server/entry.js";
import {openDatabase} from "../server/node.mjs";
import {MIGRATIONS} from "../server/migrations.js";
import {DeviceRegistry,DeviceQueue,deviceDigest,journalSummary} from "../worker/device-scope.js";
import {LinuxGrant} from "../worker/linux-grant.js";

const O="https://idc.example.test";
const MARK="C314_SECRET_MARKER_9f3a";
const PAIR="739159";

test("C314 journal summaries carry only safe whitelisted fields and never secrets",async t=>{
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={DB:db,KASSENTRA_LINUX_READ_MODE:"release",IDC_PUBLIC_ORIGIN:O,IDC_OWNER_KEY_SHA256:await sha256("k".repeat(24)),KASSENTRA_LINUX_READ_CSRF_KEY:"c".repeat(64),IDC_FETCH_CLIENT_METADATA:"0"};
  const A="99999999-9999-4999-8999-999999999999";
  const owner=await sha256("owner"),digest=await deviceDigest("9".repeat(64));
  await new DeviceRegistry(db).register(owner,A,digest);
  const grant=new LinuxGrant(db),q=new DeviceQueue(db,undefined,undefined,"linux-read");
  let seq=0,untilBase=Date.now()+600000;
  async function allow(scope){
    const active=sqlite.prepare("SELECT expires FROM stage1b_linux_grant_epochs WHERE device=? AND generation=1 AND revoked=0").all(A);
    for(const r of active)assert.equal(await grant.revoke(owner,A,digest,1,r.expires),true);
    assert.equal(await grant.approve(owner,A,digest,1,untilBase+(++seq)*1000,scope),true,"approve "+scope);
  }
  await allow("system-info");
  const enqueue=async(op,args=null)=>{
    const r=await q.enqueue(owner,A,crypto.randomUUID(),op,args);
    assert.equal(r.kind,"job",op+" denied");
    const lease=await q.claim(A,digest);assert.ok(lease,"claim "+op);
    assert.equal(await q.start(A,digest,lease.id,lease.lease),true,"start "+op);
    assert.equal(await q.finish(A,digest,lease.id,lease.lease,{ok:true}),true,"finish "+op);
    const row=sqlite.prepare("SELECT op,summary FROM stage1b_linux_journal WHERE id=?").get(r.row.id);
    assert.equal(row.op,op);
    assert.ok(!row.summary.includes(MARK),"secret marker leaked in "+op+": "+row.summary);
    return row.summary;
  };
  const sid="s-"+"0".repeat(32);

  const system=await enqueue("rdc_system_info");
  assert.equal(system,"{system_info}");
  await allow("diagnostics");
  assert.equal(await enqueue("rdc_list_processes"),"{process_list}");
  await allow("workspace-read");
  assert.equal(await enqueue("rdc_list_dir"),"{dir_list}");
  const rf=await enqueue("rdc_read_file",{path:"README.md",offset_bytes:5});
  assert.match(rf,/README\.md.*5/);
  await allow("terminal-session-android");
  const fileRead=await enqueue("rdc_file_read",{path:"docs/a.txt",offset_bytes:10});
  assert.match(fileRead,/docs\/a\.txt.*10/);
  assert.match(await enqueue("rdc_file_info",{path:"docs/a.txt"}),/docs\/a\.txt/);
  const write=await enqueue("rdc_write_file",{path:"docs/a.txt",content:"WRITE "+MARK,create_dirs:true});
  assert.match(write,/docs\/a\.txt; 29 \{chars\}; \{create_dirs\}/);
  const edit=await enqueue("rdc_edit_file",{path:"docs/a.txt",old_string:MARK+"old",new_string:MARK+"new",expected_replacements:2});
  assert.match(edit,/docs\/a\.txt/);assert.match(edit,/\{replacements\} 2/);assert.match(edit,/\{old\} \d+ \{chars\}/);
  const move=await enqueue("rdc_move",{from:"docs/a.txt",to:"docs/b.txt",overwrite:true});
  assert.match(move,/docs\/a\.txt -> docs\/b\.txt/);
  // C312 added these ops to the worker but not to the jobs CHECK constraint; check their summaries directly.
  const search=journalSummary("rdc_search",{path:".",pattern:MARK+".+",mode:"content",max_results:20});
  assert.match(search,/\{mode\} content/);assert.match(search,/\{pattern\} \d+ \{chars\}/);assert.ok(!search.includes(MARK));
  const doc=journalSummary("rdc_doc_read",{path:"docs/a.pdf",offset_chars:3});
  assert.match(doc,/docs\/a\.pdf/);assert.ok(!doc.includes(MARK));
  const run=await enqueue("rdc_run",{command:"git status "+MARK});
  assert.match(run,/^\{command\} git; \d+ \{chars\}$/);
  const bg=await enqueue("rdc_run",{command:"echo "+MARK,background:true});
  assert.match(bg,/^\{command\} echo; \d+ \{chars\}; \{background\}$/);
  await enqueue("rdc_process_output",{session_id:sid,stream:"stdout",offset_bytes:0});
  const input=await enqueue("rdc_process_input",{session_id:sid,data:MARK+"\nsecret",add_newline:true});
  assert.match(input,/\{process_input\}; \d+ \{chars\}/);
  await enqueue("rdc_kill",{session_id:sid});
  assert.equal(await enqueue("rdc_screen_screenshot",{}),"{screenshot}");
  const si=await enqueue("rdc_screen_input",{action:"text",text:"SCREEN "+MARK});
  assert.match(si,/\{screen_input\}: text; \d+ \{chars\}/);
  const sk=await enqueue("rdc_screen_input",{action:"keys",keys:"ctrl+shift+x"});
  assert.ok(!sk.includes("ctrl+shift+x"));
  const sb=await enqueue("rdc_screen_batch",{actions:[{action:"text",text:"BATCH "+MARK},{action:"wait",ms:10}],screenshot:false});
  assert.match(sb,/\{screen_batch\}: 2/);
  assert.match(await enqueue("rdc_android_build",{project:"android",task:"assembleDebug"}),/android: assembleDebug/);
  assert.match(await enqueue("rdc_app_launch",{app:"com.example.app"}),/com\.example\.app/);
  assert.equal(await enqueue("rdc_system_health",{}),"{health}");
  assert.equal(await enqueue("rdc_agent_list",{}),"{agent_list}");
  const agent=await enqueue("rdc_agent_start",{agent:"codex",prompt:"PROMPT "+MARK,mode:"read",workdir:"project"});
  assert.match(agent,/\{agent\} codex; \{mode\} read; \{prompt\} \d+ \{chars\}/);
  assert.equal(await enqueue("rdc_window_list",{}),"{window_list}");
  await enqueue("rdc_window_activate",{window_id:"{12345678-1234-4234-8234-123456789012}"});
  assert.equal(await enqueue("rdc_clipboard_get",{}),"{clipboard_read}");
  const clip=await enqueue("rdc_clipboard_set",{text:"CLIP "+MARK});
  assert.match(clip,/\{clipboard_write\}: \d+ \{chars\}/);
  assert.match(await enqueue("rdc_a11y_tree",{app:"com.example.app"}),/com\.example\.app/);
  const a11y=await enqueue("rdc_a11y_act",{app:"com.example.app",path:"1/2/3",action:"set_text",name:"name "+MARK,text:"text "+MARK});
  assert.match(a11y,/\{action\} set_text; \{app\} com\.example\.app/);
  const serial="ABC123";
  assert.equal(await enqueue("rdc_adb_devices",{}),"{adb_devices}");
  const shell=await enqueue("rdc_adb_shell",{serial,command:"ls "+MARK});
  assert.match(shell,/^\{adb_command\} ls; \d+ \{chars\}$/);
  await enqueue("rdc_adb_push",{serial,local:"a.bin",remote:"/sdcard/a.bin"});
  await enqueue("rdc_adb_pull",{serial,remote:"/sdcard/a.bin",local:"b.bin"});
  await enqueue("rdc_adb_install",{serial,apk:"app.apk"});
  await enqueue("rdc_adb_connect",{address:"10.0.0.5:5555"});
  const pair=await enqueue("rdc_adb_pair",{address:"10.0.0.5:5556",code:PAIR});
  assert.equal(pair,"{adb_pair}");
  await enqueue("rdc_adb_screenshot",{serial});
  const adbInput=await enqueue("rdc_adb_input",{serial,action:"text",text:"ADB "+MARK});
  assert.match(adbInput,/\{adb_input\}: text; \d+ \{chars\}/);
  const adbKey=await enqueue("rdc_adb_input",{serial,action:"key",key:"VOLUME_UP"});
  assert.ok(!adbKey.includes("VOLUME_UP"));
  await enqueue("rdc_adb_logcat",{serial,level:"E",package:"com.example.app"});
  await enqueue("rdc_adb_awake",{serial,on:true});
  await enqueue("rdc_adb_launch",{serial,package:"com.example.app"});

  const rows=sqlite.prepare("SELECT op,summary FROM stage1b_linux_journal").all();
  assert.ok(rows.length>=40);
  for(const row of rows){
    assert.ok(!row.summary.includes(MARK),"marker leaked in "+row.op);
    assert.ok(!row.summary.includes(PAIR),"pairing code leaked in "+row.op);
    assert.ok(!row.summary.includes("10.0.0.5"),"adb address leaked in "+row.op);
    assert.ok(!row.summary.includes("ABC123"),"serial leaked in "+row.op);
  }

  await db.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,name,created,expires) VALUES(?,'token','owner','Phone',0,?)").bind(await sha256("app-c314"),Date.now()+600000).run();
  const response=await entry.fetch(new Request(O+"/app/v1/journal?device="+A,{headers:{Authorization:"Bearer app-c314"}}),env);
  assert.equal(response.status,200);
  const body=await response.text();
  assert.ok(!body.includes(MARK),"marker leaked in /app/v1/journal");
  assert.ok(!body.includes(PAIR),"pairing code leaked in /app/v1/journal");
  assert.ok(!body.includes("10.0.0.5"),"adb address leaked in /app/v1/journal");
  assert.ok(!body.includes("ABC123"),"serial leaked in /app/v1/journal");
  const payload=JSON.parse(body);
  assert.equal(payload.entries.length,rows.length);
  assert.ok(payload.entries.some(e=>e.op==="idc_run"&&/^{command} git;/.test(e.summary)));
});

test("C314 migration clears legacy journal summaries but keeps op, time and result",()=>{
  const sqlite=new DatabaseSync(":memory:");
  try{
    const at=MIGRATIONS.indexOf("0033_journal_summary_redact.sql");
    for(const f of MIGRATIONS.slice(0,at))sqlite.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8"));
    assert.ok(MIGRATIONS.includes("0033_journal_summary_redact.sql"));
    const created=123456789;
    sqlite.prepare("INSERT INTO stage1b_linux_journal(id,owner,device,epoch,created,op,summary,state,result,client) VALUES('legacy','o','d',1,?,'rdc_run',?,'done','код 0','Claude')").run(created,"ls -la "+MARK);
    assert.ok(sqlite.prepare("SELECT summary FROM stage1b_linux_journal WHERE id='legacy'").get().summary.includes(MARK));
    sqlite.exec(readFileSync(new URL("../drizzle/"+MIGRATIONS[at],import.meta.url),"utf8"));
    const after=sqlite.prepare("SELECT op,created,summary,state,result,client FROM stage1b_linux_journal WHERE id='legacy'").get();
    assert.deepEqual({...after},{op:"rdc_run",created,summary:"",state:"done",result:"код 0",client:"Claude"});
  }finally{sqlite.close()}
});

test("journal masks credential formats before truncation",()=>{
 for(const prefix of ["sk_live_","rk_test_","pk_live_","ASIA","AKIA","AIza","ya29.","glpat-","npm_","pypi-","xoxb-","SG."+"b".repeat(22)+".","123456789:","ghp_","gho_","ghs_","ghr_","github_pat_","sk-","eyJabc.def.","-----BEGIN PGP PRIVATE KEY BLOCK-----\n","AGE-SECRET-KEY-","password=","token="]){
  const secret="A".repeat(36);
  assert.ok(!journalSummary("rdc_file_read",{path:prefix+secret}).includes(secret),prefix);
 }
});
test("journal also masks old entries when displayed",async()=>{
 const {journalWords}=await import("../server/journal-words.js");
 assert.doesNotMatch(journalWords("{file_read} "+"ghs_"+"example".repeat(4),"en"),/example/);
 for(const plain of ["df; disk-usage-of-all-mounted-folders","task-list-for-the-next-release-of-app","npm_config_cache=/tmp/x","token bucket","79d959d1c0ffee0079d959d1c0ffee0079d959d1","11111111-1111-4111-8111-111111111111","10:45:12 2027-01-01"])
  assert.equal(journalWords(plain,"en"),plain);
});
