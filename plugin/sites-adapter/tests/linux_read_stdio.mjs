// Isolated test process only: synthetic credentials and internal revoke hook.
import {createInterface} from "node:readline";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {DeviceRegistry,deviceDigest,commandHash} from "../worker/device-scope.js";
import {LinuxGrant} from "../worker/linux-grant.js";
import worker from "../qa/linux-read-entry.js";
const sqlite=new DatabaseSync(":memory:");
sqlite.exec(readFileSync(new URL("../drizzle/0002_device_scope.sql",import.meta.url),"utf8"));
sqlite.exec(readFileSync(new URL("../drizzle/0005_linux_read.sql",import.meta.url),"utf8"));
sqlite.exec(readFileSync(new URL("../drizzle/0006_linux_grant.sql",import.meta.url),"utf8"));
for(const f of ["0004_device_presence.sql","0007_linux_grant_epochs.sql","0008_linux_diagnostics.sql","0009_linux_workspace.sql","0010_linux_terminal.sql","0011_linux_command.sql","0012_linux_session.sql","0013_linux_process_sessions.sql","0014_linux_shift.sql","0015_linux_android.sql","0016_linux_screenshot.sql","0017_linux_journal.sql","0018_linux_epoch_order.sql","0019_device_labels.sql","0003_device_pairing.sql","0032_device_pairing.sql","0020_linux_desktop.sql","0023_system_health.sql","0024_agent_runtime.sql","0025_desktop_windows.sql","0026_a11y.sql","0029_screenshot_retention.sql","0030_desktop_batch.sql","0028_safety.sql","0031_shift_extensions.sql"])sqlite.exec(readFileSync(new URL("../drizzle/"+f,import.meta.url),"utf8"));
// Limits that cannot be read allow nothing (C421), so the table exists here as on every migrated server.
sqlite.exec("CREATE TABLE IF NOT EXISTS idc_device_rules(owner TEXT,device TEXT,readonly INTEGER,workspace_only INTEGER,files_home INTEGER,deny TEXT,folders TEXT,updated INTEGER)");
const db={prepare(sql){return {bind(...args){const s=sqlite.prepare(sql);return {async first(){return s.get(...args)??null},async all(){return {results:s.all(...args)}},async run(){return {meta:s.run(...args)}}}}}}};
const registry=new DeviceRegistry(db);
const owner=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode("fixture-owner"))),v=>v.toString(16).padStart(2,"0")).join("");
const A="11111111-1111-4111-8111-111111111111",B="22222222-2222-4222-8222-222222222222";
for(const [device,token] of [[A,"1".repeat(64)],[B,"2".repeat(64)]])
  if(!await registry.register(owner,device,await deviceDigest(token)))throw Error("fixture registration");
const until=Date.now()+60000;
const scope=process.env.KASSENTRA_TEST_SCOPE??"system-info",releaseMode=process.env.KASSENTRA_TEST_RELEASE==="1";
if(!["system-info","workspace-read","terminal-status","terminal-command","terminal-session","terminal-session-android"].includes(scope))throw Error("fixture scope");
if(!await new LinuxGrant(db).approve(owner,A,await deviceDigest("1".repeat(64)),1,until,scope,scope==="terminal-command"?await commandHash(process.env.KASSENTRA_TEST_COMMAND):null))throw Error("fixture grant");
const stdin=createInterface({input:process.stdin});
stdin.on("line",async line=>{
  let msg;
  try{
    msg=JSON.parse(line);
    if(msg.extend_grant===true&&releaseMode){
      const {decide}=await import("../server/extensions.js");
      const body=await decide(db,"fixture-owner",owner,A,{minutes:10,shift_id:until});
      process.stdout.write(JSON.stringify({id:msg.id,status:200,body})+"\n");return;
    }
    if(msg.revoke_grant===true){
      process.stdout.write(JSON.stringify({id:msg.id,status:200,body:{revoked:await new LinuxGrant(db).revoke(owner,A,await deviceDigest("1".repeat(64)),1,until)}})+"\n");return;
    }
    if(msg.deadline===true){process.stdout.write(JSON.stringify({id:msg.id,status:200,body:{until}})+"\n");return;}
    if(msg.revoke===A){
      process.stdout.write(JSON.stringify({id:msg.id,status:200,body:{revoked:await registry.revoke(owner,A,1)}})+"\n");return;
    }
    const request=new Request("https://fixture.invalid"+msg.path,{method:"POST",headers:{"Content-Type":"application/json",...msg.headers},body:JSON.stringify(msg.body)});
    const r=await worker.fetch(request,{DB:db,KASSENTRA_LINUX_READ_DEVICE:A,KASSENTRA_LINUX_READ_DIGEST:await deviceDigest("1".repeat(64)),KASSENTRA_LINUX_READ_UNTIL:String(until),...(releaseMode?{KASSENTRA_LINUX_READ_MODE:"release"}:{})}),body=await r.text();
    process.stdout.write(JSON.stringify({id:msg.id,status:r.status,body:body?JSON.parse(body):null})+"\n");
  }catch{process.stdout.write(JSON.stringify({id:msg?.id,status:500,body:{error:"test_transport"}})+"\n")}
});
