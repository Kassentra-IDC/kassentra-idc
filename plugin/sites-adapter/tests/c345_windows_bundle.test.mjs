import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync,writeFileSync,utimesSync} from "node:fs";
import {createHash} from "node:crypto";
import {tmpdir} from "node:os";
import {join} from "node:path";
import entry,{sha256} from "../server/entry.js";
import {openDatabase,deviceBundles} from "../server/node.mjs";

const O="https://idc.example.test";
test("C345: the app gets the Windows service with ?os=windows and the Linux bundle otherwise",async t=>{
  const dir=mkdtempSync(join(tmpdir(),"c345-"));
  const put=(n,s,age)=>{writeFileSync(join(dir,n),s);const d=new Date(Date.now()-age*1000);utimesSync(join(dir,n),d,d)};
  put("kassentra-idc-device-rust-aaaaaaa.tar.gz","old-linux",30);
  put("kassentra-idc-device-rust-bbbbbbb.tar.gz","new-linux",20);
  put("kassentra-idc-device-rust-bbbbbbb-windows-x86_64.exe","new-windows",10);
  put("kassentra-idc-device-rust-ccccccc-windows-x86_64.exe.part","not-a-bundle",1);
  put("evil.exe","nope",0);
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={DB:db,KASSENTRA_LINUX_READ_MODE:"release",IDC_PUBLIC_ORIGIN:O,IDC_OWNER_KEY_SHA256:await sha256("k".repeat(24)),
    KASSENTRA_LINUX_READ_CSRF_KEY:"c".repeat(64),IDC_FETCH_CLIENT_METADATA:"0",deviceBundle:deviceBundles(dir)};
  await env.DB.prepare("INSERT INTO idc_owner_apps(digest,kind,owner,name,created,expires) VALUES(?,'token','owner','Phone',0,?)").bind(await sha256("app-c345"),Date.now()+600000).run();
  const get=(q,auth="Bearer app-c345")=>entry.fetch(new Request(O+"/app/v1/device-bundle"+q,{headers:auth?{Authorization:auth}:{}}),env);
  const lin=await get("");assert.equal(lin.status,200);
  assert.equal(lin.headers.get("X-IDC-Bundle-Name"),"kassentra-idc-device-rust-bbbbbbb.tar.gz");assert.equal(await lin.text(),"new-linux");
  const win=await get("?os=windows");assert.equal(win.status,200);
  assert.equal(win.headers.get("X-IDC-Bundle-Name"),"kassentra-idc-device-rust-bbbbbbb-windows-x86_64.exe");
  assert.equal(win.headers.get("Content-Type"),"application/octet-stream");assert.equal(await win.text(),"new-windows");
  assert.equal(win.headers.get("X-IDC-Bundle-Sha256"),createHash("sha256").update("new-windows").digest("hex"));
  const other=await get("?os=../../etc");assert.equal(other.headers.get("X-IDC-Bundle-Name"),"kassentra-idc-device-rust-bbbbbbb.tar.gz");await other.arrayBuffer();
  assert.equal((await get("?os=windows",null)).status,401);
  assert.equal((await get("?os=windows","Bearer wrong")).status,401);
  assert.equal(deviceBundles(join(dir,"missing"))("windows"),null);
});
