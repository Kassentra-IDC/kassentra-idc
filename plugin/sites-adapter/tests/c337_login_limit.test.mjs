import test from "node:test";
import assert from "node:assert/strict";
import entry,{sha256} from "../server/entry.js";
import {openDatabase} from "../server/node.mjs";

// C337 (audit): after 5 wrong owner keys from one address the key is not checked for 15 minutes;
// another address can still sign in.
const O="https://idc.example.test",KEY="owner-key-0123456789-abcdef";
const F={"Content-Type":"application/x-www-form-urlencoded"};
test("owner sign-in is limited after 5 wrong keys per address",async t=>{
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={localPolls:new Set(),DB:db,KASSENTRA_LINUX_READ_MODE:"release",IDC_PUBLIC_ORIGIN:O,IDC_OWNER_KEY_SHA256:await sha256(KEY),
    KASSENTRA_LINUX_READ_CSRF_KEY:"c".repeat(64),IDC_FETCH_CLIENT_METADATA:"0"};
  const login=(key,ip)=>entry.fetch(new Request(O+"/login",{method:"POST",redirect:"manual",
    headers:{...F,"accept-language":"en","X-Forwarded-For":ip},body:new URLSearchParams({owner_key:key}).toString()}),env);
  for(let i=0;i<5;i++)assert.match(await (await login("wrong-key-wrong-key-"+i,"203.0.113.7")).text(),/Wrong key/);
  const locked=await login(KEY,"203.0.113.7");
  assert.equal(locked.status,200);
  assert.match(await locked.text(),/Too many wrong keys/);
  const other=await login(KEY,"198.51.100.9");
  assert.equal(other.status,303,"another address still signs in");
});
