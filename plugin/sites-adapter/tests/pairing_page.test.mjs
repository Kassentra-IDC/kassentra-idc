import test from "node:test";
import assert from "node:assert/strict";
import {Script} from "node:vm";
import worker from "../worker/pairing-worker.js";
import qa from "../qa/pairing-entry.js";
const base="https://fixture.invalid";
const get=(path,headers={})=>new Request(base+path,{headers});
const owner={"oai-authenticated-user-id":"test-owner"};
test("pair UI and script require identity and reject query parameters",async()=>{
  for(const path of ["/pair","/pair/app.js"]){
    assert.equal((await worker.fetch(get(path),{})).status,401);
    assert.equal((await worker.fetch(get(path+"?code=test",owner),{})).status,404);
    assert.equal((await qa.fetch(get(path,owner),{})).status,404);
  }
});
test("private UI uses no-store, restrictive CSP and no inlined credentials",async()=>{
  const page=await worker.fetch(get("/pair",owner),{});
  assert.equal(page.status,200);
  assert.equal(page.headers.get("cache-control"),"no-store");
  assert.match(page.headers.get("content-security-policy"),/frame-ancestors 'none'/);
  const html=await page.text();
  assert.match(html,/src="\/pair\/app.js" defer/);
  assert.match(html,/id="approve"/);assert.match(html,/id="revoke"/);
  assert.doesNotMatch(html,/test-owner|localStorage|sessionStorage/);
  const js=await worker.fetch(get("/pair/app.js",owner),{});
  assert.match(js.headers.get("content-type"),/text\/javascript/);
  const body=await js.text();
  assert.doesNotMatch(body,/localStorage|sessionStorage|innerHTML|oai-authenticated-user-id/);
  assert.doesNotThrow(()=>new Script(body));
  assert.match(body,/credentials:"same-origin"/);
});
