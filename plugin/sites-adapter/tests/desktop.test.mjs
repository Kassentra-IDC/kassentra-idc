import test from "node:test";
import assert from "node:assert/strict";
import {classify} from "../server/safety.js";
import {sessionArgs} from "../worker/device-scope.js";
test("desktop batch and launch enforce exact shapes",()=>{
  const batch=actions=>sessionArgs("rdc_screen_batch",{actions,screenshot:true});
  const wait={action:"wait",ms:2000};
  assert.ok(batch(Array(20).fill(wait)));
  for(const a of [[],Array(21).fill(wait),[null],[{...wait,ms:2001}],[{...wait,x:1}],[{action:"click",x:1}]])assert.equal(batch(a),null);
  assert.ok(sessionArgs("rdc_app_launch",{app:"kate"}));
  for(const app of ["/usr/sbin/shutdown","C:\\Windows\\System32\\Shutdown.exe"])
    assert.ok(classify("rdc_app_launch",{app},{}).includes("power"));
  for(const app of ["","a\n",123])assert.equal(sessionArgs("rdc_app_launch",{app}),null);
});
