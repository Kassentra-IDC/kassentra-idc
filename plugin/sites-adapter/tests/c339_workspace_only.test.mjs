import test from "node:test";
import assert from "node:assert/strict";
import {cleanDeviceRules,deviceRulesOf,saveDeviceRules} from "../server/safety.js";
import {openDatabase} from "../server/node.mjs";

// C339: "change only the workspace" is stored with the machine's limits; old clients without the field keep it off.
test("workspace_only limit is validated and stored",async t=>{
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  assert.equal(cleanDeviceRules({readonly:false,deny:[],folders:[]}).workspace_only,false);
  assert.equal(cleanDeviceRules({readonly:false,workspace_only:true,deny:[],folders:[]}).workspace_only,true);
  assert.equal(cleanDeviceRules({readonly:false,workspace_only:"yes",deny:[],folders:[]}),null);
  const dev="11111111-1111-4111-8111-111111111111";
  assert.equal((await deviceRulesOf(db,"owner",dev)).workspace_only,false);
  await saveDeviceRules(db,"owner",dev,cleanDeviceRules({readonly:false,workspace_only:true,deny:["delete"],folders:[]}));
  const r=await deviceRulesOf(db,"owner",dev);
  assert.deepEqual([r.workspace_only,r.readonly,r.deny],[true,false,["delete"]]);
});
