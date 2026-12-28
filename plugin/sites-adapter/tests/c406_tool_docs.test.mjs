import test from "node:test";
import assert from "node:assert/strict";
import {scopedFetch} from "../worker/device-worker.js";

const list=async()=>{
  const pin={id:"11111111-1111-4111-8111-111111111111",digest:"0".repeat(64),until:Date.now()+60000};
  const r=await scopedFetch(new Request("https://fixture.invalid/mcp",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})}),{},pin,async()=>null);
  assert.equal(r.status,200);
  return (await r.json()).result.tools;
};
// Every property at any depth, as [path, schema].
const walk=(schema,at)=>Object.entries(schema?.properties??{}).flatMap(([k,v])=>[[at+"."+k,v],...walk(v,at+"."+k),...walk(v.items,at+"."+k+"[]")]);

test("C406: every tool parameter is described, nested ones too",async()=>{
  const tools=await list();
  assert.ok(tools.length>50);
  const bare=tools.flatMap(t=>walk(t.inputSchema,t.name)).filter(([,v])=>typeof v.description!=="string"||v.description.length<10).map(([k])=>k);
  assert.deepEqual(bare,[]);
});

test("C406: every tool says what it returns, in English and with public names",async()=>{
  const tools=await list();
  assert.deepEqual(tools.filter(t=>!/\breturns?\b/i.test(t.description)).map(t=>t.name),[]);
  const text=JSON.stringify(tools);
  assert.ok(!/\brdc_/.test(text));
  assert.ok(!/[\u0400-\u04ff\u2014]/.test(tools.flatMap(t=>walk(t.inputSchema,t.name)).map(([,v])=>v.description).join(" ")));
});

test("C406: same parameter name keeps its own meaning per tool",async()=>{
  const by=Object.fromEntries((await list()).map(t=>[t.name,t.inputSchema.properties]));
  assert.match(by.idc_a11y_act.path.description,/idc_a11y_tree/);
  assert.match(by.idc_file_read.path.description,/workspace/);
  assert.match(by.idc_screen_input.x.description,/idc_screen_screenshot/);
  assert.match(by.idc_adb_input.x.description,/idc_adb_screenshot/);
  assert.match(by.idc_screen_batch.actions.items.properties.x.description,/idc_screen_screenshot/);
});
