import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { runD1Checks } from "./d1-check.mjs";
const sqlite=new DatabaseSync(":memory:");
const sql=f=>readFileSync(new URL(f,import.meta.url),"utf8");
sqlite.exec(sql("../drizzle/0001_stage1b.sql"));
const db={prepare(text){return {bind(...args){const statement=sqlite.prepare(text);return {
  async first(){return statement.get(...args)??null;},async run(){return statement.run(...args);}
}},async first(){return sqlite.prepare(text).get()??null;}};}};
await assert.rejects(()=>runD1Checks(db),/qa_guard_missing/);
sqlite.exec(sql("./qa-schema.sql"));
const result=await runD1Checks(db);
assert.equal(result.state,"passed",JSON.stringify(result));
assert.equal(result.passed.length,21);
assert.deepEqual(await runD1Checks(db),result);
assert.equal(sqlite.prepare("SELECT count(*) AS n FROM stage1b_jobs").get().n,0);
console.log(JSON.stringify(result));
sqlite.close();
