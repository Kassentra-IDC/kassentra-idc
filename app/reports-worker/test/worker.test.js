import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/worker.js";

const SCHEMA = readFileSync(new URL("../schema.sql", import.meta.url), "utf8");
const AUTHOR_KEY = "test-author-key-123";
const AUTHOR_HASH = createHash("sha256").update(AUTHOR_KEY).digest("hex");

class Statement {
  constructor(db, sql) { this.db = db; this.sql = sql; this.params = []; }
  bind(...params) { this.params = params; return this; }
  async first() {
    const row = this.db.prepare(this.sql).get(...this.params);
    return row ? { ...row } : null;
  }
  async all() {
    const rows = this.db.prepare(this.sql).all(...this.params);
    return { results: rows.map((r) => ({ ...r })) };
  }
  async run() {
    const info = this.db.prepare(this.sql).run(...this.params);
    return { success: true, meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) } };
  }
}

class FakeD1 {
  constructor() {
    this.sqlite = new DatabaseSync(":memory:");
    this.sqlite.exec(SCHEMA);
  }
  prepare(sql) { return new Statement(this.sqlite, sql); }
  raw(sql, ...params) { return this.sqlite.prepare(sql).run(...params); }
  query(sql, ...params) { return this.sqlite.prepare(sql).all(...params).map((r) => ({ ...r })); }
}

function makeEnv() {
  const db = new FakeD1();
  return {
    db,
    env: { DB: db, AUTHOR_KEY_HASH: AUTHOR_HASH, IP_HMAC_KEY: "test-ip-hmac-secret" },
  };
}

function autoPayload(overrides = {}) {
  const now = Date.now();
  return {
    v: 1, type: "auto", app_version: "0.2.0", build: 42, model: "Pixel 8", android: "14", lang: "ru",
    entries: [{
      time: now, kind: "crash", screen: "Home", exception: "java.lang.RuntimeException",
      causes: ["java.io.IOException"],
      frames: ["com.nova.Foo.bar:42", "android.os.Handler.dispatchMessage:106"],
      app_version: "0.2.0", build: 42, model: "Pixel 8", android: "14", lang: "ru",
      count: 1, first_time: now, last_time: now,
    }],
    ...overrides,
  };
}

function post(env, body, ip = "203.0.113.5", extraHeaders = {}) {
  const headers = { "Content-Type": "application/json", "CF-Connecting-IP": ip, ...extraHeaders };
  return worker.fetch(new Request("https://reports.test/v1/reports", {
    method: "POST", headers, body: typeof body === "string" ? body : JSON.stringify(body),
  }), env);
}

function get(env, path, key, ip = "203.0.113.9") {
  const headers = { "CF-Connecting-IP": ip };
  if (key !== undefined) headers.Authorization = "Bearer " + key;
  return worker.fetch(new Request("https://reports.test" + path, { method: "GET", headers }), env);
}

test("POST validates, drops extra fields, sends security headers and stores no raw IP", async () => {
  const { env, db } = makeEnv();
  const body = autoPayload({
    secret: "SHOULD_NOT_STORE",
    entries: [{ ...autoPayload().entries[0], message: "LEAK_ME", command: "rm -rf /" }],
  });
  const res = await post(env, body, "203.0.113.5");
  assert.equal(res.status, 202);
  assert.deepEqual(await res.json(), { ok: true });
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), null);
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.ok(res.headers.get("content-security-policy"));
  assert.equal(res.headers.get("cache-control"), "no-store");
  const allStored = JSON.stringify([
    db.query("SELECT * FROM groups"), db.query("SELECT * FROM reports"), db.query("SELECT * FROM messages"),
  ]);
  assert.ok(!allStored.includes("SHOULD_NOT_STORE"));
  assert.ok(!allStored.includes("LEAK_ME"));
  assert.ok(!allStored.includes("rm -rf"));
  const rates = db.query("SELECT * FROM ip_rate");
  assert.equal(rates.length, 1);
  assert.match(rates[0].ip_hash, /^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(rates).includes("203.0.113.5"));
  assert.ok(rates[0].expires_at > Date.now());
  assert.ok(rates[0].expires_at <= Date.now() + 86_400_000);
});

test("POST rejects too large and malformed bodies with constant answers", async () => {
  const { env } = makeEnv();
  const big = "x".repeat(33 * 1024);
  let res = await post(env, big);
  assert.equal(res.status, 413);
  assert.deepEqual(await res.json(), { error: "too_large" });
  res = await post(env, "{not json");
  assert.equal(res.status, 400);
  res = await post(env, autoPayload({ v: 2 }));
  assert.equal(res.status, 400);
  res = await post(env, autoPayload({ type: "other" }));
  assert.equal(res.status, 400);
  res = await post(env, autoPayload({ entries: [] }));
  assert.equal(res.status, 400);
  res = await post(env, autoPayload({
    entries: [{ ...autoPayload().entries[0], kind: "unknown" }],
  }));
  assert.equal(res.status, 400);
  res = await post(env, autoPayload({
    entries: [{ ...autoPayload().entries[0], screen: "Evil" }],
  }));
  assert.equal(res.status, 400);
  // valid manual report without entries
  res = await post(env, {
    v: 1, type: "manual", app_version: "0.2.0", build: 42, model: "Pixel 8", android: "14", lang: "ru",
    message: "Не открывается файл", contact: "me@example.com", entries: [],
  });
  assert.equal(res.status, 202);
});

test("per-IP limit is 20 per day and another IP still works", async () => {
  const { env } = makeEnv();
  for (let i = 0; i < 20; i++) {
    const res = await post(env, autoPayload({
      entries: [{ ...autoPayload().entries[0], exception: "E" + i }],
    }), "198.51.100.7");
    assert.equal(res.status, 202, "request " + i);
  }
  let reads = 0;
  const stream = new ReadableStream({
    pull(controller) { reads++; controller.close(); },
  }, { highWaterMark: 0 });
  let res = await worker.fetch(new Request("https://reports.test/v1/reports", {
    method: "POST", headers: { "CF-Connecting-IP": "198.51.100.7" }, body: stream, duplex: "half",
  }), env);
  assert.equal(reads, 0);
  assert.equal(res.status, 429);
  assert.deepEqual(await res.json(), { error: "rate_limited" });
  res = await post(env, autoPayload(), "198.51.100.8");
  assert.equal(res.status, 202);
});

test("global limit is 2000 per day", async () => {
  const { env, db } = makeEnv();
  const now = Date.now();
  const dayStart = Math.floor(now / 86_400_000) * 86_400_000;
  const day = new Date(now).toISOString().slice(0, 10);
  db.raw("INSERT INTO daily_total(day, count, expires_at) VALUES(?, ?, ?)", day, 1999, dayStart + 86_400_000);
  let res = await post(env, autoPayload(), "192.0.2.10");
  assert.equal(res.status, 202);
  res = await post(env, autoPayload(), "192.0.2.10");
  assert.equal(res.status, 429);
});

test("grouping, versions, messages, resolve and delete work only with the author key", async () => {
  const { env, db } = makeEnv();
  const now = Date.now();
  const p1 = autoPayload({ entries: [{ ...autoPayload().entries[0], time: now - 5000, first_time: now - 5000, last_time: now - 5000 }] });
  const p2 = autoPayload({
    app_version: "0.3.0", build: 50, model: "Other Phone",
    entries: [{ ...autoPayload().entries[0], time: now, count: 3, app_version: "0.3.0", build: 50, model: "Other Phone" }],
  });
  assert.equal((await post(env, p1, "203.0.113.1")).status, 202);
  assert.equal((await post(env, p2, "203.0.113.2")).status, 202);
  assert.equal((await post(env, {
    v: 1, type: "manual", app_version: "0.2.0", build: 42, model: "Pixel 8", android: "14", lang: "ru",
    message: "Падает при входе", contact: "@user",
    entries: [{ ...autoPayload().entries[0], time: now, first_time: now, last_time: now }],
  }, "203.0.113.3")).status, 202);

  let res = await get(env, "/v1/reports", undefined, "203.0.113.9");
  assert.equal(res.status, 401);
  res = await get(env, "/v1/reports", "wrong-key", "203.0.113.9");
  assert.equal(res.status, 401);
  res = await get(env, "/v1/reports", AUTHOR_KEY, "203.0.113.9");
  assert.equal(res.status, 200);
  const list = await res.json();
  assert.equal(list.groups.length, 1);
  const g = list.groups[0];
  assert.equal(g.kind, "crash");
  assert.equal(g.exception, "java.lang.RuntimeException");
  assert.deepEqual(g.frames, ["com.nova.Foo.bar:42"]);
  assert.equal(g.count, 5);
  assert.deepEqual(g.versions.sort(), ["0.2.0", "0.3.0"]);
  assert.deepEqual(g.models.sort(), ["Other Phone", "Pixel 8"]);
  assert.ok(g.first_seen <= g.last_seen);
  assert.equal(g.resolved, false);
  assert.equal(g.messages.length, 1);
  assert.equal(g.messages[0].text, "Падает при входе");
  assert.equal(g.messages[0].contact, "@user");

  res = await get(env, "/v1/reports/" + g.id, AUTHOR_KEY, "203.0.113.9");
  assert.equal(res.status, 200);
  const detail = await res.json();
  assert.equal(detail.group.id, g.id);

  res = await worker.fetch(new Request("https://reports.test/v1/reports/" + g.id + "/resolve", {
    method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + AUTHOR_KEY, "CF-Connecting-IP": "203.0.113.9" },
    body: JSON.stringify({ resolved: true, extra: "ignored" }),
  }), env);
  assert.equal(res.status, 200);
  res = await get(env, "/v1/reports/" + g.id, AUTHOR_KEY);
  assert.equal((await res.json()).group.resolved, true);

  res = await worker.fetch(new Request("https://reports.test/v1/reports/" + g.id, {
    method: "DELETE", headers: { Authorization: "Bearer " + AUTHOR_KEY, "CF-Connecting-IP": "203.0.113.9" },
  }), env);
  assert.equal(res.status, 200);
  res = await get(env, "/v1/reports/" + g.id, AUTHOR_KEY);
  assert.equal(res.status, 404);
  assert.equal(db.query("SELECT * FROM messages").length, 0);
  assert.equal(db.query("SELECT * FROM reports").length, 0);
});

test("manual report without entries creates a manual group", async () => {
  const { env } = makeEnv();
  const res = await post(env, {
    v: 1, type: "manual", app_version: "0.2.0", build: 42, model: "Pixel 8", android: "14", lang: "ru",
    message: "Просто сообщение", entries: [],
  });
  assert.equal(res.status, 202);
  const list = await (await get(env, "/v1/reports", AUTHOR_KEY)).json();
  assert.equal(list.groups.length, 1);
  assert.equal(list.groups[0].kind, "manual");
  assert.equal(list.groups[0].count, 1);
  assert.equal(list.groups[0].messages[0].text, "Просто сообщение");
});

test("failed author key attempts are limited", async () => {
  const { env } = makeEnv();
  for (let i = 0; i < 20; i++) {
    const res = await get(env, "/v1/reports", "wrong-" + i, "198.51.100.55");
    assert.equal(res.status, 401, "attempt " + i);
  }
  let res = await get(env, "/v1/reports", "wrong-again", "198.51.100.55");
  assert.equal(res.status, 429);
  res = await get(env, "/v1/reports", AUTHOR_KEY, "198.51.100.55");
  assert.equal(res.status, 429);
  res = await get(env, "/v1/reports", AUTHOR_KEY, "198.51.100.56");
  assert.equal(res.status, 200);
});

test("unknown paths are 404 without pages or CORS, OPTIONS is not allowed", async () => {
  const { env } = makeEnv();
  let res = await worker.fetch(new Request("https://reports.test/", { headers: { "CF-Connecting-IP": "192.0.2.1" } }), env);
  assert.equal(res.status, 404);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), null);
  res = await worker.fetch(new Request("https://reports.test/v1/reports", { method: "OPTIONS", headers: { "CF-Connecting-IP": "192.0.2.1" } }), env);
  assert.equal(res.status, 405);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), null);
});

test("cron deletes reports, messages and groups older than 90 days and expired rate rows", async () => {
  const { env, db } = makeEnv();
  const old = Date.now() - 91 * 86_400_000;
  db.raw("INSERT INTO groups(signature_hash, kind, exception, frames_json, resolved, created_at, last_seen) VALUES(?,?,?,?,0,?,?)",
    "oldhash", "crash", "Old", "[]", old, old);
  const gid = db.query("SELECT id FROM groups")[0].id;
  db.raw("INSERT INTO reports(group_id, app_version, build, model, android, lang, screen, causes_json, frames_json, count, first_time, last_time, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
    gid, "0.1", 1, "M", "13", "ru", "Home", "[]", "[]", 1, old, old, old);
  db.raw("INSERT INTO messages(group_id, text, contact, app_version, build, model, android, lang, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
    gid, "old", "", "0.1", 1, "M", "13", "ru", old);
  db.raw("INSERT INTO groups(signature_hash, kind, exception, frames_json, resolved, created_at, last_seen) VALUES(?,?,?,?,0,?,?)",
    "newhash", "crash", "New", "[]", Date.now(), Date.now());
  db.raw("INSERT INTO ip_rate(ip_hash, day, count, expires_at) VALUES(?,?,?,?)", "h", "oldday", 1, Date.now() - 1000);
  db.raw("INSERT INTO auth_fail(key, fails, expires_at) VALUES(?,?,?)", "global", 5, Date.now() - 1000);
  await worker.scheduled({}, env);
  assert.equal(db.query("SELECT * FROM reports").length, 0);
  assert.equal(db.query("SELECT * FROM messages").length, 0);
  assert.equal(db.query("SELECT * FROM groups").length, 1);
  assert.equal(db.query("SELECT * FROM ip_rate").length, 0);
  assert.equal(db.query("SELECT * FROM auth_fail").length, 0);
});

test("chunked body stops at overflow and accepts exactly 32 KiB", async () => {
  const { env } = makeEnv();
  let cancelled = false;
  let pulls = 0;
  const body = new ReadableStream({
    pull(controller) { controller.enqueue(new Uint8Array(++pulls === 1 ? 32768 : 1)); },
    cancel() { cancelled = true; },
  }, { highWaterMark: 0 });
  const response = await worker.fetch(new Request("https://reports.test/v1/reports", {
    method: "POST", body, duplex: "half",
  }), env);
  assert.equal(response.status, 413);
  assert.equal(pulls, 2);
  assert.equal(cancelled, true);
  const json = JSON.stringify(autoPayload());
  assert.equal((await post(env, json.padEnd(32768))).status, 202);
});

test("own frames: the new package name and the old one are both recognised", async () => {
  const now = Date.now();
  const system = "android.os.Handler.dispatchMessage:106";
  for (const [own, foreign] of [["com.kassentra.idc.Foo.bar:42", "com.kassentra.idcx.Foo.bar:1"], ["com.nova.Foo.bar:42", "com.novax.Foo.bar:1"]]) {
    const { env } = makeEnv();
    const entry = { ...autoPayload().entries[0], frames: [system, foreign, own], time: now, first_time: now, last_time: now };
    assert.equal((await post(env, { ...autoPayload(), entries: [entry] })).status, 202);
    const list = await (await get(env, "/v1/reports", AUTHOR_KEY)).json();
    assert.deepEqual(list.groups[0].frames, [own]);
  }
});
