// Standalone reports worker for Kassentra IDC. No runtime dependencies, free plan only.
// Only the whitelisted fields below are ever read or stored. Request bodies and IP addresses are never logged.

const MAX_BODY = 32 * 1024;
const IP_LIMIT_PER_DAY = 20;
const GLOBAL_LIMIT_PER_DAY = 2000;
const AUTH_FAIL_IP_LIMIT = 20;
// The free plan allows 50 database queries per request: every entry takes two.
const MAX_ENTRIES = 15;
const MAX_LIST = 100;
const DAY_MS = 86_400_000;
const RETENTION_MS = 90 * DAY_MS;

const KINDS = new Set(["crash", "hang", "process_kill", "connection", "files", "terminal", "ai_access"]);
const SCREENS = new Set(["None", "Splash", "Home", "Terminal", "Code", "Files", "More", "Devices", "Monitor", "Tasks",
  "Settings", "Idc", "Keys", "Machines", "Help", "About", "Prompts", "Passwords", "UserReports", "TroubleReport"]);

const SECURITY_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "interest-cohort=()",
};

const encoder = new TextEncoder();

function reply(status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: SECURITY_HEADERS });
}

function hex(buf) {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
  return hex(digest);
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(text));
  return hex(sig);
}

function timingSafeEqual(a, b) {
  const aa = String(a ?? "");
  const bb = String(b ?? "");
  let diff = aa.length ^ bb.length;
  const n = Math.max(aa.length, bb.length);
  for (let i = 0; i < n; i++) diff |= (aa.charCodeAt(i) | 0) ^ (bb.charCodeAt(i) | 0);
  return diff === 0;
}

function clientIp(request) {
  const direct = request.headers.get("CF-Connecting-IP");
  if (direct) return direct.trim();
  const forwarded = request.headers.get("X-Forwarded-For");
  if (forwarded) return forwarded.split(",")[0].trim();
  return "unknown";
}

async function ipHash(env, ip, day) {
  return hmacHex(String(env.IP_HMAC_KEY || ""), day + ":" + ip);
}

// Our code package, and its name in app versions up to 0.1.3. Same rule as ownFrames() in the app (core/reports).
const OWN_PACKAGES = ["com.kassentra.idc", "com.nova"];

function ownFrames(frames) {
  return frames.filter((f) => {
    const dot = f.lastIndexOf(".");
    const cls = dot > 0 ? f.substring(0, dot) : "";
    return OWN_PACKAGES.some((p) => cls === p || cls.startsWith(p + "."));
  });
}

function pickedFrames(frames) {
  const own = ownFrames(frames);
  return (own.length ? own : frames).slice(0, 3);
}

function signatureOf(kind, exception, frames) {
  return kind + "|" + exception + "|" + pickedFrames(frames).join(",");
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isInt(value, min = 0, max = 4_000_000_000_000) {
  return typeof value === "number" && Number.isInteger(value) && value >= min && value <= max;
}

function str(value, max, required, allowEmpty = true) {
  if (value === undefined || value === null) {
    if (required) throw new Error("bad");
    return undefined;
  }
  if (typeof value !== "string" || value.length > max) throw new Error("bad");
  if (!allowEmpty && value.trim().length === 0) throw new Error("bad");
  return value;
}

function stringList(value, maxItems, maxLen, required) {
  if (value === undefined || value === null) {
    if (required) throw new Error("bad");
    return [];
  }
  if (!Array.isArray(value) || value.length > maxItems) throw new Error("bad");
  const out = [];
  for (const item of value) {
    if (typeof item !== "string" || item.length > maxLen) throw new Error("bad");
    out.push(item);
  }
  return out;
}

function parseEntry(raw, now) {
  if (!isObject(raw)) throw new Error("bad");
  const kind = raw.kind;
  if (typeof kind !== "string" || !KINDS.has(kind)) throw new Error("bad");
  const screen = raw.screen;
  if (typeof screen !== "string" || !SCREENS.has(screen)) throw new Error("bad");
  const time = raw.time;
  if (!isInt(time, 0, now + DAY_MS)) throw new Error("bad");
  const exception = str(raw.exception, 200, true, true);
  const causes = stringList(raw.causes, 10, 200, true);
  const frames = stringList(raw.frames, 30, 200, true);
  const appVersion = str(raw.app_version, 40, true, true);
  const build = raw.build;
  if (!isInt(build, 0, 2_000_000_000)) throw new Error("bad");
  const model = str(raw.model, 80, true, true);
  const android = str(raw.android, 40, true, true);
  const lang = str(raw.lang, 16, true, true);
  const countRaw = raw.count === undefined ? 1 : raw.count;
  if (!isInt(countRaw, 1, 1_000_000)) throw new Error("bad");
  const firstRaw = raw.first_time === undefined ? time : raw.first_time;
  const lastRaw = raw.last_time === undefined ? time : raw.last_time;
  if (!isInt(firstRaw, 0, now + DAY_MS) || !isInt(lastRaw, 0, now + DAY_MS)) throw new Error("bad");
  return {
    kind, screen, time, exception, causes, frames, appVersion, build, model, android, lang,
    count: countRaw, firstTime: Math.min(firstRaw, time), lastTime: Math.max(lastRaw, time),
  };
}

function parsePayload(obj, now) {
  if (!isObject(obj)) throw new Error("bad");
  if (obj.v !== 1) throw new Error("bad");
  if (obj.type !== "auto" && obj.type !== "manual") throw new Error("bad");
  const appVersion = str(obj.app_version, 40, true, true);
  const build = obj.build;
  if (!isInt(build, 0, 2_000_000_000)) throw new Error("bad");
  const model = str(obj.model, 80, true, true);
  const android = str(obj.android, 40, true, true);
  const lang = str(obj.lang, 16, true, true);
  let message = "";
  let contact = "";
  if (obj.type === "manual") {
    message = str(obj.message, 2000, true, false);
    const c = str(obj.contact, 200, false, true);
    contact = c === undefined ? "" : c.trim();
  }
  let rawEntries = obj.entries;
  if (rawEntries === undefined && obj.type === "manual") rawEntries = [];
  if (!Array.isArray(rawEntries) || rawEntries.length > MAX_ENTRIES) throw new Error("bad");
  if (obj.type === "auto" && rawEntries.length === 0) throw new Error("bad");
  const entries = rawEntries.map((e) => parseEntry(e, now));
  return { type: obj.type, appVersion, build, model, android, lang, message, contact, entries };
}

async function cleanupExpired(db, now) {
  await db.prepare("DELETE FROM ip_rate WHERE expires_at <= ?").bind(now).run();
  await db.prepare("DELETE FROM daily_total WHERE expires_at <= ?").bind(now).run();
  await db.prepare("DELETE FROM auth_fail WHERE expires_at <= ?").bind(now).run();
}

async function authFailCount(db, key, now) {
  const row = await db.prepare("SELECT fails, expires_at FROM auth_fail WHERE key = ?").bind(key).first();
  if (!row || row.expires_at <= now) return 0;
  return row.fails;
}

async function bumpAuthFail(db, key, dayEnd) {
  await db.prepare("INSERT INTO auth_fail(key, fails, expires_at) VALUES(?, 1, ?) " +
    "ON CONFLICT(key) DO UPDATE SET fails = fails + 1, expires_at = excluded.expires_at")
    .bind(key, dayEnd).run();
}

async function checkAuthor(request, env, ipKey, now, dayEnd) {
  if (!env.AUTHOR_KEY_HASH || !/^[0-9a-fA-F]{64}$/.test(String(env.AUTHOR_KEY_HASH))) return { status: 503 };
  const ipFails = await authFailCount(env.DB, "ip:" + ipKey, now);
  // No common limit: the key is long and random, and a common one would let a stranger lock the author out.
  if (ipFails >= AUTH_FAIL_IP_LIMIT) return { status: 429 };
  const header = request.headers.get("Authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  const key = match ? match[1].trim() : "";
  const digest = await sha256hex(key);
  const expected = String(env.AUTHOR_KEY_HASH).toLowerCase();
  if (!key || !timingSafeEqual(digest, expected)) {
    await bumpAuthFail(env.DB, "ip:" + ipKey, dayEnd);
    return { status: 401 };
  }
  return { ok: true };
}

async function bumpLimit(db, sql, params) {
  const row = await db.prepare(sql).bind(...params).first();
  return row !== null && row !== undefined;
}

async function upsertGroup(db, kind, exception, frames, now) {
  const picked = pickedFrames(frames);
  const signatureHash = await sha256hex(signatureOf(kind, exception, frames));
  const framesJson = JSON.stringify(picked);
  const row = await db.prepare(
    "INSERT INTO groups(signature_hash, kind, exception, frames_json, resolved, created_at, last_seen) " +
    "VALUES(?, ?, ?, ?, 0, ?, ?) " +
    "ON CONFLICT(signature_hash) DO UPDATE SET last_seen = CASE WHEN excluded.last_seen > last_seen THEN excluded.last_seen ELSE last_seen END " +
    "RETURNING id"
  ).bind(signatureHash, kind, exception, framesJson, now, now).first();
  return row.id;
}

async function insertReportRow(db, groupId, item, now) {
  await db.prepare(
    "INSERT INTO reports(group_id, app_version, build, model, android, lang, screen, causes_json, frames_json, count, first_time, last_time, created_at) " +
    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(groupId, item.appVersion, item.build, item.model, item.android, item.lang, item.screen,
    JSON.stringify(item.causes), JSON.stringify(item.frames), item.count, item.firstTime, item.lastTime, now).run();
}

async function boundedText(request, limit) {
  if (Number(request.headers.get("Content-Length")) > limit) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const bytes = new Uint8Array(limit);
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return new TextDecoder().decode(bytes.subarray(0, size));
      if (value.byteLength > limit - size) {
        reader.cancel().catch(() => {});
        return null;
      }
      bytes.set(value, size);
      size += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
}

async function handlePost(request, env, now) {
  const dayStart = Math.floor(now / DAY_MS) * DAY_MS;
  const dayEnd = dayStart + DAY_MS;
  const day = new Date(now).toISOString().slice(0, 10);
  const ipKey = await ipHash(env, clientIp(request), day);

  // Reject exhausted IPs before reading. The conditional UPDATE below handles races.
  const rate = await env.DB.prepare("SELECT count FROM ip_rate WHERE ip_hash = ? AND day = ?")
    .bind(ipKey, day).first();
  if (rate?.count >= IP_LIMIT_PER_DAY) return reply(429, { error: "rate_limited" });
  const text = await boundedText(request, MAX_BODY);
  if (text === null) return reply(413, { error: "too_large" });
  let raw;
  try { raw = JSON.parse(text); } catch { return reply(400, { error: "bad_request" }); }
  let payload;
  try { payload = parsePayload(raw, now); } catch { return reply(400, { error: "bad_request" }); }

  await cleanupExpired(env.DB, now);
  const ipOk = await bumpLimit(env.DB,
    "INSERT INTO ip_rate(ip_hash, day, count, expires_at) VALUES(?, ?, 1, ?) " +
    "ON CONFLICT(ip_hash, day) DO UPDATE SET count = count + 1, expires_at = excluded.expires_at " +
    "WHERE count < ? RETURNING count",
    [ipKey, day, dayEnd, IP_LIMIT_PER_DAY]);
  if (!ipOk) return reply(429, { error: "rate_limited" });
  const globalOk = await bumpLimit(env.DB,
    "INSERT INTO daily_total(day, count, expires_at) VALUES(?, 1, ?) " +
    "ON CONFLICT(day) DO UPDATE SET count = count + 1, expires_at = excluded.expires_at " +
    "WHERE count < ? RETURNING count",
    [day, dayEnd, GLOBAL_LIMIT_PER_DAY]);
  if (!globalOk) return reply(429, { error: "rate_limited" });

  let firstGroupId = null;
  for (const entry of payload.entries) {
    const groupId = await upsertGroup(env.DB, entry.kind, entry.exception, entry.frames, now);
    if (firstGroupId === null) firstGroupId = groupId;
    await insertReportRow(env.DB, groupId, entry, now);
  }
  if (payload.type === "manual") {
    let groupId = firstGroupId;
    if (groupId === null) {
      groupId = await upsertGroup(env.DB, "manual", "", [], now);
      await insertReportRow(env.DB, groupId, {
        appVersion: payload.appVersion, build: payload.build, model: payload.model, android: payload.android,
        lang: payload.lang, screen: "TroubleReport", causes: [], frames: [], count: 1,
        firstTime: now, lastTime: now,
      }, now);
    }
    await env.DB.prepare(
      "INSERT INTO messages(group_id, text, contact, app_version, build, model, android, lang, created_at) " +
      "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ).bind(groupId, payload.message, payload.contact, payload.appVersion, payload.build, payload.model,
      payload.android, payload.lang, now).run();
  }
  return reply(202, { ok: true });
}

function parseJsonArray(text) {
  try {
    const value = JSON.parse(text);
    return Array.isArray(value) ? value : [];
  } catch { return []; }
}

async function groupOut(db, row) {
  const aggregate = await db.prepare(
    "SELECT COALESCE(SUM(count), 0) AS count, MIN(first_time) AS first_seen, MAX(last_time) AS last_seen " +
    "FROM reports WHERE group_id = ?"
  ).bind(row.id).first();
  const versions = await db.prepare(
    "SELECT DISTINCT app_version FROM reports WHERE group_id = ? ORDER BY app_version LIMIT 30"
  ).bind(row.id).all();
  const models = await db.prepare(
    "SELECT DISTINCT model FROM reports WHERE group_id = ? ORDER BY model LIMIT 30"
  ).bind(row.id).all();
  const messages = await db.prepare(
    "SELECT id, text, contact, app_version, build, model, android, lang, created_at FROM messages WHERE group_id = ? " +
    "ORDER BY created_at ASC, id ASC LIMIT ?"
  ).bind(row.id, 200).all();
  const count = aggregate ? Number(aggregate.count) : 0;
  const firstSeen = aggregate && aggregate.first_seen !== null ? Number(aggregate.first_seen) : Number(row.created_at);
  const lastSeen = aggregate && aggregate.last_seen !== null ? Number(aggregate.last_seen) : Number(row.last_seen);
  return {
    id: Number(row.id),
    kind: row.kind,
    exception: row.exception,
    frames: parseJsonArray(row.frames_json),
    count,
    versions: (versions.results || []).map((r) => r.app_version),
    models: (models.results || []).map((r) => r.model),
    first_seen: Math.min(firstSeen, Number(row.created_at)),
    last_seen: Math.max(lastSeen, Number(row.last_seen)),
    resolved: Number(row.resolved) !== 0,
    messages: (messages.results || []).map((m) => ({
      id: Number(m.id), text: m.text, contact: m.contact, app_version: m.app_version, build: Number(m.build),
      model: m.model, android: m.android, lang: m.lang, created_at: Number(m.created_at),
    })),
  };
}

async function handleList(env) {
  const rows = await env.DB.prepare(
    "SELECT id, kind, exception, frames_json, resolved, created_at, last_seen FROM groups ORDER BY last_seen DESC, id DESC LIMIT " + MAX_LIST
  ).all();
  // Three queries for the whole list, however many groups there are.
  const sums = await env.DB.prepare(
    "SELECT group_id, SUM(count) AS count, MIN(first_time) AS first_seen, MAX(last_time) AS last_seen, " +
    "GROUP_CONCAT(DISTINCT app_version) AS versions, GROUP_CONCAT(DISTINCT model) AS models FROM reports GROUP BY group_id"
  ).all();
  const texts = await env.DB.prepare(
    "SELECT id, group_id, text, contact, app_version, build, model, android, lang, created_at FROM messages ORDER BY created_at DESC, id DESC LIMIT 300"
  ).all();
  const byGroup = new Map((sums.results || []).map((r) => [Number(r.group_id), r]));
  const list = (v) => (v ? String(v).split(",").sort().slice(0, 30) : []);
  const groups = (rows.results || []).map((row) => {
    const a = byGroup.get(Number(row.id));
    const messages = (texts.results || []).filter((m) => Number(m.group_id) === Number(row.id)).slice(0, 20).reverse();
    return {
      id: Number(row.id), kind: row.kind, exception: row.exception, frames: parseJsonArray(row.frames_json),
      count: a ? Number(a.count) : 0, versions: list(a && a.versions), models: list(a && a.models),
      first_seen: Math.min(a ? Number(a.first_seen) : Number(row.created_at), Number(row.created_at)),
      last_seen: Math.max(a ? Number(a.last_seen) : 0, Number(row.last_seen)), resolved: Number(row.resolved) !== 0,
      messages: messages.map((m) => ({
        id: Number(m.id), text: m.text, contact: m.contact, app_version: m.app_version, build: Number(m.build),
        model: m.model, android: m.android, lang: m.lang, created_at: Number(m.created_at),
      })),
    };
  });
  return reply(200, { groups });
}

async function handleGet(env, id) {
  const row = await env.DB.prepare(
    "SELECT id, kind, exception, frames_json, resolved, created_at, last_seen FROM groups WHERE id = ?"
  ).bind(id).first();
  if (!row) return reply(404, { error: "not_found" });
  return reply(200, { group: await groupOut(env.DB, row) });
}

async function handleResolve(request, env, id, now) {
  const text = await boundedText(request, 4096);
  if (text === null) return reply(413, { error: "too_large" });
  let body;
  try { body = JSON.parse(text); } catch { return reply(400, { error: "bad_request" }); }
  if (!isObject(body) || typeof body.resolved !== "boolean") return reply(400, { error: "bad_request" });
  const result = await env.DB.prepare("UPDATE groups SET resolved = ?, last_seen = last_seen WHERE id = ?")
    .bind(body.resolved ? 1 : 0, id).run();
  const changes = result && result.meta ? result.meta.changes : 0;
  if (!changes) {
    const exists = await env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(id).first();
    if (!exists) return reply(404, { error: "not_found" });
  }
  return reply(200, { ok: true });
}

async function handleDelete(env, id) {
  const exists = await env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(id).first();
  if (!exists) return reply(404, { error: "not_found" });
  await env.DB.prepare("DELETE FROM reports WHERE group_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM messages WHERE group_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM groups WHERE id = ?").bind(id).run();
  return reply(200, { ok: true });
}

export async function cleanupOld(env, now) {
  const cutoff = now - RETENTION_MS;
  await env.DB.prepare("DELETE FROM reports WHERE created_at < ?").bind(cutoff).run();
  await env.DB.prepare("DELETE FROM messages WHERE created_at < ?").bind(cutoff).run();
  await env.DB.prepare(
    "DELETE FROM groups WHERE last_seen < ? AND id NOT IN (SELECT DISTINCT group_id FROM reports) " +
    "AND id NOT IN (SELECT DISTINCT group_id FROM messages)"
  ).bind(cutoff).run();
  await cleanupExpired(env.DB, now);
}

async function route(request, env, now) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  if (path === "/v1/reports") {
    if (method === "POST") return handlePost(request, env, now);
    if (method === "GET") {
      const dayEnd = Math.floor(now / DAY_MS) * DAY_MS + DAY_MS;
      const day = new Date(now).toISOString().slice(0, 10);
      const ipKey = await ipHash(env, clientIp(request), day);
      await cleanupExpired(env.DB, now);
      const auth = await checkAuthor(request, env, ipKey, now, dayEnd);
      if (!auth.ok) return reply(auth.status, { error: auth.status === 429 ? "rate_limited" : auth.status === 503 ? "unavailable" : "unauthorized" });
      return handleList(env);
    }
    return reply(405, { error: "method_not_allowed" });
  }

  const detail = /^\/v1\/reports\/(\d+)$/.exec(path);
  if (detail) {
    if (method !== "GET" && method !== "DELETE") return reply(405, { error: "method_not_allowed" });
    const dayEnd = Math.floor(now / DAY_MS) * DAY_MS + DAY_MS;
    const day = new Date(now).toISOString().slice(0, 10);
    const ipKey = await ipHash(env, clientIp(request), day);
    await cleanupExpired(env.DB, now);
    const auth = await checkAuthor(request, env, ipKey, now, dayEnd);
    if (!auth.ok) return reply(auth.status, { error: auth.status === 429 ? "rate_limited" : auth.status === 503 ? "unavailable" : "unauthorized" });
    const id = Number(detail[1]);
    return method === "GET" ? handleGet(env, id) : handleDelete(env, id);
  }

  const resolve = /^\/v1\/reports\/(\d+)\/resolve$/.exec(path);
  if (resolve) {
    if (method !== "POST") return reply(405, { error: "method_not_allowed" });
    const dayEnd = Math.floor(now / DAY_MS) * DAY_MS + DAY_MS;
    const day = new Date(now).toISOString().slice(0, 10);
    const ipKey = await ipHash(env, clientIp(request), day);
    await cleanupExpired(env.DB, now);
    const auth = await checkAuthor(request, env, ipKey, now, dayEnd);
    if (!auth.ok) return reply(auth.status, { error: auth.status === 429 ? "rate_limited" : auth.status === 503 ? "unavailable" : "unauthorized" });
    return handleResolve(request, env, Number(resolve[1]), now);
  }

  return reply(404, { error: "not_found" });
}

export default {
  async fetch(request, env) {
    try {
      return await route(request, env, Date.now());
    } catch {
      // No details in responses and nothing in logs.
      return reply(500, { error: "server_error" });
    }
  },
  async scheduled(event, env) {
    try {
      await cleanupOld(env, Date.now());
    } catch {
      // The next cron run tries again; no report content is logged.
    }
  },
};
