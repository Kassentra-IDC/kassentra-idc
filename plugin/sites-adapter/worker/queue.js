// Only the existing C26 read-only fixture operations can enter this queue.
export const TTL_MS = 30000;
const LEASE_MS = 8000;
const RETAIN_MS = 300000;
const LIVE_CAP = 8;
const STORE_CAP = 512;

export class Queue {
  constructor(db, clock = Date.now, uuid = () => crypto.randomUUID(), authority = null) {
    this.db = db;
    this.clock = clock;
    this.uuid = uuid;
    this.authority = authority;
  }
  leaseAuthority() {
    if (typeof this.authority !== "string" || !/^[0-9a-f]{64}$/.test(this.authority))
      throw Error("missing lease authority");
    return this.authority;
  }
  stmt(sql, ...args) { return this.db.prepare(sql).bind(...args); }

  async sweep() {
    const now = this.clock();
    await this.stmt("DELETE FROM stage1b_jobs WHERE purge<=?", now).run();
    await this.stmt("UPDATE stage1b_jobs SET state=CASE WHEN state='started' THEN 'unknown' ELSE 'expired' END WHERE expires<=? AND state IN ('pending','leased','started')", now).run();
  }

  async enqueue(owner, key, op) {
    await this.sweep();
    const now = this.clock();
    const job = await this.stmt(
      "INSERT INTO stage1b_jobs(id,owner,idem,op,created,expires,purge,state) " +
      "SELECT ?,?,?,?,?,?,?,'pending' WHERE " +
      "(SELECT count(*) FROM stage1b_jobs WHERE state IN ('pending','leased','started') AND expires>?)<? AND " +
      "(SELECT count(*) FROM stage1b_jobs)<? ON CONFLICT(owner,idem) DO NOTHING RETURNING id,op,state,outcome,expires",
      this.uuid(),owner,key,op,now,now+TTL_MS,now+TTL_MS+RETAIN_MS,now,LIVE_CAP,STORE_CAP).first();
    const row = job ?? await this.stmt(
      "SELECT id,op,state,outcome,expires FROM stage1b_jobs WHERE owner=? AND idem=?",
      owner,key).first();
    return !row ? {kind:"full"} : row.op !== null && row.op !== op ? {kind:"conflict"} : {kind:"job", row};
  }

  async get(owner, id) {
    const row = await this.stmt(
      "SELECT state,outcome,expires FROM stage1b_jobs WHERE owner=? AND id=?",owner,id).first();
    if (row && row.expires <= this.clock()) {
      if (row.state === "started") row.state = "unknown";
      if (row.state === "pending" || row.state === "leased") row.state = "expired";
    }
    return row;
  }

  async claim() {
    await this.sweep();
    const now = this.clock();
    return this.stmt(
      "UPDATE stage1b_jobs SET state='leased',lease=?,lease_authority=?,lease_until=min(expires,?) WHERE id=(" +
      "SELECT id FROM stage1b_jobs WHERE expires>? AND (state='pending' OR (state='leased' AND lease_until<=?)) " +
      "ORDER BY created,id LIMIT 1) RETURNING id,op,lease,expires",
      this.uuid(),this.leaseAuthority(),now+LEASE_MS,now,now).first();
  }

  async start(id, lease) {
    const now = this.clock();
    const row = await this.stmt(
      "UPDATE stage1b_jobs SET state='started' WHERE id=? AND lease=? AND lease_authority=? AND state='leased' AND lease_until>? AND expires>? RETURNING id",
      id,lease,this.leaseAuthority(),now,now).first();
    // A response lost after this update is ambiguous. Never issue a second permit.
    return row !== null && row !== undefined;
  }

  async operation(id, lease) {
    return this.stmt("SELECT op FROM stage1b_jobs WHERE id=? AND lease=? AND lease_authority=? AND state IN ('started','done')",
      id,lease,this.leaseAuthority()).first();
  }

  async finish(id, lease, safeOutcome) {
    const now = this.clock(), serialized = JSON.stringify(safeOutcome);
    const row = await this.stmt(
      "UPDATE stage1b_jobs SET state='done',outcome=? WHERE id=? AND lease=? AND lease_authority=? AND state='started' AND expires>? RETURNING id",
      serialized,id,lease,this.leaseAuthority(),now).first();
    if (row) return true;
    const previous = await this.stmt(
      "SELECT outcome FROM stage1b_jobs WHERE id=? AND lease=? AND lease_authority=? AND state='done'", id,lease,this.leaseAuthority()).first();
    return previous?.outcome === serialized; // exact retry of a committed result
  }

  async cancel(owner, key) {
    await this.sweep();
    const now = this.clock();
    // A cancellation that wins the race against enqueue leaves a tombstone.
    // At capacity, an existing active job can still be cancelled.
    const row = await this.stmt(
      "INSERT INTO stage1b_jobs(id,owner,idem,created,expires,purge,state) " +
      "SELECT ?,?,?,?,?,?,'cancelled' WHERE (SELECT count(*) FROM stage1b_jobs)<? " +
      "OR EXISTS(SELECT 1 FROM stage1b_jobs WHERE owner=? AND idem=?) " +
      "ON CONFLICT(owner,idem) DO UPDATE SET state='cancelled' " +
      "WHERE stage1b_jobs.state IN ('pending','leased','started','cancelled') AND stage1b_jobs.expires>? RETURNING id",
      this.uuid(),owner,key,now,now+TTL_MS,now+TTL_MS+RETAIN_MS,STORE_CAP,owner,key,now).first();
    return Boolean(row);
  }
}
