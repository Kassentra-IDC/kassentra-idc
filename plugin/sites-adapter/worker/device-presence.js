// Arrival of an authenticated poll is contact, not proof of OS/game/shell health.
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH=/^[0-9a-f]{64}$/;
const valid=(v,re)=>typeof v==="string"&&re.test(v);
export const CONTACT_WINDOW_MS=15000;
const MIN_UPDATE_MS=5000;
export class DevicePresence {
  constructor(db,clock=Date.now){this.db=db;this.clock=clock}
  stmt(sql,...args){return this.db.prepare(sql).bind(...args)}
  async touch(device,digest,grantUntil=null){
    if(!valid(device,UUID)||!valid(digest,HASH))return false;
    const now=this.clock();
    if(!Number.isSafeInteger(now)||now<0)return false;
    if(grantUntil!==null&&(!Number.isSafeInteger(grantUntil)||grantUntil<=0))return false;
    const authority=grantUntil===null?"stage1b_active_devices":"stage1b_linux_authorized_devices_v2";
    const clause=grantUntil===null?"":" AND expires=?";
    const args=grantUntil===null?[device,digest]:[device,digest,grantUntil];
    // Atomic credential fence even if an earlier authentication was revoked.
    // Coalesce frequent polls to avoid a database write each second.
    const row=await this.stmt(
      "INSERT INTO stage1b_device_presence(device,generation,last_contact_ms) "+
      "SELECT device,generation,? FROM "+authority+" WHERE device=? AND digest=?"+clause+" "+
      "ON CONFLICT(device,generation) DO UPDATE SET last_contact_ms=excluded.last_contact_ms "+
      "WHERE stage1b_device_presence.last_contact_ms<=? RETURNING device",
      now,...args,now-MIN_UPDATE_MS).first();
    if(row)return true;
    return Boolean(await this.stmt("SELECT device FROM "+authority+" WHERE device=? AND digest=?"+clause,...args).first());
  }
  async list(owner){
    if(!valid(owner,HASH))throw Error("invalid owner");
    const now=this.clock();
    const {results}=await this.stmt(
      "SELECT a.device AS device_id,a.generation,p.last_contact_ms FROM stage1b_active_devices a "+
      "LEFT JOIN stage1b_device_presence p ON p.device=a.device AND p.generation=a.generation "+
      "WHERE a.owner=? ORDER BY a.device LIMIT 16",owner).all();
    let labels={};
    try{const {results:l}=await this.stmt("SELECT device,label FROM stage1b_device_labels WHERE owner=?",owner).all();labels=Object.fromEntries(l.map(x=>[x.device,x.label]))}catch{}
    return results.map(r=>({device_id:r.device_id,...(labels[r.device_id]?{label:labels[r.device_id]}:{}),generation:r.generation,last_contact_ms:r.last_contact_ms,
      recent_contact:Number.isSafeInteger(r.last_contact_ms)&&now>=r.last_contact_ms&&now-r.last_contact_ms<=CONTACT_WINDOW_MS}));
  }
}
