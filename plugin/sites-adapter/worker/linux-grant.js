import {running,pending,pinGuard,settle} from "../server/permits.js";
// Separate, immutable capability epochs. No old permission can be revived.
const nowSql="(CAST(strftime('%s','now') AS INTEGER)*1000 + CAST(substr(strftime('%f','now'),4,3) AS INTEGER))";
export class LinuxGrant {
  constructor(db){this.db=db}
  stmt(sql,...args){return this.db.prepare(sql).bind(...args)}
  async record(owner,id,generation){
    return this.stmt("SELECT expires,revoked,scope,command_job_id FROM stage1b_linux_grant_epochs WHERE owner=? AND device=? AND generation=? ORDER BY granted DESC,expires DESC LIMIT 1",owner,id,generation).first();
  }
  // Release mode: the window is the owner's latest active signed epoch, not a deployment pin.
  async current(id,digest){
    // Pre-0031 fixtures expose just the epoch. Do not return credential or command hashes.
    const row=await this.stmt("SELECT * FROM stage1b_linux_authorized_devices_v3 WHERE device=? AND digest=?",id,digest).first();
    if(!row)return null;
    const {owner,device,generation,expires,scope,deadline,phone_until}=row;
    return {owner,device,generation,expires,scope,deadline,...(phone_until===undefined?{}:{phone_until})};
  }
  async active(id,digest,until){
    return this.stmt("SELECT owner,device,generation,expires,scope,command_hash,command_job_id FROM stage1b_linux_authorized_devices_v3 WHERE device=? AND digest=? AND expires=?",id,digest,until).first();
  }
  async approve(owner,id,digest,generation,until,scope="system-info",commandHash=null,guard=null){
    if(!["system-info","diagnostics","workspace-list","workspace-read","terminal-status","terminal-command","terminal-session","terminal-session-android","phone-session"].includes(scope))return false;
    // C414: "phone-session" is stored as a phone access with the computer switched off; the v3 view gives its name back.
    const only=scope==="phone-session";
    if(scope==="terminal-command"?typeof commandHash!=="string"||!/^[0-9a-f]{64}$/.test(commandHash):commandHash!==null)return false;
    const {owner:user,rid=null,permit=null,priorStop=null}=guard||{};
    const proof=permit?JSON.stringify(permit):null;
    const opened=Boolean(await this.stmt(
      "INSERT OR IGNORE INTO stage1b_linux_grant_epochs(device,owner,generation,granted,expires,scope,command_hash"+(guard?",permit,access_request,phone_until,resume_owner":"")+(only?",computer_off":"")+") "+
      "SELECT a.device,a.owner,a.generation,"+nowSql+",?,?,?"+(guard?",?,?,?,?":"")+(only?",1":"")+" FROM stage1b_active_devices a WHERE a.owner=? AND a.device=? AND a.generation=? AND a.digest=? "+
      (guard?`AND (${running} OR EXISTS(SELECT 1 FROM idc_owner_safety WHERE owner=? AND stopped=1 AND updated=?)) AND ${pending} AND ${pinGuard} AND NOT EXISTS(SELECT 1 FROM stage1b_linux_authorized_devices_v3 WHERE device=a.device) `:"")+
      "AND ?>"+nowSql+" AND ?<="+nowSql+"+"+(scope==="workspace-read"?2592000000:43200000)+" "+
      // C125: no other active epoch, a never-used deadline (epoch identity for leases/jobs), and the
      // clock not behind any earlier grant. A shorter shift may follow a revoked or expired longer one.
      "AND NOT EXISTS(SELECT 1 FROM stage1b_linux_grant_epochs g WHERE g.device=a.device AND g.generation=a.generation AND (g.expires=? OR g.granted>"+nowSql+" OR (g.revoked=0 AND g.expires>"+nowSql+"))) "+
      "AND (SELECT count(*) FROM stage1b_linux_grant_epochs g WHERE g.device=a.device AND g.generation=a.generation)<4096 RETURNING device",
      until,only?"terminal-session-android":scope,commandHash,...(guard?[proof,rid,permit?.phone_until||null,priorStop?user:null]:[]),owner,id,generation,digest,...(guard?[user,user,priorStop?.updated??null,rid,rid,user,id,proof,id]:[]),until,until,until).first());
    if(opened&&guard)await settle(this.db,id);
    return opened;
  }
  async revoke(owner,id,digest,generation,until){
    return Boolean(await this.stmt(
      "UPDATE stage1b_linux_grant_epochs SET revoked=1 WHERE owner=? AND device=? AND generation=? AND expires=? AND revoked=0 "+
      "AND EXISTS (SELECT 1 FROM stage1b_active_devices a WHERE a.owner=stage1b_linux_grant_epochs.owner AND a.device=stage1b_linux_grant_epochs.device AND a.generation=stage1b_linux_grant_epochs.generation AND a.digest=?) RETURNING device",
      owner,id,generation,until,digest).first());
  }
}
