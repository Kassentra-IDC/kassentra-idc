// Pairing candidate. No plaintext credentials/codes stored; proven owner only.
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH=/^[a-f0-9]{64}$/;
const valid=(v,re)=>typeof v==="string"&&re.test(v);
// Only the edge runtime supplies request.cf. Node receives untrusted proxy headers.
export async function pairSource(request){
  const ip=request.cf&&request.headers.get("CF-Connecting-IP");
  if(!ip)return null;
  const hash=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(ip));
  return Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,"0")).join("");
}
export async function pairingDigest(code){
  if(!valid(code,/^[a-f0-9]{32}$/))throw Error("invalid pairing code");
  const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode("kassentra-pairing-v1:"+code));
  return Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,"0")).join("");
}
export const LABEL=/^[\p{L}\p{N} ._()-]{1,40}$/u;
export async function shortCode({device,credential_digest,code_digest}){
  const input="kassentra-pairing-short-v1:"+device+":"+credential_digest+":"+code_digest;
  const hash=new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(input)));
  let bits=0,code="";
  for(const byte of hash.slice(0,5))bits=bits*256+byte;
  for(let shift=35;shift>=0;shift-=5)code+="0123456789ABCDEFGHJKMNPQRSTVWXYZ"[Math.floor(bits/2**shift)%32];
  return code.slice(0,4)+"-"+code.slice(4);
}
export class DevicePairing {
  constructor(db,clock=Date.now){this.db=db;this.clock=clock}
  stmt(sql,...args){return this.db.prepare(sql).bind(...args)}
  async request(device,credential,code){
    if(!valid(device,UUID)||!valid(credential,HASH)||!valid(code,HASH))return false;
    const now=this.clock();
    await this.stmt("DELETE FROM stage1b_device_pairing WHERE expires<=?",now).run();
    // Caller cannot set owner, replace an existing request, or choose an
    // already registered device/digest. Bounded pending requests.
    return Boolean(await this.stmt(
      "INSERT OR IGNORE INTO stage1b_device_pairing(device,credential_digest,code_digest,expires) "+
      "SELECT ?,?,?,? WHERE (SELECT count(*) FROM stage1b_device_pairing)<16 "+
      "AND NOT EXISTS(SELECT 1 FROM stage1b_device_credentials WHERE device=? OR digest=?) RETURNING device",
      device,credential,code,now+600000,device,credential).first());
  }
  async limitedRequest(device,credential,code,source,hash=null,modern=true){
    if(!valid(device,UUID)||!valid(credential,HASH)||!valid(code,HASH))return false;
    const now=this.clock();
    const retry=()=>this.stmt(`SELECT device FROM stage1b_device_pairing p
      WHERE device=? AND credential_digest=? AND code_digest=? AND expires>?
      AND NOT EXISTS(SELECT 1 FROM stage1b_device_credentials c WHERE c.device=p.device)`,
      device,credential,code,now).first();
    if(await retry())return true;
    await this.stmt("DELETE FROM idc_pair_rate WHERE expires<=?",now).run();
    if(modern){
      await this.stmt("DELETE FROM stage1b_device_pairing WHERE expires<=?",now).run();
      const window=hash&&await this.stmt("SELECT 1 FROM idc_pair_window WHERE hash=? AND expires>?",hash,now).first();
      if(!window){
        const slot=await this.stmt(`INSERT INTO idc_pair_rate(source,expires,reserve)
          SELECT ?,?,full FROM (SELECT count(*)>=8 AS full FROM idc_pair_rate WHERE reserve=0)
          WHERE (SELECT count(*) FROM idc_pair_rate WHERE source=?)<3
          AND (NOT full OR (? IS NOT NULL AND NOT EXISTS(SELECT 1 FROM stage1b_device_pairing WHERE source=?)
            AND (SELECT count(*) FROM idc_pair_rate WHERE reserve=1)<4)) RETURNING reserve`,
          source,now+60000,source,source,source).first();
        if(!slot)return await retry()?true:null;
      }
      const added=await this.stmt(`INSERT OR IGNORE INTO stage1b_device_pairing(device,credential_digest,code_digest,expires,source)
        SELECT ?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM stage1b_device_credentials WHERE device=? OR digest=?)
        AND ((SELECT count(*) FROM stage1b_device_pairing)<16 OR
          EXISTS(SELECT 1 FROM idc_pair_window WHERE hash=? AND expires>?) OR
          (? IS NOT NULL AND NOT EXISTS(SELECT 1 FROM stage1b_device_pairing WHERE source=?))) RETURNING device`,
        device,credential,code,now+600000,source,device,credential,hash,now,source,source).first();
      return Boolean(added||await retry());
    }
    // One atomic reservation per new submission, including conflicts. Never trust forwarded headers on Node.
    const slot=await this.stmt(`INSERT INTO idc_pair_rate(source,expires)
      SELECT ?,? WHERE (SELECT count(*) FROM idc_pair_rate)<8
      AND (SELECT count(*) FROM idc_pair_rate WHERE source=?)<3 RETURNING expires`,
      source,now+60000,source).first();
    if(!slot)return await retry()?true:null;
    return await this.request(device,credential,code)||Boolean(await retry());
  }
  async decide(owner,device,code,label){
    if(!valid(device,UUID)||!valid(owner,HASH))return false;
    const pending=`device=? AND expires>? AND NOT EXISTS
      (SELECT 1 FROM stage1b_device_credentials c WHERE c.device=stage1b_device_pairing.device)`;
    if(label===null)return Boolean(await this.stmt("DELETE FROM stage1b_device_pairing WHERE "+pending+" RETURNING device",device,this.clock()).first());
    const row=await this.stmt("SELECT * FROM stage1b_device_pairing WHERE "+pending,device,this.clock()).first();
    if(!row)return false;
    if(code!==await shortCode(row)){
      await this.stmt("UPDATE stage1b_device_pairing SET attempts=attempts+1 WHERE "+pending+
        " AND code_digest=? AND credential_digest=? AND expires=?",device,this.clock(),row.code_digest,row.credential_digest,row.expires).run();
      return false;
    }
    if(!await this.approve(owner,device,row.code_digest,row.credential_digest,row.expires))return false;
    await this.stmt("INSERT OR REPLACE INTO stage1b_device_labels(device,owner,label) VALUES(?,?,?)",device,owner,label).run();
    return true;
  }
  async approve(owner,device,code,expectedCredential=null,expectedExpiry=null){
    if(!valid(owner,HASH)||!valid(device,UUID)||!valid(code,HASH)||(expectedCredential!==null&&!valid(expectedCredential,HASH)))return false;
    // Single atomic INSERT is the consume point. A competing approval cannot
    // create another owner because device/generation and digest are unique.
    // The pending row expires; the registry history is the durable tombstone.
    return Boolean(await this.stmt(
      "INSERT OR IGNORE INTO stage1b_device_credentials(device,owner,generation,digest) "+
      "SELECT device,?,1,credential_digest FROM stage1b_device_pairing p WHERE device=? AND code_digest=? AND expires>? AND (? IS NULL OR credential_digest=?) AND (? IS NULL OR expires=?) "+
      "AND NOT EXISTS(SELECT 1 FROM stage1b_device_credentials d WHERE d.device=p.device OR d.digest=p.credential_digest) "+
      "AND (SELECT count(*) FROM stage1b_device_credentials WHERE generation=1)<16 "+
      "AND (SELECT count(*) FROM stage1b_device_credentials)<512 RETURNING device",
      owner,device,code,this.clock(),expectedCredential,expectedCredential,expectedExpiry,expectedExpiry).first());
  }
}
