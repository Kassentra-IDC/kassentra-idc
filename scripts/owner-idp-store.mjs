// Persistent adapter for the existing oidc-provider engine; one private SQLite DB.
import { DatabaseSync } from 'node:sqlite';
import { existsSync, lstatSync, chmodSync, readFileSync, writeFileSync } from 'node:fs';
import {createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';

function payloadCodec(path,db){
  const file=path+".key";
  if(!existsSync(file)){
    if(db.prepare("SELECT 1 FROM oidc WHERE payload LIKE 'v1.%' LIMIT 1").get())throw Error("missing payload key");
    writeFileSync(file,randomBytes(32),{flag:"wx",mode:0o600});
  }
  const stat=lstatSync(file);
  if(!stat.isFile()||(stat.mode&0o777)!==0o600||stat.size!==32)throw Error("private payload key required");
  const key=readFileSync(file);
  const aad=(model,id)=>Buffer.from(JSON.stringify([model,id,"payload"]));
  function encode(model,id,value){
    const iv=randomBytes(12),cipher=createCipheriv("aes-256-gcm",key,iv);
    cipher.setAAD(aad(model,id));
    return "v1."+Buffer.concat([iv,cipher.update(value,"utf8"),cipher.final(),cipher.getAuthTag()]).toString("base64");
  }
  function decode(model,id,value){
    if(!value.startsWith("v1."))return value;
    const data=Buffer.from(value.slice(3),"base64");
    const cipher=createDecipheriv("aes-256-gcm",key,data.subarray(0,12));
    cipher.setAAD(aad(model,id));cipher.setAuthTag(data.subarray(-16));
    return Buffer.concat([cipher.update(data.subarray(12,-16)),cipher.final()]).toString();
  }
  const update=db.prepare("UPDATE oidc SET payload=? WHERE model=? AND id=?");
  for(const r of db.prepare("SELECT model,id,payload FROM oidc WHERE payload NOT LIKE 'v1.%'").all()){
    update.run(encode(r.model,r.id,r.payload),r.model,r.id);
  }
  return {encode,decode};
}
export function openStore(path){
  if(existsSync(path)){const s=lstatSync(path);if(!s.isFile()||(s.mode&0o077)!==0)throw Error('private regular database required');}
  const db=new DatabaseSync(path);chmodSync(path,0o600);
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS oidc(model TEXT NOT NULL,id TEXT NOT NULL,payload TEXT NOT NULL,expires INTEGER,uid TEXT,user_code TEXT,grant_id TEXT,consumed INTEGER,PRIMARY KEY(model,id));
    CREATE INDEX IF NOT EXISTS oidc_uid ON oidc(model,uid);
    CREATE INDEX IF NOT EXISTS oidc_code ON oidc(model,user_code);
    CREATE INDEX IF NOT EXISTS oidc_grant ON oidc(grant_id);
    CREATE INDEX IF NOT EXISTS oidc_expires ON oidc(expires);
    CREATE TABLE IF NOT EXISTS form_nonce(uid TEXT PRIMARY KEY, nonce TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS failures(time INTEGER NOT NULL);
  `);
  let codec;
  db.exec("BEGIN IMMEDIATE");
  try{codec=payloadCodec(path,db);db.exec("COMMIT")}
  catch(error){db.exec("ROLLBACK");db.close();throw error}
  const now=()=>Math.floor(Date.now()/1000);
  const find=(model,field,id)=>{
    if(!['id','uid','user_code'].includes(field))throw Error('invalid index');
    const row=db.prepare(`SELECT id,payload,consumed FROM oidc WHERE model=? AND ${field}=? AND (expires IS NULL OR expires>?)`).get(model,id,now());
    return row?{...JSON.parse(codec.decode(model,row.id,row.payload)),...(row.consumed?{consumed:row.consumed}:{})}:undefined;
  };
  const grantable=new Set(['AccessToken','AuthorizationCode','RefreshToken','DeviceCode','BackchannelAuthenticationRequest','PreAuthorizedCode']);
  class Adapter{
    constructor(model){this.model=model;}
    async upsert(id,payload,expiresIn){
      db.prepare('INSERT INTO oidc(model,id,payload,expires,uid,user_code,grant_id,consumed) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(model,id) DO UPDATE SET payload=excluded.payload,expires=excluded.expires,uid=excluded.uid,user_code=excluded.user_code,grant_id=excluded.grant_id,consumed=COALESCE(oidc.consumed,excluded.consumed)')
        .run(this.model,id,codec.encode(this.model,id,JSON.stringify(payload)),typeof expiresIn==='number'?now()+expiresIn:null,payload.uid??null,payload.userCode??null,grantable.has(this.model)?payload.grantId??null:null,payload.consumed??null);
    }
    async find(id){return find(this.model,'id',id);}
    async findByUid(id){return find(this.model,'uid',id);}
    async findByUserCode(id){return find(this.model,'user_code',id);}
    async destroy(id){db.prepare('DELETE FROM oidc WHERE model=? AND id=?').run(this.model,id);}
    async consume(id){const r=db.prepare('UPDATE oidc SET consumed=? WHERE model=? AND id=? AND consumed IS NULL AND (expires IS NULL OR expires>?)').run(now(),this.model,id,now());if(r.changes!==1)throw Error('grant already consumed or expired');}
    async revokeByGrantId(id){db.prepare('DELETE FROM oidc WHERE grant_id=?').run(id);}
  }
  const purge=()=>{db.prepare('DELETE FROM oidc WHERE expires IS NOT NULL AND expires<=?').run(now());db.prepare('DELETE FROM form_nonce WHERE expires<=?').run(now());db.prepare('DELETE FROM failures WHERE time<=?').run(now()-300);};
  purge();const timer=setInterval(purge,60000);timer.unref();
  return {Adapter,db,now,purge,close(){clearInterval(timer);db.close();}};
}
