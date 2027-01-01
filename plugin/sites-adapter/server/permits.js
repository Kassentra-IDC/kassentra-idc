import {seal,unseal} from "./data.js";
const keyId=x=>typeof x==="string"&&/^[0-9a-f]{16}$/.test(x);
const time=x=>Number.isSafeInteger(x)&&x>0;
// Only the DER envelope is checked here. Signature verification belongs to the device.
function signature(s){
  if(typeof s!=="string"||s.length>96)return false;
  let data;
  try{data=atob(s)}catch{return false}
  if(btoa(data)!==s||data.charCodeAt(0)!==48||data.charCodeAt(1)!==data.length-2)return false;
  let i=2;
  for(let n=0;n<2;n++){
    if(data.charCodeAt(i++)!==2)return false;
    const length=data.charCodeAt(i++),first=data.charCodeAt(i);
    if(!length||length>33||i+length>data.length||first>=128||
       (first===0?(length===1||data.charCodeAt(i+1)<128):length===33))return false;
    i+=length;
  }
  return i===data.length;
}
export async function validOffer(b){
  if(!b||typeof b.name!=="string"||b.name.length>100||typeof b.spki!=="string"||b.spki.length!==124||
    (b.by!==undefined&&(!keyId(b.by?.key)||!signature(b.by.sig))))return false;
  try{
    const raw=atob(b.spki);
    if(raw.length!==91||btoa(raw)!==b.spki)return false;
    await crypto.subtle.importKey("spki",Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
    return true;
  }catch{return false}
}
export const keys=async(db,id)=>JSON.parse((await db.prepare("SELECT pinned FROM idc_keys WHERE device=?").bind(id).first())?.pinned??"null");
export async function deviceReport(env,auth,b,report){
  const db=env.DB;
  const {device,owner}=auth;
  if(!report){
    if(!Array.isArray(b.pinned)||b.pinned.length>128||!b.pinned.every(keyId))return null;
    const row=await db.prepare("INSERT INTO idc_keys(device,pinned) VALUES(?,?) ON CONFLICT(device) DO UPDATE SET pinned=excluded.pinned RETURNING offer")
      .bind(device,JSON.stringify([...new Set(b.pinned)])).first();
    return {offer:JSON.parse(row.offer)};
  }
  const {epoch,ended,changes}=b;
  if(!time(epoch)||!time(ended)||!Array.isArray(changes)||changes.length>50||
    !changes.every(c=>c&&["change,kind,path","change,detail,kind,path"].includes(Object.keys(c).sort().join())&&
      ["kind","path","change"].every(k=>typeof c[k]==="string"&&[...c[k]].length<=200)&&
      (c.detail===undefined||typeof c.detail==="string"&&[...c.detail].length<=400)))return null;
  // One access may report twice: its program was updated or restarted in between. The same report sent again changes nothing.
  const at=device+":"+epoch,old=await db.prepare("SELECT ended,changes,seen FROM idc_leftovers WHERE owner=? AND device=? AND epoch=?").bind(owner,device,epoch).first();
  if(old&&old.ended>=ended)return true;
  const before=old&&!old.seen?JSON.parse(await unseal(env.IDC_DATA_KEY,at,"changes",old.changes).catch(()=>"[]")):[];
  const same=(a,c)=>a.kind===c.kind&&a.path===c.path;
  const all=[...before.filter(a=>!changes.some(c=>same(a,c))),...changes].slice(-50);
  await db.prepare("INSERT INTO idc_leftovers(owner,device,epoch,ended,changes,created) VALUES(?,?,?,?,?,?) ON CONFLICT(owner,device,epoch) DO UPDATE SET ended=excluded.ended,changes=excluded.changes,created=excluded.created,seen=0 WHERE excluded.ended>idc_leftovers.ended")
    .bind(owner,device,epoch,ended,await seal(env.IDC_DATA_KEY,at,"changes",JSON.stringify(all)),Date.now()).run();
  return true;
}
export function exact(body,expected){
  if(body.until===undefined)return expected;
  return time(body.until)&&Math.abs(body.until-expected)<=120000?body.until:null;
}
export async function check(db,id,p,until,scope){
  if(!time(until))return "invalid_arguments";
  const pinned=await keys(db,id);
  if(p===undefined)return pinned?.length?"permit_required":null;
  if(!p||!keyId(p.key)||!signature(p.sig)||!time(p.issued)||!Number.isSafeInteger(p.phone_until)||p.phone_until<0||
    typeof p.limits!=="string"||!/^[01]{4}$/.test(p.limits)||p.until!==until||p.scope!==scope||
    Object.keys(p).sort().join()!=="issued,key,limits,phone_until,scope,sig,until")return "invalid_arguments";
  if(p.phone_until&&(!["terminal-session-android","phone-session"].includes(scope)||p.phone_until>until||p.phone_until<=Date.now()))return "invalid_arguments";
  if(pinned?.length&&!pinned.includes(p.key))return "permit_required";
  // Two phones at once: the computer takes only the newest signature, so an older one must not replace it here.
  const last=await db.prepare("SELECT max(json_extract(permit,'$.issued')) AS n FROM stage1b_linux_grant_epochs WHERE device=?").bind(id).first();
  return p.issued<last?.n?"expired":null;
}
/** The scope that a new permit has to carry: a phone whose own time is over is not part of the access any more. */
export const scopeNow=(cur,now=Date.now())=>cur.scope==="terminal-session-android"&&cur.phone_until!=null&&cur.phone_until<=now?"terminal-session":cur.scope;
export const running="NOT EXISTS(SELECT 1 FROM idc_owner_safety WHERE owner=? AND stopped=1)";
// The owner has opened the access himself or answered one request: nothing else waits for this computer.
export const settle=(db,device)=>db.prepare("UPDATE idc_access_requests SET state='approved' WHERE device=? AND state='pending'").bind(device).run();
export const pending=`(? IS NULL OR EXISTS(SELECT 1 FROM idc_access_requests WHERE id=? AND owner=? AND device=? AND state='pending'
 AND expires>CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)))`;
export const pinGuard="(? IS NOT NULL OR NOT EXISTS(SELECT 1 FROM idc_keys WHERE device=? AND pinned IS NOT NULL AND pinned<>'[]'))";
