// The original deadline stays the immutable queue pin. Only owner routes call decide().
export const extensionTool={
  name:"idc_request_extension",title:"Request a shift extension",
  description:"Ask the owner for a new end measured from now. Repeat within 10 minutes to check pending/approved/denied status. Cannot grant access.",
  annotations:{readOnlyHint:false,destructiveHint:false,openWorldHint:false},
  inputSchema:{type:"object",additionalProperties:false,required:["device_id","minutes","reason"],properties:{
    device_id:{type:"string",pattern:"^[0-9a-f-]{36}$"},minutes:{type:"integer",minimum:5,maximum:240},reason:{type:"string",maxLength:200}}}
};
const clock="CAST(strftime('%s','now') AS INTEGER)*1000+CAST(substr(strftime('%f','now'),4,3) AS INTEGER)";
const running="NOT EXISTS(SELECT 1 FROM idc_owner_safety WHERE owner=? AND stopped=1)";
const live=`FROM idc_extensions r JOIN stage1b_linux_authorized_devices_v3 a
 ON a.device=r.device AND a.generation=r.generation AND a.expires=r.epoch
 WHERE r.owner=? AND r.state='pending' AND r.expires>?`;

export async function pending(db,owner,now){
  return (await db.prepare(`SELECT r.id,r.device AS device_id,r.client,r.minutes,r.reason,r.created,
    min(r.expires,a.deadline) AS expires ${live} ORDER BY r.id`).bind(owner,now).all()).results;
}

export async function ask(db,owner,hash,client,id,args){
  if(!args||Object.keys(args).sort().join()!=="device_id,minutes,reason"||
    typeof args.device_id!=="string"||!/^[0-9a-f-]{36}$/.test(args.device_id)||!Number.isInteger(args.minutes)||args.minutes<5||args.minutes>240||
    typeof args.reason!=="string"||[...args.reason].length>200)return {error:"invalid_arguments"};
  const now=Date.now(),device=args.device_id;
  await db.prepare("DELETE FROM idc_extensions WHERE expires<?").bind(now-86400000).run();
  await db.prepare(`INSERT INTO idc_extensions(id,owner,device,generation,epoch,client,minutes,reason,created,expires)
    SELECT ?,?,device,generation,expires,?,?,?,?,? FROM stage1b_linux_authorized_devices_v3 a
    WHERE owner=? AND device=? AND scope IN ('terminal-session','terminal-session-android') AND ${running}
    AND NOT EXISTS(SELECT 1 FROM idc_extensions r WHERE r.device=a.device AND r.generation=a.generation
      AND r.epoch=a.expires AND (r.created>? OR (r.state='pending' AND r.expires>?)))`)
    .bind(id,owner,client,args.minutes,args.reason,now,now+600000,hash,device,owner,now-600000,now).run();
  return await db.prepare(`SELECT r.id,r.state AS status,r.minutes,min(r.expires,a.deadline) AS expires,a.deadline AS until
    FROM idc_extensions r JOIN stage1b_linux_authorized_devices_v3 a
    ON a.device=r.device AND a.generation=r.generation AND a.expires=r.epoch
    WHERE r.owner=? AND a.owner=? AND r.device=? AND ${running} ORDER BY r.created DESC LIMIT 1`)
    .bind(owner,hash,device,owner).first()??{error:"no_active_shift"};
}

export async function decide(db,owner,hash,device,body,rid=null){
  const now=Date.now();
  let minutes=body?.minutes,epoch=body?.shift_id??null;
  if(rid){
    if(!["allow","deny"].includes(body?.decision))return {error:"invalid_arguments"};
    const row=await db.prepare(`SELECT r.device,r.minutes,r.epoch ${live} AND r.id=? AND a.owner=?`)
      .bind(owner,now,rid,hash).first();
    if(!row)return {error:"expired"};
    if(body.decision==="deny"){
      const denied=await db.prepare(`UPDATE idc_extensions SET state='denied' WHERE id=? AND owner=?
        AND state='pending' AND expires>(${clock}) RETURNING id`).bind(rid,owner).first();
      return denied?{state:"denied"}:{error:"expired"};
    }
    ({device,minutes,epoch}=row);
  }
  if(!Number.isInteger(minutes)||minutes<5||minutes>720||epoch!==null&&!Number.isSafeInteger(epoch))
    return {error:"invalid_arguments"};
  const until=now+minutes*60000;
  // Recheck the live epoch, STOP and decision inside the write. The trigger records the
  // journal and resolves the matching request in the very same SQLite statement.
  const changed=await db.prepare(`UPDATE stage1b_linux_grant_epochs SET extended_until=?,extension_request=?
    WHERE owner=? AND device=? AND revoked=0 AND expires=coalesce(?,expires)
    AND scope IN ('terminal-session','terminal-session-android') AND ${running}
    AND (generation,expires) IN (SELECT generation,expires FROM stage1b_linux_authorized_devices_v3
      WHERE owner=? AND device=? AND deadline<? AND ?<=(${clock})+43200000)
    AND (? IS NULL OR EXISTS(SELECT 1 FROM idc_extensions WHERE id=? AND owner=? AND state='pending'
      AND expires>(${clock}) AND generation=stage1b_linux_grant_epochs.generation))
    RETURNING expires`).bind(until,rid,hash,device,epoch,owner,hash,device,until,until,rid,rid,owner).first();
  return changed?{state:"approved",until}:{error:"no_extension"};
}
