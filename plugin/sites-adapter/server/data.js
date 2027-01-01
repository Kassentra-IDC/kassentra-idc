const utf8=new TextEncoder();
const bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
function base64(data){
  let text="";
  for(let i=0;i<data.length;i+=16384)text+=String.fromCharCode(...data.subarray(i,i+16384));
  return btoa(text);
}
async function keyOf(secret){
  const raw=bytes(secret);
  if(raw.length!==32)throw Error("Invalid data key");
  return crypto.subtle.importKey("raw",raw,"AES-GCM",false,["encrypt","decrypt"]);
}
const params=(iv,id,column)=>({name:"AES-GCM",iv,additionalData:utf8.encode(JSON.stringify([id,column]))});
export async function seal(secret,id,column,value){
  if(secret==null||value==null)return value;
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const data=await crypto.subtle.encrypt(params(iv,id,column),await keyOf(secret),utf8.encode(value));
  return "v1."+base64(iv)+base64(new Uint8Array(data));
}
export async function unseal(secret,id,column,value){
  if(value==null||!secret&&!value.startsWith("v1."))return value;
  if(!value.startsWith("v1."))throw Error("Unsealed data");
  const data=await crypto.subtle.decrypt(params(bytes(value.slice(3,19)),id,column),await keyOf(secret),bytes(value.slice(19)));
  return new TextDecoder().decode(data);
}

// Only terminal jobs may be upgraded. Sealing pending input would authorize plain commands.
export async function sealLegacy(db,key,now){
  const finished="state NOT IN ('pending','leased','started')";
  for(const col of ["request_args","outcome"]){
    const {results}=await db.prepare("SELECT id,"+col+" AS value FROM stage1b_linux_jobs WHERE "+finished+" AND "+col+" NOT GLOB 'v1.*' LIMIT 4").all();
    for(const {id,value} of results)await db.prepare("UPDATE stage1b_linux_jobs SET "+col+"=? WHERE id=? AND "+col+"=? AND "+finished)
      .bind(await seal(key,id,col,value),id,value).run();
  }
  const blobs=await db.prepare("SELECT job,seq,data FROM stage1b_linux_blobs JOIN stage1b_linux_jobs ON job=id WHERE "+finished+" AND data NOT GLOB 'v1.*' LIMIT 4").all();
  for(const {job,seq,data} of blobs.results)await db.prepare("UPDATE stage1b_linux_blobs SET data=? WHERE job=? AND seq=? AND data=?")
    .bind(await seal(key,job+":"+seq,"data",data),job,seq,data).run();
  const reports=await db.prepare("SELECT owner,device,epoch,changes FROM idc_leftovers WHERE seen=0 AND changes NOT GLOB 'v1.*' LIMIT 4").all();
  for(const {owner,device,epoch,changes} of reports.results)await db.prepare("UPDATE idc_leftovers SET changes=? WHERE owner=? AND device=? AND epoch=? AND changes=? AND seen=0")
    .bind(await seal(key,device+":"+epoch,"changes",changes),owner,device,epoch,changes).run();
  await db.prepare("UPDATE idc_confirmations SET detail='' WHERE id IN (SELECT id FROM idc_confirmations WHERE sealed=0 AND detail<>'' AND (state<>'pending' OR expires<=?) LIMIT 4)").bind(now).run();
}
