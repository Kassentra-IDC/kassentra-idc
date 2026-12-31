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
  if(!value?.startsWith("v1."))return value;
  const data=await crypto.subtle.decrypt(params(bytes(value.slice(3,19)),id,column),await keyOf(secret),bytes(value.slice(19)));
  return new TextDecoder().decode(data);
}
