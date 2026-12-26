// Private browser-only device management. No credential/token storage in UI.
import {translator} from "../server/i18n.js";
const headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
  "Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"};
function pageHtml(tr){
  const t=tr.t;
  return `<!doctype html><html lang="${tr.lang}" dir="${tr.dir}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${t("pair.title")}</title>
<style>
:root{color-scheme:dark;font:16px system-ui;background:#0b1420;color:#eaf0f6}body{margin:0}main{max-width:520px;margin:auto;padding:32px 20px}header{border-bottom:1px solid #293b4d;padding-bottom:20px;margin-bottom:24px}h1{font-size:28px;margin:0}h1 span{color:#00ecf5}h2{font-size:20px;margin:0 0 12px}p{line-height:1.55;color:#a7b9c9}section{background:#132130;border:1px solid #293b4d;border-radius:14px;padding:22px;margin:18px 0}label{display:block;margin:16px 0 6px;font-size:14px;color:#c5d4e1}input,button{box-sizing:border-box;width:100%;border-radius:8px;font:inherit;padding:12px}input{background:#0b1521;border:1px solid #405569;color:#fff}button{margin-top:20px;background:#00dce7;color:#081522;border:0;font-weight:700;cursor:pointer}button.secondary{background:transparent;border:1px solid #faadad;color:#faadad}button:disabled{opacity:.5;cursor:wait}input:focus-visible,button:focus-visible{outline:2px solid #fff;outline-offset:3px}output{display:block;margin-top:15px;min-height:24px;color:#eaf0f6}small{color:#a7b9c9}
</style><script src="/pair/app.js" defer></script></head><body><main><header><h1>Kassentra <span>IDC</span></h1><p>${t("pair.subtitle")}</p></header>
<section><h2>${t("pair.my_devices")}</h2><p>${t("pair.inventory_note")}</p><ul id="devices"></ul><output id="inventory-status" role="status" aria-live="polite"></output><button type="button" id="refresh" class="secondary" disabled>${t("pair.refresh")}</button></section>
<section><h2>${t("pair.connect_title")}</h2><p>${t("pair.connect_hint")}</p>
<form id="approve"><label for="device">${t("pair.device_id")}</label><input id="device" name="device_id" autocomplete="off" autocapitalize="none" spellcheck="false" required maxlength="36" pattern="[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}">
<label for="code">${t("pair.code")}</label><input id="code" name="code" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" required maxlength="32" pattern="[0-9a-f]{32}"><button disabled>${t("pair.connect_button")}</button><output role="status" aria-live="polite"></output></form><small>${t("pair.code_expires")}</small></section>
<section><h2>${t("pair.revoke")}</h2><p>${t("pair.revoke_hint")}</p>
<form id="revoke"><label for="rev-device">${t("pair.device_id")}</label><input id="rev-device" name="device_id" autocomplete="off" autocapitalize="none" spellcheck="false" required maxlength="36" pattern="[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}">
<label for="generation">${t("pair.generation")}</label><input id="generation" name="generation" type="number" min="1" max="512" value="1" required><button disabled class="secondary">${t("pair.revoke")}</button><output role="status" aria-live="polite"></output></form></section></main></body></html>`;
}
function scriptText(tr){
  const keys=["last_contact_never","recent_contact","no_recent_contact","no_devices","updated","inventory_failed","working","approved","revoked","rejected","unavailable","confirm_failed"];
  const M=Object.fromEntries(keys.map(k=>[k,tr.t("pair."+k)]));
  const json=JSON.stringify(M).replace(/</g,"\\u003c");
  return `"use strict";
const M=${json};
function T(k,v){var s=M[k]||"";if(v)for(var x in v)s=s.split("{"+x+"}").join(String(v[x]));return s}
const refresh=document.getElementById("refresh"),list=document.getElementById("devices"),inventoryStatus=document.getElementById("inventory-status");
async function inventory(){
  if(refresh.disabled)return;
  refresh.disabled=true;
  try{
    const r=await fetch("/owner-pair/devices",{credentials:"same-origin",cache:"no-store",redirect:"error"});
    if(!r.ok)throw Error("unavailable");
    const data=await r.json();if(!Array.isArray(data.devices)||data.devices.length>16)throw Error("invalid");
    list.replaceChildren();
    for(const device of data.devices){
      const item=document.createElement("li");
      const time=device.last_contact_ms===null?M.last_contact_never:new Date(device.last_contact_ms).toLocaleString();
      item.textContent=device.device_id+" · "+(device.recent_contact?M.recent_contact:M.no_recent_contact)+" · "+time;
      list.append(item);
    }
    inventoryStatus.textContent=(data.devices.length?"":M.no_devices)+T("updated",{time:new Date().toLocaleTimeString()});
  }catch{list.replaceChildren();inventoryStatus.textContent=M.inventory_failed}
  finally{refresh.disabled=false}
}
refresh.disabled=false;refresh.addEventListener("click",inventory);inventory();

for(const action of ["approve","revoke"]){
  const form=document.getElementById(action),button=form.querySelector("button"),out=form.querySelector("output");
  button.disabled=false;
  form.addEventListener("submit",async event=>{
    event.preventDefault();
    if(button.disabled||!form.reportValidity())return;
    const fields=new FormData(form),data={device_id:fields.get("device_id").trim()};
    if(action==="approve")data.code=fields.get("code");else data.generation=Number(fields.get("generation"));
    button.disabled=true;out.textContent=M.working;
    try{
      const r=await fetch("/owner-pair/"+action,{method:"POST",headers:{"Content-Type":"application/json"},credentials:"same-origin",cache:"no-store",redirect:"error",body:JSON.stringify(data)});
      const body=await r.json();
      if(r.ok&&body[action==="approve"?"approved":"revoked"]===true){
        out.textContent=action==="approve"?M.approved:M.revoked;
        if(action==="approve"){document.getElementById("rev-device").value=data.device_id;form.reset()}
        inventory();
      }else out.textContent=r.status===409?M.rejected:M.unavailable;
    }catch{out.textContent=M.confirm_failed}
    finally{if(action==="approve"){form.elements.code.value="";delete data.code}button.disabled=false}
  });
}`;
}
export function pairingPage(path,lang="en"){
  const tr=translator(lang);
  return new Response(path==="/pair"?pageHtml(tr):scriptText(tr),{headers:{...headers,"Content-Type":path==="/pair"?"text/html; charset=utf-8":"text/javascript; charset=utf-8"}});
}
