// A3 (C193): what the owner must confirm on the phone before an AI runs it, and the owner's STOP switch.
// Rules are deliberately broad: a false alarm costs one tap, a missed `rm -rf` costs the machine.
const B="(?:^|[\\s;&|(`$'\"])";  // a command word starts the line or follows a separator/quote
export const CATEGORIES=[
  {id:"delete",ru:"Удаление файлов",re:new RegExp(B+"(?:rm|rmdir|unlink|shred|srm|trash-put|gio\\s+trash)\\b|\\bfind\\b[^\\n]*\\s-delete\\b|\\bgit\\s+clean\\b")},
  {id:"sudo",ru:"Права администратора (sudo)",re:new RegExp(B+"(?:sudo|su|doas|pkexec|run0)\\b")},
  {id:"power",ru:"Перезагрузка и выключение",re:new RegExp(B+"(?:reboot|shutdown|poweroff|halt)\\b|\\b(?:systemctl|loginctl)\\s+(?:reboot|poweroff|halt|suspend|hibernate|kexec)\\b|\\badb\\b[^\\n]*\\sreboot\\b")},
  {id:"git",ru:"Git: перезапись истории",re:/\bgit\s+push\b[^\n;&|]*(?:\s-f\b|\s--force\b|\s--force-with-lease\b|\s--delete\b|\s\+\S)|\bgit\s+reset\s+--hard\b|\bgit\s+branch\s+-D\b|\bgit\s+(?:checkout|restore)\s+(?:--\s+)?\.(?:\s|$)|\bgit\s+stash\s+(?:drop|clear)\b/},
  {id:"install",ru:"Установка и удаление программ",re:/\b(?:apt|apt-get|dnf|yum|pacman|zypper|apk|dpkg|rpm)\s+(?:install|remove|purge|erase|-S|-R|-i|-r|-U)\b|\bpip3?\s+(?:install|uninstall)\b|\bnpm\s+(?:i|install|uninstall)\s+(?:-g|--global)\b|\b(?:flatpak|snap|brew)\s+(?:install|remove|uninstall)\b|\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\badb\b[^\n]*\s(?:install|uninstall)\b|\bpm\s+(?:install|uninstall)\b/},
  {id:"system",ru:"Запись в системные папки",re:/(?:>>?|\btee\b|\bcp\b|\bmv\b|\binstall\b|\bln\b|\bchmod\b|\bchown\b|\bsed\s+-i\b)[^\n;&|]*\s\/(?:etc|usr|boot|bin|sbin|lib|lib64|opt|var|sys|proc|root)\b|\bchmod\s+-R\b|\bchown\s+-R\b|\bsystemctl\s+(?:--user\s+)?(?:stop|disable|mask)\b/},
  {id:"disk",ru:"Диски и разделы",re:new RegExp(B+"(?:mkfs(?:\\.\\w+)?|fdisk|sfdisk|gdisk|sgdisk|parted|wipefs|blkdiscard)\\b|\\bdd\\b[^\\n]*\\bof=\\/dev\\/")},
];
// C352 (audit): the same kinds of commands as Windows writes them (cmd and PowerShell, any letter case).
const WB="(?:^|[\\s;&|(`$'\"{])";
const WIN={
  delete:new RegExp(WB+"(?:del|erase|rd|ri|remove-item|clear-recyclebin)(?:\\.exe)?(?=\\s|$|;)|\\bcipher(?:\\.exe)?\\s+/w\\b","i"),
  sudo:new RegExp(WB+"(?:runas|gsudo)(?:\\.exe)?\\b|-verb\\s+runas\\b","i"),
  power:new RegExp(WB+"(?:stop-computer|restart-computer|logoff)\\b|\\bshutdown(?:\\.exe)?\\s+[/-][srpahl]\\b|\\brundll32(?:\\.exe)?\\s+powrprof","i"),
  install:new RegExp("\\b(?:winget|choco|scoop)(?:\\.exe)?\\s+(?:install|uninstall|remove|upgrade)\\b|\\bmsiexec(?:\\.exe)?\\b|\\b(?:install|uninstall)-(?:package|module|script)\\b|\\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\\b[^\\n]*\\|\\s*(?:iex|invoke-expression)\\b|\\b(?:iex|invoke-expression)\\s*[(\\[]","i"),
  system:new RegExp("[a-z]:\\\\(?:windows|program files(?: \\(x86\\))?|programdata)\\\\|%(?:windir|systemroot|programfiles|programdata)%|\\$env:(?:windir|systemroot|programfiles|programdata)\\b|\\breg(?:\\.exe)?\\s+(?:add|delete|import|restore)\\b|\\b(?:set|new|remove)-itemproperty\\b[^\\n]*\\bhk(?:lm|cu)\\b|\\bbcdedit\\b|\\bsc(?:\\.exe)?\\s+(?:delete|stop|config|create)\\b|\\b(?:stop|set|remove)-service\\b|\\b(?:takeown|icacls)\\b|\\bnetsh\\b[^\\n]*\\b(?:firewall|advfirewall)\\b|\\bset-mppreference\\b|\\bschtasks(?:\\.exe)?\\s+/(?:create|delete|change)\\b|\\bset-executionpolicy\\b","i"),
  disk:new RegExp(WB+"(?:format(?:\\.com)?\\s+[a-z]:|(?:diskpart|format-volume|clear-disk|initialize-disk|remove-partition|new-partition|resize-partition)\\b)|\\bvssadmin\\b[^\\n]*\\bdelete\\b|\\bwbadmin\\b[^\\n]*\\bdelete\\b","i"),
};
const IDS=CATEGORIES.map(c=>c.id);
// Which argument of a tool is the text that will be executed.
import {publicName} from "../worker/device-worker.js";
const TEXT_OF={idc_app_launch:"app",idc_run:"command",idc_process_input:"data",idc_adb_shell:"command",idc_shell_exec:"command",idc_batch:"commands"};
const textOf=(op,args)=>{const v=args?.[TEXT_OF[op]];return Array.isArray(v)?v.filter(x=>typeof x==="string").join("\n"):typeof v==="string"?v:null};
export function classify(op,args,rules){
  op=publicName(op);
  const off=new Set(rules?.off||[]),custom=rules?.custom||[],hit=[];
  if(op==="idc_adb_install")return off.has("install")?[]:["install"];
  const text=textOf(op,args);
  if(!text)return hit;
  // A full path must trigger the same command rules as the program name.
  const program=op==="idc_app_launch"?text.split(/[\\/]/).pop().replace(/\.exe$/i,"").toLowerCase():"";
  for(const c of CATEGORIES){const w=WIN[c.id];if(!off.has(c.id)&&(c.re.test(text)||program&&c.re.test(program)||w&&(w.test(text)||program&&w.test(program))))hit.push(c.id)}
  const low=text.toLowerCase();
  if(custom.some(s=>s&&low.includes(s.toLowerCase())))hit.push("custom");
  return hit;
}
export const detailOf=(name,args)=>{
  const op=publicName(name);
  return String(textOf(op,args)??(op==="idc_adb_install"?"adb install "+(args?.apk||""):op)).slice(0,1200);
};
// ---- C325: limits of one machine. They refuse, they do not ask: the owner set them in advance.
// Read-only lets through only reading tools; folders limit the paths of file tools (commands still
// see the whole user account, so read-only is the real fence); deny refuses these kinds of commands.
export const READ_TOOLS=new Set(["idc_system_info","idc_list_processes","idc_list_devices","idc_list_tasks","idc_get_access_status","idc_get_task_result","idc_cancel_task","idc_list_dir","idc_read_file","idc_file_read","idc_file_info","idc_search","idc_doc_read","idc_read_lines","idc_image_read","idc_backup_list","idc_system_health","idc_process_output","idc_window_list","idc_screen_screenshot","idc_adb_devices","idc_adb_screenshot","idc_adb_info","idc_clipboard_get","idc_a11y_tree","idc_agent_list","idc_request_access","idc_request_extension"]);
const PATH_KEYS=["path","from","to","local","apk","project","workdir"];
export function cleanDeviceRules(b){
  if(!b||typeof b!=="object")return null;
  if(typeof b.readonly!=="boolean"||!Array.isArray(b.deny)||!Array.isArray(b.folders))return null;
  if(b.workspace_only!==undefined&&typeof b.workspace_only!=="boolean")return null;
  if(b.files_home!==undefined&&typeof b.files_home!=="boolean")return null;
  const deny=[...new Set(b.deny)];
  if(!deny.every(x=>IDS.includes(x))||b.folders.length>20)return null;
  const folders=b.folders.map(f=>typeof f==="string"?f.trim().replace(/^\.\//,"").replace(/\/+$/,""):null);
  if(folders.some(f=>f===null||!f||f.length>200||f.startsWith("/")||f.split("/").some(x=>x===".."||x==="")||/[\u0000-\u001f]/.test(f)))return null;
  return {readonly:b.readonly,workspace_only:b.workspace_only===true,files_home:b.files_home===true,deny,folders:[...new Set(folders)]};
}
export async function deviceRulesOf(db,owner,device){
  try{
    const r=await db.prepare("SELECT readonly,workspace_only,files_home,deny,folders FROM idc_device_rules WHERE owner=? AND device=?").bind(owner,device).first();
    return {readonly:!!r?.readonly,workspace_only:!!r?.workspace_only,files_home:!!r?.files_home,deny:r?JSON.parse(r.deny):[],folders:r?JSON.parse(r.folders):[]};
  }catch{return {readonly:false,workspace_only:false,files_home:false,deny:[],folders:[]}}
}
export async function saveDeviceRules(db,owner,device,r){
  await db.prepare("INSERT INTO idc_device_rules(owner,device,readonly,workspace_only,files_home,deny,folders,updated) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(owner,device) DO UPDATE SET readonly=excluded.readonly,workspace_only=excluded.workspace_only,files_home=excluded.files_home,deny=excluded.deny,folders=excluded.folders,updated=excluded.updated")
    .bind(owner,device,r.readonly?1:0,r.workspace_only?1:0,r.files_home?1:0,JSON.stringify(r.deny),JSON.stringify(r.folders),Date.now()).run();
}
/** Why the owner's limits refuse this call on this machine, or null. */
export function deviceDenial(op,args,r){
  op=publicName(op);
  if(r.readonly&&!READ_TOOLS.has(op))return "read-only";
  if(r.deny.length){
    const text=textOf(op,args);
    if(op==="idc_adb_install"&&r.deny.includes("install"))return "install";
    if(text)for(const c of CATEGORIES)if(r.deny.includes(c.id)&&(c.re.test(text)||WIN[c.id]?.test(text)))return c.id;
  }
  if(r.folders.length){
    for(const k of PATH_KEYS){
      const v=args?.[k];
      if(typeof v!=="string"||(k==="local"&&!op.startsWith("idc_adb_")))continue;
      if(v==="."||!r.folders.some(f=>v===f||v.startsWith(f+"/")))return "folder";
    }
  }
  return null;
}
export function cleanRules(b){
  if(!b||typeof b!=="object")return null;
  const off=Array.isArray(b.off)?[...new Set(b.off)]:null,custom=Array.isArray(b.custom)?b.custom:null;
  if(!off||!custom||!off.every(x=>IDS.includes(x))||custom.length>40)return null;
  const cu=custom.map(s=>typeof s==="string"?s.replace(/[\u0000-\u001f\u007f]/g,"").trim():null);
  if(cu.some(s=>s===null||s.length<2||s.length>80))return null;
  return {off,custom:[...new Set(cu)]};
}
export async function rulesOf(db,owner){
  const r=await db.prepare("SELECT stopped,off,custom FROM idc_owner_safety WHERE owner=?").bind(owner).first();
  return {stopped:!!r?.stopped,off:r?JSON.parse(r.off):[],custom:r?JSON.parse(r.custom):[]};
}
export async function saveRules(db,owner,patch){
  const cur=await rulesOf(db,owner),n={...cur,...patch};
  await db.prepare("INSERT INTO idc_owner_safety(owner,stopped,off,custom,updated) VALUES(?,?,?,?,?) ON CONFLICT(owner) DO UPDATE SET stopped=excluded.stopped,off=excluded.off,custom=excluded.custom,updated=excluded.updated")
    .bind(owner,n.stopped?1:0,JSON.stringify(n.off),JSON.stringify(n.custom),Date.now()).run();
  return n;
}
