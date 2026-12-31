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
// C421: work handed to another program that then acts on its own, and commands whose text does not show what they do.
CATEGORIES.push(
  {id:"build",ru:"Сборка Android запускает код проекта",re:/(?!)/},
  {id:"script",ru:"Запись скрипта с опасными командами",re:/(?!)/},
  {id:"agent",ru:"Запуск другого ИИ с правом изменять",re:/(?!)/},
  {id:"hidden",ru:"Команда, скрытая от чтения",re:/\b(?:base64|xxd|openssl)\b[^\n]*\|\s*(?:\S*\/)?(?:env\s+)?(?:ba|z|da|k)?sh\b|\$'[^']*\\(?:x[0-9a-f]{2}|[0-7]{3}|u[0-9a-f]{4})|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-e(?:c|nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{8,}|\bfrombase64string\b/i});
const IDS=CATEGORIES.map(c=>c.id);
// The same command written with a full path, quotes or backslashes inside its name is still that command.
const plain=text=>text.replace(/\\\n/g," ").replace(/(^|[\s;&|(`{])(?:[\w.~-]*\/)+(?=[A-Za-z][\w.-]*(?:\s|$|;))/g,"$1");
const unquoted=text=>plain(text.replace(/\\([A-Za-z])/g,"$1").replace(/(["'])([\w.\/-]*)\1/g,"$2"));
const CODE=[
  ["delete",/\b(?:rmtree|unlinkSync|rmSync|rmdirSync|os\.(?:remove|unlink|rmdir|removedirs)|FileUtils\.rm\w*|File\.delete|shutil\.rmtree|\.unlink\(|Directory\]?::Delete|File\]::Delete)/i],
  ["delete",/\b(?:x?args|exec|execdir|env|nohup|setsid|time|nice|busybox|command|builtin|eval)\s+(?:-\S+\s+)*(?:rm|rmdir|unlink|shred)\b/],
  ["install",/\b(?:apt|apt-get|dnf|yum|zypper|apk|pip3?|npm|cargo|go|gem|pipx|uv)\s+(?:-\S+\s+)+(?:install|remove|purge|uninstall)\b|\b(?:cargo|go|gem|pipx)\s+(?:install|uninstall)\b|\b(?:curl|wget)\b[^\n]*(?:&&|;)\s*(?:ba|z)?sh\s/],
  ["git",/\bgit\s+(?:-\S+\s+\S+\s+)+(?:push\b[^\n;&|]*(?:\s-f\b|\s--force|\s--delete\b)|reset\s+--hard\b|clean\b)/],
  ["power",/(?:^|[\s;&|])init\s+[06]\b|\bkill\s+-(?:9|KILL|SEGV)\s+1\b/],
  ["system",/>>?\s*\/(?:etc|usr|boot|bin|sbin|lib|lib64|opt|var|sys|proc|root)\//],
  // Things that start by themselves later, after the access is closed.
  ["system",/\bcrontab\s+(?!-l\b)\S|(?:^|[\s;&|])at\s+(?:now|\d|-)|\bsystemd-run\b|\bsystemctl\s+(?:--user\s+)?(?:enable|link)\b|\.config\/(?:autostart|systemd\/user)\b|authorized_keys\b|>>?\s*(?:~|\$HOME|\/home\/[^\/\s]+)\/\.(?:bashrc|profile|bash_profile|zshrc)\b/],
];
/** Every kind of dangerous action a call contains. */
function kinds(op,args){
  if(op==="idc_adb_install")return new Set(["install"]);
  const hit=new Set();
  if(op==="idc_agent_start"&&(args?.mode==="edit"||args?.resume===true))hit.add("agent");
  if(op==="idc_android_build")hit.add("build");
  const script=written(op,args);
  if(typeof script==="string"&&(/\.(?:sh|bash|zsh|fish|ksh|bat|cmd|ps1|psm1|py|pl|rb|js|mjs|cjs|ts|vbs|php|lua|groovy|kts)$/i.test(args.path)||script.startsWith("#!"))&&
    [...kinds("idc_run",{command:script})].some(id=>["delete","sudo","power","disk","system","hidden"].includes(id)))hit.add("script");
  const text=textOf(op,args);
  if(!text)return hit;
  const program=op==="idc_app_launch"?text.split(/[\\/]/).pop().replace(/\.exe$/i,"").toLowerCase():"";
  const forms=[text,plain(text),unquoted(text),program].filter(Boolean);
  for(const c of CATEGORIES)if(forms.some(f=>c.re.test(f)||WIN[c.id]?.test(f)))hit.add(c.id);
  for(const [id,re] of CODE)if(forms.some(f=>re.test(f)))hit.add(id);
  return hit;
}
// Which argument of a tool is the text that will be executed.
import {publicName} from "../worker/device-worker.js";
const written=(op,a)=>a?.[({idc_write_file:"content",idc_edit_file:"new_string",idc_edit_lines:"new_text"})[op]];
const TEXT_OF={idc_app_launch:"app",idc_run:"command",idc_process_input:"data",idc_adb_shell:"command",idc_shell_exec:"command",idc_batch:"commands",idc_agent_start:"prompt",idc_screen_input:"text",idc_adb_input:"text"};
const textOf=(op,args)=>{
  if(op==="idc_screen_batch"){const list=Array.isArray(args?.actions)?args.actions:Array.isArray(args?.steps)?args.steps:[];return list.map(x=>x?.text).filter(x=>typeof x==="string").join("\n")||null}
  const v=args?.[TEXT_OF[op]];return Array.isArray(v)?v.filter(x=>typeof x==="string").join("\n"):typeof v==="string"?v:null};
export function classify(op,args,rules){
  op=publicName(op);
  const off=new Set(rules?.off||["script"]),custom=rules?.custom||[];
  const hit=[...kinds(op,args)].filter(id=>!off.has(id));
  const low=(textOf(op,args)||"").toLowerCase();
  if(low&&custom.some(s=>s&&low.includes(s.toLowerCase())))hit.push("custom");
  return hit;
}
export const DETAIL_MAX=40000;
/** The whole text the owner decides about; never shortened. */
export const detailOf=(name,args)=>{
  const op=publicName(name);
  if(written(op,args))return args.path+"\n"+written(op,args);
  if(op==="idc_android_build")return "Android build runs code of the project\n"+JSON.stringify(args);
  return String(textOf(op,args)??(op==="idc_adb_install"?"adb install "+(args?.apk||""):op));
};
/** How it will run, for the owner: part of what is confirmed. */
export const modeOf=(name,args)=>args?.background===true?"background":Number.isInteger(args?.wait_seconds)?"wait "+args.wait_seconds+" s":publicName(name)==="idc_agent_start"?String(args?.agent||"").slice(0,20)+" "+String(args?.mode||"read").slice(0,10):"";
// ---- C325: limits of one machine. They refuse, they do not ask: the owner set them in advance.
// Read-only lets through only reading tools; folders limit the paths of file tools (commands still
// see the whole user account, so read-only is the real fence); deny refuses these kinds of commands.
export const READ_TOOLS=new Set(["idc_system_info","idc_list_processes","idc_list_devices","idc_list_tasks","idc_get_access_status","idc_get_task_result","idc_cancel_task","idc_list_dir","idc_read_file","idc_file_read","idc_file_info","idc_search","idc_doc_read","idc_read_lines","idc_image_read","idc_backup_list","idc_system_health","idc_process_output","idc_window_list","idc_screen_screenshot","idc_adb_devices","idc_adb_screenshot","idc_adb_info","idc_clipboard_get","idc_a11y_tree","idc_agent_list","idc_request_access","idc_request_extension"]);
const PATH_KEYS=["path","from","to","local","apk","project","workdir"];
export function cleanDeviceRules(b){
  if(!b||typeof b!=="object")return null;
  if(typeof b.readonly!=="boolean"||!Array.isArray(b.deny)||!Array.isArray(b.folders))return null;
  if(b.workspace_only!==undefined&&typeof b.workspace_only!=="boolean")return null;
  if(b.readonly_screen!==undefined&&typeof b.readonly_screen!=="boolean")return null;
  if(b.files_home!==undefined&&typeof b.files_home!=="boolean")return null;
  const deny=[...new Set(b.deny)];
  if(!deny.every(x=>IDS.includes(x))||b.folders.length>20)return null;
  const folders=b.folders.map(f=>typeof f==="string"?f.trim().replace(/^\.\//,"").replace(/\/+$/,""):null);
  if(folders.some(f=>f===null||!f||f.length>200||f.startsWith("/")||f.split("/").some(x=>x===".."||x==="")||/[\u0000-\u001f]/.test(f)))return null;
  return {...(b.readonly_screen?{readonly_screen:true}:{}),readonly:b.readonly,workspace_only:b.workspace_only===true,files_home:b.files_home===true,deny,folders:[...new Set(folders)]};
}
export async function deviceRulesOf(db,owner,device){
  try{
    // owner null: asked on behalf of the device itself (only its own owner can change its rules).
    const r=owner===null?await db.prepare("SELECT * FROM idc_device_rules WHERE device=? ORDER BY updated DESC LIMIT 1").bind(device).first()
      :await db.prepare("SELECT * FROM idc_device_rules WHERE owner=? AND device=?").bind(owner,device).first();
    return {readonly_screen:!!r?.readonly_screen,readonly:!!r?.readonly,workspace_only:!!r?.workspace_only,files_home:!!r?.files_home,deny:r?JSON.parse(r.deny):[],folders:r?JSON.parse(r.folders):[]};
  }catch{return {unavailable:true,readonly_screen:false,readonly:true,workspace_only:true,files_home:false,deny:[],folders:[]}}
}
export async function saveDeviceRules(db,owner,device,r){
  await db.prepare("INSERT INTO idc_device_rules(owner,device,readonly_screen,readonly,workspace_only,files_home,deny,folders,updated) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(owner,device) DO UPDATE SET readonly_screen=excluded.readonly_screen,readonly=excluded.readonly,workspace_only=excluded.workspace_only,files_home=excluded.files_home,deny=excluded.deny,folders=excluded.folders,updated=excluded.updated")
    .bind(owner,device,r.readonly_screen?1:0,r.readonly?1:0,r.workspace_only?1:0,r.files_home?1:0,JSON.stringify(r.deny),JSON.stringify(r.folders),Date.now()).run();
}
/** Why the owner's limits refuse this call on this machine, or null. */
export function deviceDenial(op,args,r){
  op=publicName(op);
  // C421: limits that cannot be read are not "no limits".
  if(r.unavailable&&!READ_TOOLS.has(op))return "unavailable";
  if(r.readonly&&!r.readonly_screen&&(op.startsWith("idc_adb_")||["idc_window_list","idc_screen_screenshot","idc_clipboard_get","idc_a11y_tree","idc_process_output"].includes(op)))return "read-only";
  if(r.readonly&&!READ_TOOLS.has(op))return "read-only";
  if(r.deny.length)for(const id of kinds(op,args))if(r.deny.includes(id))return id;
  // A backup knows its path only on the computer, so with a list of folders it is not restored.
  if(r.folders.length&&op==="idc_restore")return "folder";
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
  return {stopped:!!r?.stopped,off:r?JSON.parse(r.off):["script"],custom:r?JSON.parse(r.custom):[]};
}
export async function saveRules(db,owner,patch){
  const cur=await rulesOf(db,owner),n={...cur,...patch};
  await db.prepare(`INSERT INTO idc_owner_safety(owner,stopped,off,custom,updated) VALUES(?,?,?,?,?) ON CONFLICT(owner) DO UPDATE SET ${patch.stopped===undefined?"off=excluded.off,custom=excluded.custom":"stopped=excluded.stopped"},updated=max(idc_owner_safety.updated+1,excluded.updated)`)
    .bind(owner,n.stopped?1:0,JSON.stringify(n.off),JSON.stringify(n.custom),Date.now()).run();
  return n;
}
