import {maskJournal} from "../server/journal-words.js";
import {seal,unseal,sealLegacy} from "../server/data.js";
// Independent scoped transport candidate. No admin route or real operation.
import {TTL_MS} from "./queue.js";
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH=/^[0-9a-f]{64}$/;
const OPS=new Set(["rdc_list_devices","rdc_read_test_marker"]);
const LINUX_OPS=new Set(["rdc_system_info","rdc_list_processes","rdc_list_dir","rdc_read_file","rdc_run","rdc_process_output","rdc_process_input","rdc_kill","rdc_file_read","rdc_file_info","rdc_write_file","rdc_edit_file","rdc_move","rdc_search","rdc_doc_read","rdc_adb_devices","rdc_adb_shell","rdc_adb_push","rdc_adb_pull","rdc_adb_install","rdc_adb_connect","rdc_adb_pair","rdc_adb_screenshot","rdc_adb_input","rdc_adb_logcat","rdc_adb_awake","rdc_adb_launch","rdc_android_build","rdc_screen_screenshot","rdc_screen_input","rdc_screen_batch","rdc_app_launch","rdc_system_health","rdc_agent_list","rdc_agent_start","rdc_window_list","rdc_window_activate","rdc_clipboard_get","rdc_clipboard_set","rdc_a11y_tree","rdc_a11y_act","rdc_read_lines","rdc_edit_lines","rdc_batch","rdc_shell_exec","rdc_backup_list","rdc_restore","rdc_image_read","rdc_adb_info","rdc_adb_app_stop","rdc_adb_record"]);
export const ADB_OPS=["rdc_adb_devices","rdc_adb_shell","rdc_adb_push","rdc_adb_pull","rdc_adb_install","rdc_adb_connect","rdc_adb_pair","rdc_adb_screenshot","rdc_adb_input","rdc_adb_logcat","rdc_adb_awake","rdc_adb_launch","rdc_adb_info","rdc_adb_app_stop","rdc_adb_record"];
// C414: what an access to the phone alone allows. No push, pull or recording (they touch files of the computer) and no input
// into sessions; output and kill are there for the phone's own background commands.
export const PHONE_OPS=[...ADB_OPS.filter(o=>!["rdc_adb_push","rdc_adb_pull","rdc_adb_record"].includes(o)),"rdc_process_output","rdc_kill"];
export const ANDROID_KEYS=["HOME","BACK","APP_SWITCH","ENTER","DEL","TAB","ESCAPE","MENU","POWER","WAKEUP","SLEEP","VOLUME_UP","VOLUME_DOWN","DPAD_UP","DPAD_DOWN","DPAD_LEFT","DPAD_RIGHT","DPAD_CENTER","PAGE_UP","PAGE_DOWN","MOVE_HOME","MOVE_END"];
export const BUILD_TASKS=["assembleDebug","testDebugUnitTest","lintDebug","clean"];
const coord=v=>Number.isInteger(v)&&v>=0&&v<=4096;
const PACKAGE=/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/;
export const BLOB_CHUNK=49152, BLOB_MAX=64;
// Results up to 32 KB of text per call (C324): commands, process pages, file pages, written files.
export const TEXT_MAX=131072;
// C376: commands and stdin text up to 16 KB (scripts, heredocs); was 1 KB.
export const CMD_MAX=16384;
// C325: "workspace-read" is the read-only access (up to 30 days): files of the workspace and health, no commands, no writes, no screen.
export const READONLY_OPS=["rdc_file_read","rdc_file_info","rdc_search","rdc_doc_read","rdc_read_lines","rdc_image_read","rdc_backup_list","rdc_system_health"];
export const READONLY_MAX_MS=30*86400000;
export const IMAGE_OPS=["rdc_adb_screenshot","rdc_screen_screenshot","rdc_screen_batch","rdc_image_read"];
export const ADB_INFO=["battery","notifications","packages","display","storage","clipboard"];
// Wireless debugging only on the private home network (no scanning of public addresses).
export const lanAddress=v=>typeof v==="string"&&/^(10\.\d{1,3}|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}:\d{1,5}$/.test(v)&&v.split(":")[0].split(".").every(n=>Number(n)<=255)&&Number(v.split(":")[1])>=1&&Number(v.split(":")[1])<=65535;
const SERIAL=/^[A-Za-z0-9._:-]{1,64}$/;
const androidPath=v=>typeof v==="string"&&v.startsWith("/")&&plainText(v,512)&&!v.includes("\n")&&!v.includes("\t")&&!v.split("/").includes("..");
// Phone operations: composed on the device into `adb -s <serial> ...`; serial/paths strictly shaped.
export function adbArgs(op,args){
  if(args===null||typeof args!=="object"||Array.isArray(args))return null;
  const k=Object.keys(args).sort().join(",");
  if(op==="rdc_adb_devices")return k===""?{}:null;
  if(op==="rdc_adb_connect")return k===""?{}:k==="address"&&lanAddress(args.address)?{address:args.address}:null;
  if(op==="rdc_adb_pair")return k==="address,code"&&lanAddress(args.address)&&typeof args.code==="string"&&/^\d{6}$/.test(args.code)?{address:args.address,code:args.code}:null;
  if(typeof args.serial!=="string"||!SERIAL.test(args.serial))return null;
  if(op==="rdc_adb_screenshot")return k==="serial"?{serial:args.serial}:null;
  if(op==="rdc_adb_input"){
    // Coordinates are in screenshot-image pixels; the device rescales to the real display.
    const a=args.action;
    if(a==="tap")return k==="action,serial,x,y"&&coord(args.x)&&coord(args.y)?{serial:args.serial,action:a,x:args.x,y:args.y}:null;
    if(a==="swipe")return k==="action,duration_ms,serial,x,x2,y,y2"&&[args.x,args.y,args.x2,args.y2].every(coord)&&Number.isInteger(args.duration_ms)&&args.duration_ms>=50&&args.duration_ms<=5000?{serial:args.serial,action:a,x:args.x,y:args.y,x2:args.x2,y2:args.y2,duration_ms:args.duration_ms}:null;
    if(a==="text")return k==="action,serial,text"&&typeof args.text==="string"&&/^[\x20-\x7e]{1,200}$/.test(args.text)?{serial:args.serial,action:a,text:args.text}:null;
    if(a==="key")return k==="action,key,serial"&&ANDROID_KEYS.includes(args.key)?{serial:args.serial,action:a,key:args.key}:null;
    return null;
  }
  if(op==="rdc_adb_awake")return k==="on,serial"&&typeof args.on==="boolean"?{serial:args.serial,on:args.on}:null;
  if(op==="rdc_adb_launch")return k==="package,serial"&&typeof args.package==="string"&&args.package.length<=128&&PACKAGE.test(args.package)?{serial:args.serial,package:args.package}:null;
  if(op==="rdc_adb_logcat"){
    if(!["serial","level,serial","package,serial","level,package,serial"].includes(k))return null;
    if(args.level!==undefined&&!["V","D","I","W","E"].includes(args.level))return null;
    if(args.package!==undefined&&(typeof args.package!=="string"||args.package.length>128||!PACKAGE.test(args.package)))return null;
    return {serial:args.serial,...(args.level?{level:args.level}:{}),...(args.package?{package:args.package}:{})};
  }
  if(op==="rdc_adb_shell")return (k==="command,serial"||(k==="background,command,serial"&&args.background===true))&&typeof args.command==="string"&&args.command.trim()&&plainText(args.command,CMD_MAX)?{serial:args.serial,command:args.command,...(args.background?{background:true}:{})}:null;
  if(op==="rdc_adb_push")return k==="local,remote,serial"&&relPath(args.local)&&androidPath(args.remote)?{serial:args.serial,local:args.local,remote:args.remote}:null;
  if(op==="rdc_adb_pull")return k==="local,remote,serial"&&relPath(args.local)&&androidPath(args.remote)?{serial:args.serial,remote:args.remote,local:args.local}:null;
  if(op==="rdc_adb_info")return k==="kind,serial"&&ADB_INFO.includes(args.kind)?{serial:args.serial,kind:args.kind}:null;
  if(op==="rdc_adb_app_stop")return k==="package,serial"&&typeof args.package==="string"&&args.package.length<=128&&PACKAGE.test(args.package)?{serial:args.serial,package:args.package}:null;
  if(op==="rdc_adb_record")return k==="local,seconds,serial"&&relPath(args.local)&&args.local.endsWith(".mp4")&&Number.isInteger(args.seconds)&&args.seconds>=1&&args.seconds<=180?{serial:args.serial,seconds:args.seconds,local:args.local}:null;
  if(op==="rdc_adb_install")return k==="apk,serial"&&relPath(args.apk)&&args.apk.endsWith(".apk")?{serial:args.serial,apk:args.apk}:null;
  return null;
}
export const SESSION_OPS=["rdc_process_output","rdc_process_input","rdc_kill","rdc_file_read","rdc_file_info","rdc_write_file","rdc_edit_file","rdc_move","rdc_search","rdc_doc_read","rdc_android_build","rdc_screen_screenshot","rdc_screen_input","rdc_screen_batch","rdc_app_launch","rdc_system_health","rdc_agent_list","rdc_agent_start","rdc_window_list","rdc_window_activate","rdc_clipboard_get","rdc_clipboard_set","rdc_a11y_tree","rdc_a11y_act","rdc_read_lines","rdc_edit_lines","rdc_batch","rdc_shell_exec","rdc_backup_list","rdc_restore","rdc_image_read"];
const A11Y_APP=/^[\p{L}\p{N} ._+-]{1,64}$/u;
export const SCREEN_KEYS=/^((ctrl|shift|alt|super)\+){0,3}([a-z0-9]|esc|enter|backspace|tab|space|delete|up|down|left|right|home|end|pageup|pagedown|insert|print|f([1-9]|1[0-2])|ctrl|shift|alt|super)$/;
// Workspace-relative path; the Rust Guard still decides symlinks, mounts and special files.
// C340 (audit): no backslash and no colon — the Windows service refuses them, and a job the device refuses stalls the queue.
export const relPath=v=>typeof v==="string"&&v.length>0&&plainText(v,512)&&!v.includes("\n")&&!v.includes("\t")&&!v.startsWith("/")&&!v.includes("\\")&&!v.includes(":")&&v.split("/").every(x=>x!==""&&x!=="."&&x!=="..");
const SESSION_ID=/^s-[0-9a-f]{32}$/;
const plainText=(v,max)=>typeof v==="string"&&new TextEncoder().encode(v).length<=max&&![...v].some(c=>c!=="\n"&&c!=="\t"&&/[\p{Cc}\p{Cf}\p{Cs}]/u.test(c));
export const WORKSPACE_FILES=["README.md","MCP_TOOLS.md","canonical.md","chronology.md"];
export function fileArgs(args){
  return args!==null&&typeof args==="object"&&!Array.isArray(args)&&Object.keys(args).length===2&&WORKSPACE_FILES.includes(args.path)&&Number.isSafeInteger(args.offset_bytes)&&args.offset_bytes>=0&&args.offset_bytes<=2147483647
    ?{path:args.path,offset_bytes:args.offset_bytes}:null;
}
export function runArgs(args){
  // background:true is only ever accepted under terminal-session (enforced in SQL).
  const keys=args!==null&&typeof args==="object"&&!Array.isArray(args)?Object.keys(args):[];
  if(!keys.length||!keys.every(x=>["command","background","wait_seconds"].includes(x))||typeof args.command!=="string"||!args.command.trim()||!plainText(args.command,CMD_MAX))return null;
  if(args.background!==undefined&&args.background!==true)return null;
  // wait_seconds: wait up to that long; a command still running then continues as a background session.
  if(args.wait_seconds!==undefined&&(!Number.isInteger(args.wait_seconds)||args.wait_seconds<1||args.wait_seconds>50||args.background===true))return null;
  return {command:args.command,...(args.background===true?{background:true}:{}),...(args.wait_seconds!==undefined?{wait_seconds:args.wait_seconds}:{})};
}
export function sessionArgs(op,args){
  if(args===null||typeof args!=="object"||Array.isArray(args))return null;
  // AI clients often fill every schema field; empty optional a11y fields mean "not given".
  if(op==="rdc_a11y_tree"||op==="rdc_a11y_act")args=Object.fromEntries(Object.entries(args).filter(([x,v])=>!(v===null||(v===""&&(x==="app"&&op==="rdc_a11y_tree"||x==="name"||(x==="text"&&args.action!=="set_text"))))));
  const k=Object.keys(args).sort().join(",");
  if(op==="rdc_file_read")return k==="offset_bytes,path"&&relPath(args.path)&&Number.isSafeInteger(args.offset_bytes)&&args.offset_bytes>=0?{path:args.path,offset_bytes:args.offset_bytes}:null;
  if(op==="rdc_file_info")return k==="path"&&relPath(args.path)?{path:args.path}:null;
  if(op==="rdc_write_file")return (k==="content,create_dirs,path"||(k==="append,content,create_dirs,path"&&typeof args.append==="boolean"))&&relPath(args.path)&&typeof args.create_dirs==="boolean"&&typeof args.content==="string"&&new TextEncoder().encode(args.content).length<=TEXT_MAX?{path:args.path,content:args.content,create_dirs:args.create_dirs,...(args.append===true?{append:true}:{})}:null;
  if(op==="rdc_edit_file")return k==="expected_replacements,new_string,old_string,path"&&relPath(args.path)&&typeof args.old_string==="string"&&args.old_string.length>0&&typeof args.new_string==="string"&&new TextEncoder().encode(args.old_string+args.new_string).length<=TEXT_MAX&&Number.isSafeInteger(args.expected_replacements)&&args.expected_replacements>=1&&args.expected_replacements<=1000?{path:args.path,old_string:args.old_string,new_string:args.new_string,expected_replacements:args.expected_replacements}:null;
  if(op==="rdc_search")return k==="max_results,mode,path,pattern"&&(args.path==="."||relPath(args.path))&&typeof args.pattern==="string"&&args.pattern.length>0&&args.pattern.length<=200&&!/[\u0000-\u001f]/.test(args.pattern)&&["content","filename"].includes(args.mode)&&Number.isSafeInteger(args.max_results)&&args.max_results>=1&&args.max_results<=200?{path:args.path,pattern:args.pattern,mode:args.mode,max_results:args.max_results}:null;
  if(op==="rdc_read_lines"){
    // A slice of a text file by lines: from start_line, or the last tail lines; grep keeps only lines containing the text.
    if(!k.split(",").every(x=>["path","start_line","count","tail","grep"].includes(x))||!relPath(args.path))return null;
    const n=(v,max)=>v===undefined||(Number.isInteger(v)&&v>=1&&v<=max);
    if(!n(args.start_line,100000000)||!n(args.count,2000)||!n(args.tail,2000)||(args.tail!==undefined&&args.start_line!==undefined))return null;
    if(args.grep!==undefined&&!(typeof args.grep==="string"&&args.grep.length>0&&plainText(args.grep,200)&&!args.grep.includes("\n")))return null;
    return Object.fromEntries(["path","start_line","count","tail","grep"].filter(x=>args[x]!==undefined).map(x=>[x,args[x]]));
  }
  if(op==="rdc_edit_lines"){
    // Replace lines start_line..end_line (inclusive) with new_text; end_line=start_line-1 inserts before start_line.
    if(!["end_line,new_text,path,start_line","end_line,expected_sha256,new_text,path,start_line"].includes(k)||!relPath(args.path))return null;
    if(!Number.isInteger(args.start_line)||args.start_line<1||args.start_line>100000000||!Number.isInteger(args.end_line)||args.end_line<args.start_line-1||args.end_line>100000000)return null;
    if(typeof args.new_text!=="string"||new TextEncoder().encode(args.new_text).length>TEXT_MAX||[...args.new_text].some(c=>c!=="\n"&&c!=="\t"&&c!=="\r"&&/[\p{Cc}\p{Cs}]/u.test(c)))return null;
    if(args.expected_sha256!==undefined&&!(typeof args.expected_sha256==="string"&&HASH.test(args.expected_sha256)))return null;
    return {path:args.path,start_line:args.start_line,end_line:args.end_line,new_text:args.new_text,...(args.expected_sha256?{expected_sha256:args.expected_sha256}:{})};
  }
  if(op==="rdc_batch"){
    // Up to 10 commands in order, each like idc_run; approved by the digest of the whole list.
    if(!["commands","commands,stop_on_error"].includes(k)||!Array.isArray(args.commands)||args.commands.length<1||args.commands.length>10)return null;
    if(!args.commands.every(c=>typeof c==="string"&&c.trim()&&plainText(c,CMD_MAX)))return null;
    if(args.stop_on_error!==undefined&&typeof args.stop_on_error!=="boolean")return null;
    return {commands:args.commands,stop_on_error:args.stop_on_error!==false};
  }
  if(op==="rdc_backup_list")return k===""?{}:k==="path"&&relPath(args.path)?{path:args.path}:null;
  if(op==="rdc_restore")return k==="backup_id"&&typeof args.backup_id==="string"&&/^b-[0-9]{13}-[0-9a-f]{8}$/.test(args.backup_id)?{backup_id:args.backup_id}:null;
  if(op==="rdc_image_read")return (k==="path"||(k==="page,path"&&Number.isInteger(args.page)&&args.page>=1&&args.page<=9999))&&relPath(args.path)&&/\.(png|jpe?g|webp|gif|bmp|pdf)$/i.test(args.path)?{path:args.path,...(args.page?{page:args.page}:{})}:null;
  if(op==="rdc_doc_read")return k==="offset_chars,path"&&relPath(args.path)&&Number.isSafeInteger(args.offset_chars)&&args.offset_chars>=0?{path:args.path,offset_chars:args.offset_chars}:null;
  if(op==="rdc_screen_screenshot"||op==="rdc_system_health"||op==="rdc_agent_list"||op==="rdc_window_list"||op==="rdc_clipboard_get")return k===""?{}:null;
  if(op==="rdc_window_activate")return k==="window_id"&&typeof args.window_id==="string"&&/^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$/.test(args.window_id)?{window_id:args.window_id}:null;
  if(op==="rdc_a11y_tree")return k===""?{}:k==="app"&&A11Y_APP.test(args.app)?{app:args.app}:null;
  if(op==="rdc_a11y_act"){
    if(!k.split(",").every(x=>["action","app","name","path","text"].includes(x))||!A11Y_APP.test(args.app)||typeof args.path!=="string"||!/^\d{1,3}(\/\d{1,3}){0,40}$/.test(args.path)||!["press","focus","set_text"].includes(args.action))return null;
    if(args.name!==undefined&&!(typeof args.name==="string"&&plainText(args.name,200)))return null;
    if((args.action==="set_text")!==(typeof args.text==="string")||(args.text!==undefined&&!plainText(args.text,1000)))return null;
    return Object.fromEntries(["app","path","action","name","text"].filter(x=>args[x]!==undefined).map(x=>[x,args[x]]));
  }
  if(op==="rdc_clipboard_set")return k==="text"&&typeof args.text==="string"&&plainText(args.text,1000)?{text:args.text}:null;
  if(op==="rdc_agent_start"){
    // AI coding agent under its own login and approval policy; no unrestricted mode exists.
    if(![..."agent,prompt".split(",")].every(x=>k.split(",").includes(x))||!k.split(",").every(x=>["agent","prompt","mode","resume","workdir"].includes(x)))return null;
    if(!["codex","claude","mcode"].includes(args.agent)||typeof args.prompt!=="string"||!args.prompt.trim()||!plainText(args.prompt,8000))return null;
    if(args.agent==="mcode"&&(args.mode!=="edit"||args.resume))return null;
    if(args.mode!==undefined&&!["read","edit"].includes(args.mode))return null;
    if(args.resume!==undefined&&typeof args.resume!=="boolean")return null;
    if(args.workdir!==undefined&&!relPath(args.workdir))return null;
    return {agent:args.agent,prompt:args.prompt,mode:args.mode||"read",...(args.resume?{resume:true}:{}),...(args.workdir?{workdir:args.workdir}:{})};
  }
  if(op==="rdc_app_launch")return k==="app"&&typeof args.app==="string"&&args.app.trim()!==""&&args.app.length<=512&&!/[\x00-\x1f\x7f]/.test(args.app)?{app:args.app}:null;
  if(op==="rdc_screen_batch"){
    if(k!=="actions,screenshot"||typeof args.screenshot!=="boolean"||!Array.isArray(args.actions)||args.actions.length<1||args.actions.length>20)return null;
    const actions=args.actions.map(a=>a?.action==="wait"
      ? Object.keys(a).sort().join(",")==="action,ms"&&Number.isInteger(a.ms)&&a.ms>=0&&a.ms<=2000?{action:"wait",ms:a.ms}:null
      : sessionArgs("rdc_screen_input",a));
    return actions.every(Boolean)?{actions,screenshot:args.screenshot}:null;
  }
  if(op==="rdc_screen_input"){
    // Coordinates in pixels of the latest idc_screen_screenshot image; the device rescales.
    const a=args.action,c=v=>Number.isInteger(v)&&v>=0&&v<=8192;
    if(["move","click","double_click","right_click"].includes(a))return k==="action,x,y"&&c(args.x)&&c(args.y)?{action:a,x:args.x,y:args.y}:null;
    if(a==="scroll")return k==="action,amount,x,y"&&c(args.x)&&c(args.y)&&Number.isInteger(args.amount)&&args.amount!==0&&Math.abs(args.amount)<=20?{action:a,x:args.x,y:args.y,amount:args.amount}:null;
    if(a==="drag")return k==="action,x,x2,y,y2"&&[args.x,args.y,args.x2,args.y2].every(c)?{action:a,x:args.x,y:args.y,x2:args.x2,y2:args.y2}:null;
    if(a==="keys")return k==="action,keys"&&typeof args.keys==="string"&&SCREEN_KEYS.test(args.keys)?{action:a,keys:args.keys}:null;
    if(a==="text")return k==="action,text"&&typeof args.text==="string"&&args.text.length>0&&plainText(args.text,1000)?{action:a,text:args.text}:null;
    return null;
  }
  if(op==="rdc_android_build")return k==="project,task"&&relPath(args.project)&&BUILD_TASKS.includes(args.task)?{project:args.project,task:args.task}:null;
  if(op==="rdc_move")return k==="from,overwrite,to"&&relPath(args.from)&&relPath(args.to)&&typeof args.overwrite==="boolean"?{from:args.from,to:args.to,overwrite:args.overwrite}:null;
  if(typeof args.session_id!=="string"||!SESSION_ID.test(args.session_id))return null;
  if(op==="rdc_process_output")return k==="offset_bytes,session_id,stream"&&["stdout","stderr"].includes(args.stream)&&Number.isSafeInteger(args.offset_bytes)&&args.offset_bytes>=0?{session_id:args.session_id,stream:args.stream,offset_bytes:args.offset_bytes}:null;
  if(op==="rdc_shell_exec")return k==="command,session_id,wait_seconds"&&typeof args.command==="string"&&args.command.trim()&&plainText(args.command,CMD_MAX)&&!args.command.includes("\n")&&Number.isInteger(args.wait_seconds)&&args.wait_seconds>=1&&args.wait_seconds<=50?{session_id:args.session_id,command:args.command,wait_seconds:args.wait_seconds}:null;
  if(op==="rdc_process_input")return k==="add_newline,data,session_id"&&typeof args.add_newline==="boolean"&&plainText(args.data,CMD_MAX)?{session_id:args.session_id,data:args.data,add_newline:args.add_newline}:null;
  if(op==="rdc_kill")return k==="session_id"?{session_id:args.session_id}:null;
  return null;
}
// Approval digest of a batch: the device checks it against the list it runs.
export async function batchHash(commands){
  const bytes=await crypto.subtle.digest("SHA-256",new TextEncoder().encode("kassentra-batch-v1:"+JSON.stringify(commands)));
  return Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,"0")).join("");
}
export async function commandHash(command){
  if(!runArgs({command}))throw Error("terminal command denied");
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(command))),x=>x.toString(16).padStart(2,"0")).join("");
}
const LEASE=8000, RETAIN=300000, LIVE=8, CAP=512, JOURNAL_DAYS=7, JOURNAL_CAP=2000;
const HOUSEKEEP_MS=600000, HOUSEKEPT=new WeakMap();
// Short, human summary of a queued action for the owner's journal.
// Whitelist only: action kind plus safe fields (file path, app name, size/count, mode).
// Never include command arguments, stdin/data, typed text, file content, search pattern,
// prompts, pairing codes, passwords or keys.
export function journalSummary(op,args){
  const a=args&&typeof args==="object"&&!Array.isArray(args)?args:{};
  const str=v=>typeof v==="string"?v:"";
  const text=v=>maskJournal(str(v)).slice(0,120);
  const len=v=>str(v).length;
  const num=v=>Number.isSafeInteger(v)?String(v):"";
  const program=()=>{
    const first=str(a.command).trim().split(/\s+/)[0]||"";
    return /^[A-Za-z0-9._+-]{1,64}$/.test(first)?first:"{program}";
  };
  const parts=[];
  const add=(...x)=>parts.push(...x.filter(Boolean));
  switch(op){
    case "rdc_system_info":add("{system_info}");break;
    case "rdc_list_processes":add("{process_list}");break;
    case "rdc_list_dir":add("{dir_list}");break;
    case "rdc_read_file":
      add("{file_read} "+text(a.path));
      if(num(a.offset_bytes))add("{offset} "+num(a.offset_bytes));
      break;
    case "rdc_run":
      add("{command} "+program(),len(a.command)+" {chars}");
      if(a.background===true)add("{background}");
      if(num(a.wait_seconds))add("{wait} "+num(a.wait_seconds)+" {seconds}");
      break;
    case "rdc_process_output":
      add("{process_output}");
      if(["stdout","stderr"].includes(a.stream))add("{stream} "+a.stream);
      if(num(a.offset_bytes))add("{offset} "+num(a.offset_bytes));
      break;
    case "rdc_process_input":
      add("{process_input}",len(a.data)+" {chars}");
      if(a.add_newline===true)add("{newline}");
      break;
    case "rdc_kill":add("{kill}");break;
    case "rdc_file_read":
      add("{file_read} "+text(a.path));
      if(num(a.offset_bytes))add("{offset} "+num(a.offset_bytes));
      break;
    case "rdc_file_info":add("{file_info} "+text(a.path));break;
    case "rdc_write_file":
      add("{file_write} "+text(a.path),len(a.content)+" {chars}");
      if(a.create_dirs===true)add("{create_dirs}");
      break;
    case "rdc_edit_file":
      add("{file_edit} "+text(a.path),"{replacements} "+num(a.expected_replacements),
        "{old} "+len(a.old_string)+" {chars}","{new} "+len(a.new_string)+" {chars}");
      break;
    case "rdc_move":
      add("{move} "+text(a.from)+" -> "+text(a.to));
      if(a.overwrite===true)add("{overwrite}");
      break;
    case "rdc_search":
      add("{search_in} "+(a.path==="."?".":text(a.path)),"{mode} "+text(a.mode),
        "{pattern} "+len(a.pattern)+" {chars}","{max} "+num(a.max_results));
      break;
    case "rdc_read_lines":
      add("{file_read} "+text(a.path));
      if(num(a.tail))add("{tail} "+num(a.tail));
      if(num(a.start_line))add("{from_line} "+num(a.start_line));
      if(a.grep)add("{filter} "+len(a.grep)+" {chars}");
      break;
    case "rdc_edit_lines":
      add("{file_edit} "+text(a.path),"{lines} "+num(a.start_line)+"-"+num(a.end_line),"{new} "+len(a.new_text)+" {chars}");
      break;
    case "rdc_batch":{
      const list=Array.isArray(a.commands)?a.commands:[];
      add("{batch}: "+list.length);
      for(const c of list.slice(0,10)){const first=str(c).trim().split(/\s+/)[0]||"";add("{command} "+(/^[A-Za-z0-9._+-]{1,64}$/.test(first)?first:"{program}"))}
      break;
    }
    case "rdc_shell_exec":{
      const first=str(a.command).trim().split(/\s+/)[0]||"";
      add("{shell_exec} "+(/^[A-Za-z0-9._+-]{1,64}$/.test(first)?first:"{program}"),len(a.command)+" {chars}");
      break;
    }
    case "rdc_backup_list":add("{backup_list}");if(a.path)add(text(a.path));break;
    case "rdc_restore":add("{restore} "+text(a.backup_id));break;
    case "rdc_image_read":add("{image_read} "+text(a.path));if(num(a.page))add("{page} "+num(a.page));break;
    case "rdc_adb_info":add("{adb_info}: "+text(a.kind));break;
    case "rdc_adb_app_stop":add("{adb_app_stop} "+text(a.package));break;
    case "rdc_adb_record":add("{adb_record} "+num(a.seconds)+" {seconds} -> "+text(a.local));break;
    case "rdc_doc_read":
      add("{doc_read} "+text(a.path));
      if(num(a.offset_chars))add("{offset} "+num(a.offset_chars));
      break;
    case "rdc_screen_screenshot":add("{screenshot}");break;
    case "rdc_screen_input":
      add("{screen_input}: "+text(a.action));
      if(a.action==="text")add(len(a.text)+" {chars}");
      break;
    case "rdc_screen_batch":{
      const actions=Array.isArray(a.actions)?a.actions:[];
      let typed=0;
      for(const x of actions)if(x&&typeof x==="object"&&x.action==="text")typed+=len(x.text);
      add("{screen_batch}: "+actions.length);
      if(typed)add("{text} "+typed+" {chars}");
      if(a.screenshot===true)add("{with_screenshot}");
      break;
    }
    case "rdc_android_build":add("{build} "+text(a.project)+": "+text(a.task));break;
    case "rdc_app_launch":add("{app} "+text(a.app));break;
    case "rdc_system_health":add("{health}");break;
    case "rdc_agent_list":add("{agent_list}");break;
    case "rdc_agent_start":
      add("{agent} "+text(a.agent),"{mode} "+text(a.mode),"{prompt} "+len(a.prompt)+" {chars}");
      if(a.resume===true)add("{resume}");
      if(a.workdir)add("{dir} "+text(a.workdir));
      break;
    case "rdc_window_list":add("{window_list}");break;
    case "rdc_window_activate":add("{window_activate}");break;
    case "rdc_clipboard_get":add("{clipboard_read}");break;
    case "rdc_clipboard_set":add("{clipboard_write}: "+len(a.text)+" {chars}");break;
    case "rdc_a11y_tree":
      add("{ui_tree}");
      if(a.app)add("{app} "+text(a.app));
      break;
    case "rdc_a11y_act":
      add("{action} "+text(a.action));
      if(a.app)add("{app} "+text(a.app));
      if(a.name!==undefined)add("{name} "+len(a.name)+" {chars}");
      if(a.text!==undefined)add("{text} "+len(a.text)+" {chars}");
      break;
    case "rdc_adb_devices":add("{adb_devices}");break;
    case "rdc_adb_shell":
      add("{adb_command} "+program(),len(a.command)+" {chars}");
      if(a.background===true)add("{background}");
      break;
    case "rdc_adb_push":add("{adb_push} "+text(a.local)+" -> "+text(a.remote));break;
    case "rdc_adb_pull":add("{adb_pull} "+text(a.remote)+" -> "+text(a.local));break;
    case "rdc_adb_install":add("{adb_install} "+text(a.apk));break;
    case "rdc_adb_connect":add("{adb_connect}");break;
    case "rdc_adb_pair":add("{adb_pair}");break;
    case "rdc_adb_screenshot":add("{adb_screenshot}");break;
    case "rdc_adb_input":
      add("{adb_input}: "+text(a.action));
      if(a.action==="text")add(len(a.text)+" {chars}");
      break;
    case "rdc_adb_logcat":
      add("{adb_log}");
      if(a.level)add("{level} "+text(a.level));
      if(a.package)add("{app} "+text(a.package));
      break;
    case "rdc_adb_awake":add("{adb_screen}: "+(a.on===true?"{on}":"{off}"));break;
    case "rdc_adb_launch":add("{adb_launch} "+text(a.package));break;
    default:add("{action_other}");
  }
  return maskJournal(parts.join("; ")).slice(0,200);
}
export function journalResult(r){
  if(!r||typeof r!=="object"||r.error)return "{error}";
  if(r.image)return "{screenshot} "+r.image.width+"×"+r.image.height;
  if(r.session_id&&r.running)return "{started_background}";
  if(r.stopped!==undefined)return r.stopped?"{stopped}":"{not_stopped}";
  if(Number.isInteger(r.exit_code))return "{exit_code} "+r.exit_code+(r.truncated?", {output_cut}":"");
  if(Array.isArray(r.results))return "{batch}: "+r.results.map(x=>x.exit_code).join(",");
  if(r.restored)return "{restored}";
  if(Number.isInteger(r.bytes_written))return "{written} "+r.bytes_written+" {bytes}"+(typeof r.backup_id==="string"?"; {backup} "+r.backup_id:"");
  if(typeof r.done==="boolean")return r.done?"{exit_code} "+r.exit_code:"{still_running}";
  if(Array.isArray(r.backups))return "{backups}: "+r.backups.length;
  if(typeof r.total_lines==="number")return "{lines}: "+r.start_line+"-"+Math.max(r.start_line,r.next_line-1)+" / "+r.total_lines;
  if(r.moved)return "{moved_done}";
  if(Array.isArray(r.devices))return "{devices}: "+r.devices.length;
  if(Array.isArray(r.processes))return "{processes}: "+r.processes.length;
  return "{done}";
}
const valid=(x,re)=>typeof x==="string"&&re.test(x);
export async function deviceDigest(token){
  if(!valid(token,HASH))throw Error("invalid device credential");
  const bytes=await crypto.subtle.digest("SHA-256",new TextEncoder().encode("kassentra-device-v1:"+token));
  return Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,"0")).join("");
}
class Sql {
  constructor(db){this.db=db}
  stmt(sql,...args){return this.db.prepare(sql).bind(...args)}
}
export class DeviceRegistry extends Sql {
  // Internal management API only. Owner identity supplied by trusted operator,
  // never by an agent request. Immutable history prevents retired secret reuse.
  async register(owner,device,digest){
    if(!valid(owner,HASH)||!valid(device,UUID)||!valid(digest,HASH))return false;
    return Boolean(await this.stmt(
      "INSERT OR IGNORE INTO stage1b_device_credentials(device,owner,generation,digest) "+
      "SELECT ?,?,1,? WHERE NOT EXISTS(SELECT 1 FROM stage1b_device_credentials WHERE device=?) "+
      "AND (SELECT count(*) FROM stage1b_device_credentials WHERE generation=1)<16 "+
      "AND (SELECT count(*) FROM stage1b_device_credentials)<512 RETURNING device",
      device,owner,digest,device).first());
  }
  async rotate(owner,device,expected,digest){
    if(!valid(owner,HASH)||!valid(device,UUID)||!valid(digest,HASH)||!Number.isSafeInteger(expected)||expected<1)return false;
    return Boolean(await this.stmt(
      "INSERT OR IGNORE INTO stage1b_device_credentials(device,owner,generation,digest) "+
      "SELECT device,owner,generation+1,? FROM stage1b_active_devices WHERE owner=? AND device=? AND generation=? "+
      "AND (SELECT count(*) FROM stage1b_device_credentials)<512 RETURNING generation",digest,owner,device,expected).first());
  }
  async revoke(owner,device,expected){
    if(!valid(owner,HASH)||!valid(device,UUID)||!Number.isSafeInteger(expected)||expected<1)return false;
    return Boolean(await this.stmt(
      "UPDATE stage1b_device_credentials SET revoked=1 WHERE device=? AND owner=? AND generation=? "+
      "AND EXISTS(SELECT 1 FROM stage1b_active_devices a WHERE a.device=stage1b_device_credentials.device AND a.generation=stage1b_device_credentials.generation) RETURNING device",
      device,owner,expected).first());
  }
  async auth(device,digest){
    if(!valid(device,UUID)||!valid(digest,HASH))return null;
    return this.stmt("SELECT owner,device,generation FROM stage1b_active_devices WHERE device=? AND digest=?",device,digest).first();
  }
}
// Every mutation that can grant execution or accept a result checks the
// active credential in the SAME SQL statement, not just before the query.
const current="EXISTS(SELECT 1 FROM stage1b_active_devices a WHERE a.device=stage1b_device_jobs.device AND a.owner=stage1b_device_jobs.owner AND a.generation=stage1b_device_jobs.generation)";
const authorized="EXISTS(SELECT 1 FROM stage1b_active_devices a WHERE a.device=stage1b_device_jobs.device AND a.owner=stage1b_device_jobs.owner AND a.generation=stage1b_device_jobs.generation AND a.digest=?)";
export class DeviceQueue extends Sql {
  constructor(db,clock=Date.now,uuid=()=>crypto.randomUUID(),mode="fixture",grantUntil=null,deadline=grantUntil,dataKey=null){
    super(db);this.clock=clock;this.uuid=uuid;this.dataKey=dataKey;
    if(!["fixture","linux-read"].includes(mode))throw Error("queue mode");
    this.linux=mode==="linux-read";
    if(grantUntil!==null&&(!this.linux||!Number.isSafeInteger(grantUntil)||grantUntil<=0))throw Error("grant deadline");
    this.grantUntil=grantUntil;
    if(deadline!==null&&!Number.isSafeInteger(deadline))throw Error("invalid deadline");
    // Only an extended release pin needs the 0031 deadline column. The SQL view
    // still fences every operation by the original opaque epoch.
    this.extended=grantUntil!==null&&deadline>grantUntil;
  }
  stmt(sql,...args){
    // Fixed internal table selection; never interpolated from a request.
    return this.query(sql,args,true);
  }
  query(sql,args,scope){
    if(this.linux){
      const view="stage1b_linux_authorized_devices_v3";
      const auth=scope&&this.grantUntil!==null?"(SELECT * FROM "+view+" WHERE expires="+this.grantUntil+")":view;
      sql=sql.replaceAll("a.generation=stage1b_device_jobs.generation","a.generation=stage1b_device_jobs.generation AND a.expires=stage1b_device_jobs.grant_until AND (stage1b_device_jobs.op IS NULL OR (stage1b_device_jobs.op='rdc_system_info' AND a.scope IN ('system-info','diagnostics','workspace-read')) OR (stage1b_device_jobs.op='rdc_list_processes' AND a.scope IN ('diagnostics','workspace-read')) OR (stage1b_device_jobs.op='rdc_list_dir' AND a.scope IN ('workspace-list','workspace-read')) OR (stage1b_device_jobs.op='rdc_read_file' AND a.scope='workspace-read') OR (stage1b_device_jobs.op IN ("+SESSION_OPS.map(o=>"'"+o+"'").join(",")+") AND a.scope IN ('terminal-session','terminal-session-android')) OR (stage1b_device_jobs.op IN ('rdc_file_read','rdc_file_info','rdc_search','rdc_doc_read','rdc_read_lines','rdc_image_read','rdc_backup_list','rdc_system_health') AND a.scope='workspace-read') OR (stage1b_device_jobs.op IN ("+ADB_OPS.map(o=>"'"+o+"'").join(",")+") AND a.scope='terminal-session-android') OR (stage1b_device_jobs.op IN ("+PHONE_OPS.map(o=>"'"+o+"'").join(",")+") AND a.scope='phone-session') OR (stage1b_device_jobs.op='rdc_run' AND (a.scope IN ('terminal-status','terminal-session','terminal-session-android') OR (a.scope='terminal-command' AND a.command_job_id=stage1b_device_jobs.id))))")
        .replaceAll("stage1b_device_jobs","stage1b_linux_jobs").replaceAll("stage1b_active_devices",auth);
    }
    return super.stmt(sql,...args);
  }
  async decoded(id,row){
    if(row)for(const col of ["request_args","outcome"])if(row[col]!=null)row[col]=await unseal(this.dataKey,id,col,row[col]);
    return row;
  }
  async delivered(id){
    if(this.linux)await this.stmt("UPDATE stage1b_device_jobs SET purge=min(purge,?) WHERE id=? AND state='done'",this.clock()+60000,id).run();
  }
  async sweep(force=false){
    const now=this.clock();
    await this.stmt("DELETE FROM stage1b_device_jobs WHERE purge<=?",now).run();
    // C399: orphan blobs and the journal are only storage cleanup. Running them on every
    // poll used up the D1 free tier (5M rows read a day), so once per 10 minutes is enough.
    const last=HOUSEKEPT.get(this.db);
    if(this.linux&&(force||!(last!==undefined&&now>=last&&now-last<HOUSEKEEP_MS))){
      HOUSEKEPT.set(this.db,now);
      if(this.dataKey)await sealLegacy(this.db,this.dataKey,now);
      await this.db.prepare("DELETE FROM stage1b_linux_blobs WHERE job NOT IN (SELECT id FROM stage1b_linux_jobs)").bind().run();
      try{
        await this.db.prepare("DELETE FROM stage1b_linux_journal WHERE created<?").bind(now-JOURNAL_DAYS*86400000).run();
        await this.db.prepare("DELETE FROM stage1b_linux_journal WHERE id IN (SELECT id FROM stage1b_linux_journal ORDER BY created DESC LIMIT -1 OFFSET ?)").bind(JOURNAL_CAP).run();
      }catch{}
    }
    await this.query("UPDATE stage1b_device_jobs SET state=CASE WHEN state='started' THEN 'unknown' ELSE 'cancelled' END WHERE state IN ('pending','leased','started') AND NOT "+current,[],false).run();
    await this.stmt("UPDATE stage1b_device_jobs SET state=CASE WHEN state='started' THEN 'unknown' ELSE 'expired' END WHERE state IN ('pending','leased','started') AND expires<=?",now).run();
  }
  async enqueue(owner,device,key,op,args=null){
    if(!valid(owner,HASH)||!valid(device,UUID)||typeof key!=="string"||key.length>128||!(this.linux?LINUX_OPS.has(op):OPS.has(op)))return {kind:"denied"};
    const session=SESSION_OPS.includes(op);
    const adb=ADB_OPS.includes(op);
    const parsed=op==="rdc_read_file"?fileArgs(args):op==="rdc_run"?runArgs(args):session?sessionArgs(op,args):adb?adbArgs(op,args):null;
    if(["rdc_read_file","rdc_run"].includes(op)||session||adb?!parsed:args!==null)return {kind:"denied"};
    // Twenty waits alone may take 40 s. SQL still caps this at grant expiry.
    const ttl=op==="rdc_screen_batch"?90000:op==="rdc_batch"?120000:op==="rdc_shell_exec"?(parsed.wait_seconds+20)*1000:op==="rdc_run"&&parsed?.wait_seconds?(parsed.wait_seconds+20)*1000:TTL_MS;
    const encoded=parsed?JSON.stringify(parsed):null;
    const approval=op==="rdc_run"?await commandHash(parsed.command):null;
    await this.sweep();
    const now=this.clock();
    const jobId=this.uuid();
    const inserted=await this.stmt(
      "INSERT INTO stage1b_device_jobs(id,owner,device,generation,idem,op,created,expires,purge,state"+(this.linux?",grant_until,request_args":"")+") "+
      "SELECT ?,owner,device,generation,?,?,?,"+(this.linux?(this.extended?"min(?,deadline)":"min(?,expires)"):"?")+",?,'pending'"+(this.linux?",expires,?":"")+" FROM stage1b_active_devices WHERE owner=? AND device=? "+
      (this.linux?(op==="rdc_list_processes"?"AND scope IN ('diagnostics','workspace-read') ":READONLY_OPS.includes(op)?"AND scope IN ('terminal-session','terminal-session-android','workspace-read') ":op==="rdc_list_dir"?"AND scope IN ('workspace-list','workspace-read') ":op==="rdc_read_file"?"AND scope='workspace-read' ":PHONE_OPS.includes(op)?"AND scope IN ("+(adb?"":"'terminal-session',")+"'terminal-session-android','phone-session') ":adb?"AND scope='terminal-session-android' ":session||parsed?.background?"AND scope IN ('terminal-session','terminal-session-android') ":op==="rdc_run"?"AND ((scope='terminal-status' AND ?='git status') OR (scope='terminal-command' AND command_hash=? AND command_job_id IS NULL) OR scope IN ('terminal-session','terminal-session-android')) ":"AND scope IN ('system-info','diagnostics','workspace-read') "):"")+
      "AND (SELECT count(*) FROM stage1b_device_jobs WHERE state IN ('pending','leased','started') AND expires>?)<? "+
      "AND (SELECT count(*) FROM stage1b_device_jobs)<? ON CONFLICT(owner,idem) DO NOTHING RETURNING id,device,op,state,outcome,expires"+(this.linux?",request_args":""),
      jobId,key,op,now,now+ttl,now+ttl+RETAIN,...(this.linux?[await seal(this.dataKey,jobId,"request_args",encoded)]:[]),owner,device,...(op==="rdc_run"&&!parsed.background?[parsed.command,approval]:[]),now,LIVE,CAP).first();
    if(inserted&&this.linux){
      // Journal is observability only: a failure here never changes authorization or execution.
      try{await this.db.prepare("INSERT OR IGNORE INTO stage1b_linux_journal(id,owner,device,epoch,created,op,summary) SELECT id,owner,device,grant_until,created,op,? FROM stage1b_linux_jobs WHERE id=?").bind(journalSummary(op,parsed),inserted.id).run()}catch{}
    }
    const row=inserted??await this.stmt("SELECT id,device,op,state,outcome,expires"+(this.linux?",request_args":"")+" FROM stage1b_device_jobs WHERE owner=? AND idem=?"+(this.linux?" AND "+current:""),owner,key).first();
    await this.decoded(row?.id,row);
    if(row)return row.device!==device||(row.op!==null&&(row.op!==op||(this.linux&&row.request_args!==encoded)))?{kind:"conflict"}:{kind:"job",row};
    const active=await this.stmt("SELECT device FROM stage1b_active_devices WHERE owner=? AND device=?",owner,device).first();
    return {kind:active?"full":"denied"};
  }
  // Owner control-plane metadata only. Project the same effective state as sweep
  // without updating/purging any records or disclosing results/leases/keys.
  async listStatus(owner){
    if(!this.linux||!valid(owner,HASH))throw Error("invalid owner queue");
    const now=this.clock();
    const {results}=await this.query(
      "SELECT id AS job_id,device AS device_id,op AS operation,created AS created_ms,expires AS expires_ms,"+
      "CASE WHEN state IN ('pending','leased','started') AND NOT "+current+
      " THEN CASE WHEN state='started' THEN 'unknown' ELSE 'cancelled' END "+
      "WHEN state IN ('pending','leased','started') AND expires<=? "+
      "THEN CASE WHEN state='started' THEN 'unknown' ELSE 'expired' END ELSE state END AS state "+
      "FROM stage1b_device_jobs WHERE owner=? AND purge>? ORDER BY created DESC,id DESC LIMIT 16",
      [now,owner,now],false).all();
    return results;
  }
  // Owner's journal for one device: newest first; effective state for rows whose job was purged.
  async journal(owner,device,limit=30,epoch=null){
    const now=this.clock();
    // client (migration 0022) names the AI app; databases without the column fall back.
    const q=c=>this.db.prepare(
      "SELECT j.created,j.op,j.summary,j.state,j.result,"+c+"(SELECT state FROM stage1b_linux_jobs x WHERE x.id=j.id) AS live FROM stage1b_linux_journal j "+
      "WHERE j.owner=? AND j.device=?"+(epoch===null?"":" AND j.epoch=?")+" ORDER BY j.created DESC,j.id DESC LIMIT ?").bind(...[owner,device,...(epoch===null?[]:[epoch]),limit]).all();
    let results;try{({results}=await q("j.client,"))}catch{({results}=await q(""))}
    return results.map(r=>({created:r.created,op:r.op,summary:maskJournal(r.summary),...(r.client?{client:maskJournal(r.client)}:{}),result:r.result??(r.live==="pending"||r.live==="leased"||r.live==="started"?"{running}":r.live?r.live:now-r.created>60000?"{no_result}":"{running}")}));
  }
  // Rank images, not chunks. A burst can exceed the cap until its upload window
  // has been closed for ten minutes. Deleting the job also removes all chunks.
  async trimScreenshots(now){
    await this.db.prepare(`DELETE FROM stage1b_linux_jobs WHERE id IN (
      SELECT id FROM (
        SELECT id,expires,purge,row_number() OVER (PARTITION BY owner,device ORDER BY created DESC,id DESC) AS position
        FROM stage1b_linux_jobs WHERE op IN ('rdc_adb_screenshot','rdc_screen_screenshot','rdc_screen_batch')
        AND EXISTS (SELECT 1 FROM stage1b_linux_blobs WHERE job=stage1b_linux_jobs.id)
      ) WHERE purge<=? OR (position>200 AND expires<=?)
    )`).bind(now,now-600000).run();
  }
  async get(owner,id){
    await this.sweep();
    if(this.linux)await this.trimScreenshots(this.clock());
    return this.decoded(id,await this.stmt("SELECT state,outcome,expires,device,op FROM stage1b_device_jobs WHERE owner=? AND id=?"+(this.linux?" AND "+current:""),owner,id).first());
  }
  async claim(device,digest){
    if(!valid(device,UUID)||!valid(digest,HASH))return null;
    await this.sweep();
    const now=this.clock();
    const row=await this.stmt("UPDATE stage1b_device_jobs SET state='leased',lease=?,lease_until=min(expires,?) WHERE id=("+
      "SELECT id FROM stage1b_device_jobs WHERE device=? AND expires>? AND (state='pending' OR (state='leased' AND lease_until<=?)) AND "+authorized+
      " ORDER BY created,id LIMIT 1) RETURNING id,op,lease,expires"+(this.linux?",request_args":""),
      this.uuid(),now+LEASE,device,now,now,digest).first();
    if(!row||!this.linux)return row;
    try{
      const {request_args,...job}=await this.decoded(row.id,row);
      return request_args===null?job:{...job,args:JSON.parse(request_args)};
    }catch(e){
      if(!this.dataKey)throw e;
      const outcome=await seal(this.dataKey,row.id,"outcome",JSON.stringify({error:"failed"}));
      const failed=await this.stmt("UPDATE stage1b_device_jobs SET state='done',outcome=? WHERE id=? AND lease=? AND state='leased' RETURNING id",outcome,row.id,row.lease).first();
      if(failed)await this.db.prepare("UPDATE stage1b_linux_journal SET state='done',result='{error}' WHERE id=?").bind(row.id).run();
      return null;
    }
  }
  // Image chunks for a started screenshot task only; same lease/credential/epoch fence as results.
  async blob(device,digest,id,lease,seq,data){
    if(!this.linux||!Number.isInteger(seq)||seq<0||seq>=BLOB_MAX||typeof data!=="string"||!data.length||data.length>BLOB_CHUNK||!/^[A-Za-z0-9+/]+={0,2}$/.test(data))return false;
    const now=this.clock();
    const ok=await this.stmt("SELECT id FROM stage1b_device_jobs WHERE device=? AND id=? AND lease=? AND state='started' AND op IN ('rdc_adb_screenshot','rdc_screen_screenshot','rdc_screen_batch','rdc_image_read') AND expires>? AND "+authorized,device,id,lease,now,digest).first();
    if(!ok)return false;
    await this.db.prepare("INSERT OR REPLACE INTO stage1b_linux_blobs(job,seq,data) VALUES(?,?,?)").bind(id,seq,await seal(this.dataKey,id+":"+seq,"data",data)).run();
    await this.trimScreenshots(now);
    return true;
  }
  async blobData(id){
    const {results}=await this.db.prepare("SELECT seq,data FROM stage1b_linux_blobs WHERE job=? ORDER BY seq").bind(id).all();
    for(const r of results)r.data=await unseal(this.dataKey,id+":"+r.seq,"data",r.data);
    return results;
  }
  async leased(device,digest,id,lease){
    return this.decoded(id,await this.stmt("SELECT op,request_args FROM stage1b_device_jobs WHERE device=? AND id=? AND lease=? AND state='leased' AND "+authorized,device,id,lease,digest).first());
  }
  async refuse(device,id,lease){
    await this.stmt("UPDATE stage1b_device_jobs SET state='cancelled' WHERE device=? AND id=? AND lease=? AND state='leased'",device,id,lease).run();
    try{await this.db.prepare("UPDATE stage1b_linux_journal SET state='cancelled',result='отменено' WHERE id=?").bind(id).run()}catch{}
  }
  async start(device,digest,id,lease){
    const now=this.clock();
    return Boolean(await this.stmt("UPDATE stage1b_device_jobs SET state='started' WHERE device=? AND id=? AND lease=? AND state='leased' AND lease_until>? AND expires>? AND "+authorized+" RETURNING id",
      device,id,lease,now,now,digest).first());
  }
  async operation(device,digest,id,lease){
    return this.decoded(id,await this.stmt("SELECT op"+(this.linux?",request_args":"")+" FROM stage1b_device_jobs WHERE device=? AND id=? AND lease=? AND state IN ('started','done') AND "+authorized,
      device,id,lease,digest).first());
  }
  async finish(device,digest,id,lease,result){
    const now=this.clock(),value=JSON.stringify(result);
    const row=await this.stmt("UPDATE stage1b_device_jobs SET state='done',outcome=? WHERE device=? AND id=? AND lease=? AND state='started' AND expires>? AND "+authorized+" RETURNING id",
      await seal(this.dataKey,id,"outcome",value),device,id,lease,now,digest).first();
    if(row){
      if(this.linux)try{await this.db.prepare("UPDATE stage1b_linux_journal SET state='done',result=? WHERE id=?").bind(journalResult(result),id).run()}catch{}
      return true;
    }
    const previous=await this.stmt("SELECT outcome FROM stage1b_device_jobs WHERE device=? AND id=? AND lease=? AND state='done' AND "+authorized,device,id,lease,digest).first();
    return await unseal(this.dataKey,id,"outcome",previous?.outcome)===value;
  }
  async cancelById(owner,device,id){
    if(!this.linux||!valid(owner,HASH)||!valid(device,UUID)||!valid(id,UUID))return null;
    await this.sweep();
    const now=this.clock();
    const changed=await this.stmt(
      "UPDATE stage1b_device_jobs SET state=CASE WHEN state='started' THEN 'unknown' ELSE 'cancelled' END "+
      "WHERE owner=? AND device=? AND id=? AND state IN ('pending','leased','started') AND expires>? AND "+current+" RETURNING state",
      owner,device,id,now).first();
    if(changed)try{await this.db.prepare("UPDATE stage1b_linux_journal SET state=?,result=? WHERE id=? AND owner=?").bind(changed.state,changed.state==="unknown"?"отменено после запуска":"отменено",id,owner).run()}catch{}
    return changed??await this.stmt(
      "SELECT state FROM stage1b_device_jobs WHERE owner=? AND device=? AND id=? AND "+current,
      owner,device,id).first();
  }
  async cancel(owner,device,key){
    if(!valid(owner,HASH)||!valid(device,UUID)||typeof key!=="string"||key.length>128)return false;
    await this.sweep();
    const now=this.clock();
    return Boolean(await this.stmt(
      "INSERT INTO stage1b_device_jobs(id,owner,device,generation,idem,created,expires,purge,state"+(this.linux?",grant_until":"")+") "+
      "SELECT ?,owner,device,generation,?,?,?,?,'cancelled'"+(this.linux?",expires":"")+" FROM stage1b_active_devices WHERE owner=? AND device=? "+
      "AND ((SELECT count(*) FROM stage1b_device_jobs)<? OR EXISTS(SELECT 1 FROM stage1b_device_jobs WHERE owner=? AND idem=?)) "+
      "ON CONFLICT(owner,idem) DO UPDATE SET state='cancelled' WHERE stage1b_device_jobs.device=excluded.device "+
      "AND stage1b_device_jobs.generation=excluded.generation "+(this.linux?"AND stage1b_device_jobs.grant_until=excluded.grant_until ":"")+"AND stage1b_device_jobs.state IN ('pending','leased','started','cancelled') AND stage1b_device_jobs.expires>? RETURNING id",
      this.uuid(),key,now,now+TTL_MS,now+TTL_MS+RETAIN,owner,device,CAP,owner,key,now).first());
  }
}
