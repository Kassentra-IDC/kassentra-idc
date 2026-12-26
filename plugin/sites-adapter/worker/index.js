import { Queue } from "./queue.js";
const tools = [
  {name:"idc_list_devices",description:"List the actual isolated Kassentra IDC test agent on this computer. Read only.",inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}},
  {name:"idc_read_test_marker",description:"Read the designated synthetic test marker through the real Kassentra IDC gateway. No other file is accessible.",inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}}
];
// The pilot D1 CHECK constraint still requires legacy operation values.
const pilotName=n=>typeof n==="string"&&n.startsWith("rdc_")?"idc_"+n.slice(4):n;
const allowedOps = new Set(tools.map(tool=>tool.name));
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const IDEM = "Idempotency-Key";
async function ownerKey(request) {
  const user = request.headers.get("oai-authenticated-user-id");
  if (!user || user.length>256) return null;
  return digest(user);
}
async function digest(value) {
  const bytes = await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value));
  return Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,"0")).join("");
}
const json = (v,status=200) => Response.json(v,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
const result = (id,value)=>json({jsonrpc:"2.0",id,result:value});
const error = (id,code,message)=>json({jsonrpc:"2.0",id,error:{code,message}});
const toolError = (id,message)=>result(id,{isError:true,content:[{type:"text",text:message}]});
const safeObject = x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
async function boundedText(stream,max){
  if(!stream)return "";
  const reader=stream.getReader(); const dec=new TextDecoder();let total=0,body="";
  try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>max){await reader.cancel();throw Error("body too large");}body+=dec.decode(value,{stream:true});}return body+dec.decode();}
  finally{reader.releaseLock();}
}
async function mcp(request,env){
  if(request.method!=="POST")return json({error:"method_not_allowed"},405);
  if(!request.headers.get("content-type")?.toLowerCase().startsWith("application/json"))return json({error:"content_type"},415);
  let msg;
  try{msg=JSON.parse(await boundedText(request.body,16384));}catch{return error(null,-32700,"Invalid JSON");}
  if(!safeObject(msg)||msg.jsonrpc!=="2.0"||typeof msg.method!=="string")return error(null,-32600,"Invalid request");
  const id=msg.id??null;
  if(msg.method==="server/discover")return result(id,{supportedVersions:["2026-07-28"],capabilities:{tools:{}}});
  if(msg.method==="initialize")return result(id,{protocolVersion:"2025-11-25",capabilities:{tools:{}},serverInfo:{name:"Kassentra IDC",version:"0.1.0"}});
  if(msg.method==="notifications/initialized"&&msg.id===undefined)return new Response(null,{status:202});
  if(msg.method==="ping")return result(id,{});
  if(msg.method==="tools/list")return result(id,{tools});
  const cancel = msg.method==="notifications/cancelled" && msg.id===undefined;
  if(msg.method!=="tools/call" && !cancel)return error(id,-32601,"Method not found");
  const owner = await ownerKey(request);
  if(!owner)return toolError(id,"Авторизуйтесь в приватном приложении Kassentra IDC.");
  if(typeof env.KASSENTRA_PILOT_TOKEN!=="string"||!/^[a-f0-9]{64}$/.test(env.KASSENTRA_PILOT_TOKEN))return toolError(id,"Конфигурация шлюза отсутствует.");
  if(!env.DB)return toolError(id,"Хранилище очереди недоступно.");
  const supplied = request.headers.get(IDEM);
  if(supplied!==null && !UUID.test(supplied))return error(id,-32602,"Invalid Idempotency-Key");
  const queue = new Queue(env.DB);
  try{
    if(cancel){
      // Stateless extension: the caller must send the same explicit key as the call.
      if(!supplied)return error(id,-32602,"Cancellation requires Idempotency-Key");
      if(!await queue.cancel(owner,supplied))return json({error:"cancel_not_committed"},409);
      return new Response(null,{status:202});
    }
    const name=pilotName(msg.params?.name),args=msg.params?.arguments??{};
    if(!allowedOps.has(name)||!safeObject(args)||Object.keys(args).length!==0)return toolError(id,"Операция или аргументы не разрешены.");
    const job=await queue.enqueue(owner,supplied??crypto.randomUUID(),"rdc_"+name.slice(4));
    if(job.kind==="full")return toolError(id,"Очередь занята.");
    if(job.kind==="conflict")return toolError(id,"Ключ уже использован для другой операции.");
    const end=Date.now()+8500;
    while(Date.now()<end && !request.signal.aborted){
      const row=await queue.get(owner,job.row.id);
      if(!row)break;
      if(row.state==="done"){
        const data=JSON.parse(row.outcome);
        if(data.error)return toolError(id,"Локальный агент не выполнил тест.");
        return result(id,{content:[{type:"text",text:JSON.stringify(data)}]});
      }
      if(row.state==="cancelled")return toolError(id,"Задача отменена.");
      if(row.state==="expired")return toolError(id,"Срок задачи истёк до начала выполнения.");
      if(row.state==="unknown")return toolError(id,"Исход выполнения неизвестен. Автоповтор запрещён.");
      await new Promise(r=>setTimeout(r,500));
    }
    // A transport loss does not delete committed work or authorize replay.
    return toolError(id,supplied?"Результат пока не получен. Для проверки повторите запрос с тем же Idempotency-Key.":"Результат пока не получен. Запрос не повторяется автоматически.");
  }catch{return toolError(id,"Очередь недоступна.");}
}
function safeOutcome(op,data){
  if(data?.error===true)return {error:true};
  if(op==="idc_list_devices" && data?.devices?.length===1 && data.devices[0].device_id==="local-lab"){
    const d=data.devices[0];return {devices:[{device_id:d.device_id,name:"Kassentra IDC test agent",online:d.online===true}],fixture:true,source:"Kassentra IDC gateway"};
  }
  if(op==="idc_read_test_marker"&&data?.fixture===true&&data.device_id==="local-lab"&&typeof data.content==="string"&&/^KASSENTRA_SITES_PILOT_OK:[0-9a-f]{16}$/.test(data.content))return {content:data.content,device_id:data.device_id,fixture:true,source:"Kassentra IDC gateway"};
  return null;
}
async function agent(request,env,path){
  if(request.method!=="POST")return json({error:"method"},405);
  const token=env.KASSENTRA_PILOT_TOKEN;
  if(typeof token!=="string"||!/^[a-f0-9]{64}$/.test(token))return json({error:"unavailable"},503);
  let data;try{data=JSON.parse(await boundedText(request.body,4096));}catch{return json({error:"bad_request"},400);}
  if(!safeObject(data))return json({error:"bad_request"},400);
  const got=typeof data.token==="string"?data.token:"";
  const expected=token;
  let diff=got.length^expected.length;
  for(let i=0;i<expected.length;i++)diff|=(got.charCodeAt(i)||0)^expected.charCodeAt(i);
  if(diff!==0)return json({error:"unauthorized"},401);
  if(!env.DB)return json({error:"unavailable"},503);
  const queue=new Queue(env.DB,Date.now,undefined,await digest("kassentra-sites-fixture-v1:"+token));
  try {
    if(path==="/pilot-agent/poll"){
      const job=(await queue.claim())??null;
      if(job&&request.headers.get("X-IDC-Operations")==="idc")job.op=pilotName(job.op);
      return json({job});
    }
    if(typeof data.id!=="string"||!UUID.test(data.id)||typeof data.lease!=="string"||!UUID.test(data.lease))return json({error:"bad_request"},400);
    if(data.start===true)return json({execute:await queue.start(data.id,data.lease)});
    const row=await queue.operation(data.id,data.lease);
    if(!row)return json({accepted:false});
    const safe=safeOutcome(pilotName(row.op),data.outcome);
    if(!safe)return json({error:"bad_result"},400);
    return json({accepted:await queue.finish(data.id,data.lease,safe)});
  } catch {return json({error:"queue_unavailable"},503);}
}

const page=`<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Kassentra IDC</title><style>:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#101620;color:#eaf2fa;font:16px system-ui;padding:24px}main{max-width:520px;width:100%;border:1px solid #304354;background:#182331;border-radius:20px;padding:32px}img{width:80px;height:80px;border-radius:18px}h1{font-size:28px;margin:16px 0 4px}p{line-height:1.6;color:#c2d1de}.pill{display:inline-block;padding:6px 12px;border-radius:20px;background:#1e403c;color:#a4f0d5;font-size:14px}li{margin:12px 0}footer{border-top:1px solid #304354;padding-top:12px;color:#aebfd0}</style></head><body><main><img alt="Kassentra IDC" src="data:image/png;base64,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"><h1>Kassentra IDC</h1><p>Intelligent Device Control</p><span class="pill">Приватный пилот • только чтение</span><p>Адаптер ChatGPT к шлюзу Kassentra IDC.</p><ul><li>Просмотреть тестовое устройство.</li><li>Прочитать специально созданный тестовый файл.</li></ul><footer>Вызови Kassentra IDC в чате. Реальные файлы, команды и системные настройки недоступны в пилоте.</footer></main></body></html>`;
export default {async fetch(request,env){
  const u=new URL(request.url);
  if(!u.search&&["/pilot-agent/poll","/pilot-agent/result"].includes(u.pathname))return agent(request,env,u.pathname);
  if(u.pathname==="/mcp"&&!u.search)return mcp(request,env);
  if(u.pathname==="/"&&request.method==="GET")return new Response(page,{headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'"}});
  return new Response("Not found",{status:404});
}};
