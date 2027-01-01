#!/usr/bin/env node
// Self-hosted Kassentra IDC server: the same entry as Cloudflare, on Node 22+ with SQLite.
// No request limits beyond the machine. Listens on loopback; publish with a tunnel.
//   node server/node.mjs CONFIG.json
// CONFIG (0600): {"listen_port":8787,"database":"/path/idc.sqlite","env":{IDC_PUBLIC_ORIGIN,IDC_OWNER_KEY_SHA256,...}}
import http from "node:http";
import https from "node:https";
import {lookup} from "node:dns";
import {isIP} from "node:net";
import {DatabaseSync} from "node:sqlite";
import {readFileSync,statSync,readdirSync,writeFileSync,renameSync,unlinkSync} from "node:fs";
import {createHash,randomBytes} from "node:crypto";
import {homedir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import entry from "./entry.js";

import {MIGRATIONS} from "./migrations.js";
export {MIGRATIONS};

export function openDatabase(file){
  const sqlite=new DatabaseSync(file);
  sqlite.exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; CREATE TABLE IF NOT EXISTS idc_migrations(name TEXT PRIMARY KEY, applied INTEGER NOT NULL)");
  const done=new Set(sqlite.prepare("SELECT name FROM idc_migrations").all().map(r=>r.name));
  for(const name of MIGRATIONS){
    if(done.has(name))continue;
    const sql=readFileSync(new URL("../drizzle/"+name,import.meta.url),"utf8");
    sqlite.exec("BEGIN");
    try{sqlite.exec(sql);sqlite.prepare("INSERT INTO idc_migrations(name,applied) VALUES(?,?)").run(name,Date.now());sqlite.exec("COMMIT")}
    catch(e){sqlite.exec("ROLLBACK");throw e}
  }
  // D1-compatible surface used by the worker code.
  const db={prepare(sql){const make=args=>{const s=sqlite.prepare(sql);return {
    async first(){return s.get(...args)??null},async all(){return {results:s.all(...args)}},async run(){const r=s.run(...args);return {meta:{changes:r.changes,last_row_id:Number(r.lastInsertRowid)}}}}};
    const base=make([]);return {bind:(...args)=>make(args),first:base.first,all:base.all,run:base.run}}};
  return {sqlite,db};
}

async function toRequest(req,origin,signal){
  const chunks=[];let size=0;
  for await(const c of req){size+=c.length;if(size>8*1024*1024)throw Object.assign(new Error("too large"),{status:413});chunks.push(c)}
  const headers=new Headers();
  for(const [k,v] of Object.entries(req.headers))if(v!==undefined)headers.set(k,Array.isArray(v)?v.join(", "):v);
  const body=["GET","HEAD"].includes(req.method)?undefined:Buffer.concat(chunks);
  return new Request(origin+req.url,{method:req.method,headers,body,signal});
}

// C345: the newest bundle in [dir]; os "windows" = the Windows service itself (one .exe), anything else = the Linux bundle.
export function deviceBundles(dir){
  return os=>{
    const want=os==="windows"?/^kassentra-idc-device-[A-Za-z0-9._-]+-windows-x86_64\.exe$/:/^kassentra-idc-device-[A-Za-z0-9._-]+\.tar\.gz$/;
    let names;try{names=readdirSync(dir).filter(n=>want.test(n))}catch{return null}
    const newest=names.map(n=>({n,t:statSync(join(dir,n)).mtimeMs})).sort((a,b)=>b.t-a.t)[0];
    if(!newest)return null;
    const bytes=readFileSync(join(dir,newest.n));
    if(bytes.length>64*1024*1024)return null;
    // C421: the release signature next to the bundle; the app installs only what this signature covers.
    let signature="";try{signature=readFileSync(join(dir,newest.n+".sig")).toString("base64")}catch{}
    return {name:newest.n,bytes,sha256:createHash("sha256").update(bytes).digest("hex"),...(signature&&signature.length<=4096?{signature}:{})};
  };
}

// C421: a client's metadata is fetched over https only from an address of the public internet. The address is
// checked in the very lookup the connection uses, so a changed DNS answer does not matter.
export function publicAddress(ip){
  if(isIP(ip)===4){
    const [a,b,c]=ip.split(".").map(Number);
    return !(a===0||a===10||a===127||a>=224||a===100&&b>=64&&b<=127||a===169&&b===254||a===172&&b>=16&&b<=31||a===192&&b===168||a===192&&b===0&&(c===0||c===2)||a===198&&(b===18||b===19||b===51&&c===100)||a===203&&b===0&&c===113);
  }
  return isIP(ip)===6&&/^[23][0-9a-f]{3}:/i.test(ip)&&!/^(?:2001:0{0,3}:|2001::|2001:0?db8:|2002:|3fff:)/i.test(ip);
}
function publicLookup(host,options,done){
  lookup(host,{...options,all:true},(error,list)=>{
    if(!error&&(!list.length||!list.every(x=>publicAddress(x.address))))error=Object.assign(new Error("address not allowed"),{code:"EADDRNOTAVAIL"});
    if(error)return done(error);
    options.all?done(null,list):done(null,list[0].address,list[0].family);
  });
}
export function fetchMetadata(url,headers,max){
  return new Promise((resolve,reject)=>{
    const req=https.get(url,{headers,lookup:publicLookup,agent:false,timeout:5000},res=>{
      const parts=[];let size=0;
      if(res.statusCode!==200){res.destroy();return resolve({status:res.statusCode,text:""})}
      res.on("data",part=>{size+=part.length;if(size>max){res.destroy();resolve({status:200,text:""})}else parts.push(part)});
      res.on("end",()=>resolve({status:200,text:Buffer.concat(parts).toString("utf8")}));
      res.on("error",reject);
    });
    const timer=setTimeout(()=>req.destroy(new Error("timeout")),5000);
    req.on("close",()=>clearTimeout(timer));req.on("error",reject);
  });
}

export function createServer(config){
  const {db}=openDatabase(config.database);
  const env={DB:db,fetchMetadata,KASSENTRA_LINUX_READ_MODE:"release",...config.env,localPolls:new Set()};
  // C326: the newest device service bundle for "Update the service" in the owner's app (self-hosted server only).
  const bundles=config.bundle_dir||join(homedir(),".config","kassentra-idc-server","bundles");
  env.deviceBundle=deviceBundles(bundles);
  if(!/^https:\/\//.test(env.IDC_PUBLIC_ORIGIN||""))throw new Error("env.IDC_PUBLIC_ORIGIN must be the public https origin");
  return http.createServer(async(req,res)=>{
    try{
      if(!req.url.startsWith("/")){res.writeHead(400).end();return}
      const controller=new AbortController();
      res.once("close",()=>controller.abort());
      const response=await entry.fetch(await toRequest(req,env.IDC_PUBLIC_ORIGIN,controller.signal),env);
      if(res.destroyed)return;
      const headers={};response.headers.forEach((v,k)=>{headers[k]=k in headers?headers[k]+", "+v:v});
      res.writeHead(response.status,headers);
      if(response.body)for await(const c of response.body)res.write(c);
      res.end();
    }catch(e){
      if(!res.headersSent)res.writeHead(e.status||500,{"Content-Type":"application/json"});
      res.end(JSON.stringify({error:e.status===413?"too_large":"server_error"}));
      if(!e.status)console.error("IDC_SERVER_ERROR",e?.message);
    }
  });
}

export function loadConfig(file){
  const st=statSync(file);
  if((st.mode&0o077)!==0||st.uid!==process.getuid()){console.error("config must be private (0600) and owned by this user");process.exit(2)}
  const config=JSON.parse(readFileSync(file,"utf8"));
  if(!config.env.IDC_DATA_KEY){
    const tmp=file+".new";
    writeFileSync(tmp,"",{flag:"wx",mode:0o600});
    try{
      // Another startup may have completed between the read and exclusive creation.
      const latest=JSON.parse(readFileSync(file,"utf8"));
      if(latest.env.IDC_DATA_KEY){unlinkSync(tmp);return latest}
      latest.env.IDC_DATA_KEY=randomBytes(32).toString("base64");
      writeFileSync(tmp,JSON.stringify(latest)+"\n",{flush:true});
      renameSync(tmp,file);
      return latest;
    }catch(e){unlinkSync(tmp);throw e}
  }
  return config;
}

if(process.argv[1]===fileURLToPath(import.meta.url)){
  const file=process.argv[2];
  if(!file){console.error("usage: node.mjs CONFIG.json");process.exit(2)}
  const config=loadConfig(file);
  const port=config.listen_port||8787;
  createServer(config).listen(port,"127.0.0.1",()=>console.log("IDC_SERVER_LISTENING 127.0.0.1:"+port));
}
