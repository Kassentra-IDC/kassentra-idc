#!/usr/bin/env node
// Local administration of a self-hosted IDC server (runs on the server machine itself; whoever
// can run this already controls the database file).
//   node server/admin.mjs CONFIG.json register-local-device IDENTITY.json LABEL
//   node server/admin.mjs CONFIG.json register-device DEVICE_ID DIGEST LABEL
//   node server/admin.mjs CONFIG.json apps                 # connected AI apps
//   node server/admin.mjs CONFIG.json revoke-app NAME      # revoke all tokens of an app
import {readFileSync} from "node:fs";
import {openDatabase} from "./node.mjs";
import {DeviceRegistry,deviceDigest} from "../worker/device-scope.js";
import {sha256} from "./entry.js";
const [cfgFile,cmd,...args]=process.argv.slice(2);
const config=JSON.parse(readFileSync(cfgFile,"utf8"));
const {db,sqlite}=openDatabase(config.database);
const owner=await sha256(config.env?.IDC_OWNER_NAME||"owner");
if(cmd==="register-local-device"){
  const ident=JSON.parse(readFileSync(args[0],"utf8"));
  const label=args[1]||"device";
  if(!/^[\p{L}\p{N} ._()-]{1,40}$/u.test(label))throw new Error("bad label");
  await new DeviceRegistry(db).register(owner,ident.device_id,await deviceDigest(ident.credential));
  await db.prepare("INSERT OR REPLACE INTO stage1b_device_labels(device,owner,label) VALUES(?,?,?)").bind(ident.device_id,owner,label).run();
  console.log("REGISTERED "+ident.device_id+" "+label);
}else if(cmd==="register-device"){
  // Remote machine: only its device_id and credential digest (sha256 "kassentra-device-v1:"+credential) leave it.
  const [device,digest,label]=args;
  if(!/^[0-9a-f-]{36}$/.test(device||"")||!/^[0-9a-f]{64}$/.test(digest||"")||!/^[\p{L}\p{N} ._()-]{1,40}$/u.test(label||""))throw new Error("usage: register-device DEVICE_ID DIGEST LABEL");
  await new DeviceRegistry(db).register(owner,device,digest);
  await db.prepare("INSERT OR REPLACE INTO stage1b_device_labels(device,owner,label) VALUES(?,?,?)").bind(device,owner,label).run();
  console.log("REGISTERED "+device+" "+label);
}else if(cmd==="issue-bridge"){
  // Long-lived access token for the ChatGPT-hosted bridge site; written 0600 to a file, never printed.
  const {writeFileSync}=await import("node:fs");
  const out=args[0];if(!out)throw new Error("usage: issue-bridge OUTFILE");
  const id="idc-bridge-chatgpt",now=Date.now();
  if(!sqlite.prepare("SELECT 1 FROM idc_oauth_clients WHERE id=?").get(id))
    sqlite.prepare("INSERT INTO idc_oauth_clients(id,name,redirect_uris,secret_digest,created) VALUES(?,?,?,NULL,?)").run(id,"ChatGPT (мост)","[]",now);
  const token=Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
  sqlite.prepare("INSERT INTO idc_oauth_tokens(digest,kind,client,owner,expires,created) VALUES(?,'access',?,?,?,?)").run(await sha256(token),id,config.env?.IDC_OWNER_NAME||"owner",now+365*86400_000,now);
  writeFileSync(out,token+"\n",{mode:0o600,flag:"wx"});
  console.log("BRIDGE_TOKEN_WRITTEN "+out+" (valid 365 days; revoke with: revoke-app \"ChatGPT (мост)\")");
}else if(cmd==="apps"){
  for(const r of sqlite.prepare("SELECT c.name,count(t.digest) AS live FROM idc_oauth_clients c LEFT JOIN idc_oauth_tokens t ON t.client=c.id AND t.revoked=0 AND t.expires>? GROUP BY c.id ORDER BY c.created").all(Date.now()))console.log("APP "+r.name+" live_tokens="+r.live);
}else if(cmd==="revoke-app"){
  const r=sqlite.prepare("UPDATE idc_oauth_tokens SET revoked=1 WHERE client IN (SELECT id FROM idc_oauth_clients WHERE name=?)").run(args[0]);
  console.log("REVOKED "+r.changes);
}else{console.error("usage: admin.mjs CONFIG register-local-device IDENTITY LABEL | apps | revoke-app NAME");process.exit(2)}
sqlite.close();
