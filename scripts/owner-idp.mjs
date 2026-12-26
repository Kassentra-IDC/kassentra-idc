// Single-owner authorization service, powered by the established oidc-provider
// library. No custom OAuth grants or token minting. Do not expose before acceptance.
import { readFileSync,lstatSync } from 'node:fs';
import { createServer } from 'node:https';
import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { openStore } from './owner-idp-store.mjs';
import { pickLanguage, translator } from '../plugin/sites-adapter/server/i18n.js';
process.umask(0o077);
const [entry, configPath]=process.argv.slice(2);
const {default:Provider,errors}=await import(pathToFileURL(entry));
const cfg=JSON.parse(readFileSync(configPath,'utf8'));
const dir=lstatSync(cfg.state_dir);
if(!dir.isDirectory()||(dir.mode&0o077)!==0)throw Error('private state directory required');
function privateRead(path){const s=lstatSync(path);if(!s.isFile()||(s.mode&0o077)!==0||s.size>65536)throw Error('private regular state file required');return readFileSync(path,'utf8');}
const owner=JSON.parse(privateRead(join(cfg.state_dir,'owner.json')));
const secret=privateRead(join(cfg.state_dir,'introspection.secret')).trim();
const issuer=new URL(cfg.issuer), resource=new URL(cfg.resource);
if(issuer.protocol!=='https:'||issuer.pathname!=='/'||issuer.href!==cfg.issuer+'/'||resource.protocol!=='https:'||
   resource.username||resource.password||resource.search||resource.hash||!Number.isInteger(cfg.port)||cfg.port<1024||cfg.port>65535)
  throw Error('invalid HTTPS issuer/resource or loopback port');
const client=cfg.client_id;
if(typeof client!=='string'||!client||client.length>256||client===cfg.introspection_client_id)throw Error('invalid or overlapping client IDs');
const redirect=new URL(cfg.redirect_uri);
if(redirect.protocol!=='https:'&&!(redirect.protocol==='http:'&&redirect.hostname==='127.0.0.1'))throw Error('invalid client redirect');
const store=openStore(join(cfg.state_dir,'oidc.sqlite'));
const provider=new Provider(cfg.issuer,{
  adapter:store.Adapter,
  jwks:owner.jwks,
  cookies:{keys:owner.cookies,short:{httpOnly:true,secure:true,sameSite:'lax'},long:{httpOnly:true,secure:true,sameSite:'lax'}},
  clients:[
    {client_id:client,redirect_uris:[cfg.redirect_uri],response_types:['code'],grant_types:['authorization_code','refresh_token'],token_endpoint_auth_method:'none'},
    {client_id:cfg.introspection_client_id,client_secret:secret,response_types:[],grant_types:['client_credentials'],token_endpoint_auth_method:'client_secret_basic'}
  ],
  features:{
    devInteractions:{enabled:false},clientCredentials:{enabled:true},
    introspection:{enabled:true,allowedPolicy:async(_ctx,c)=>c.clientId===cfg.introspection_client_id},
    revocation:{enabled:true},
    resourceIndicators:{enabled:true,getResourceServerInfo:async(_ctx,r)=>{
      if(r!==cfg.resource)throw new errors.InvalidTarget('unknown resource');
      return {scope:'kassentra.read',audience:cfg.resource,accessTokenTTL:300,accessTokenFormat:'opaque'};
    }}
  },
  pkce:{required:()=>true},
  ttl:{AccessToken:300,AuthorizationCode:60,RefreshToken:86400,Session:900,Interaction:300,Grant:86400},
  interactions:{url:(_ctx,i)=>'/interaction/'+i.uid},
  findAccount:async(_ctx,id)=>id===owner.subject?{accountId:id,claims:async()=>({sub:id})}:undefined
});
const scryptAsync=promisify(scrypt);
const digest=Buffer.from(owner.hash,'hex'), salt=Buffer.from(owner.salt,'hex');
if(digest.length!==32||salt.length!==32)throw Error('invalid provisioned state');
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const headers={'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Pragma':'no-cache','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",'Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'};
function page(res,status,body,tr=translator('en')){res.writeHead(status,headers);res.end('<!doctype html><html lang="'+tr.lang+'" dir="'+tr.dir+'"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Kassentra IDC</title><style>body{font:16px system-ui;max-width:32rem;margin:15vh auto;padding:1rem}input,button{padding:.8rem;margin:.4rem 0;max-width:100%}label{display:block}button{cursor:pointer}</style><main><h1>Kassentra IDC</h1>'+body+'</main></html>');}
function form(d,nonce,error='',tr=translator('en')){
  const action='/interaction/'+esc(d.uid);
  const hidden='<input type="hidden" name="csrf" value="'+esc(nonce)+'">';
  if(d.prompt.name==='login')return '<p>'+tr('login.title')+'</p>'+ (error?'<p>'+esc(error)+'</p>':'')+'<form method="post" action="'+action+'">'+hidden+'<label>'+tr('idp.password')+' <input type="password" name="password" autocomplete="current-password" maxlength="256" required></label><button name="decision" value="login">'+tr('login.submit')+'</button></form>';
  if(d.prompt.name==='consent')return '<p>'+tr('idp.client',{client:esc(d.params.client_id)})+'</p><p>'+tr('idp.scope')+'</p><p>'+tr('idp.resource',{resource:esc(cfg.resource)})+'</p><form method="post" action="'+action+'">'+hidden+'<button name="decision" value="allow">'+tr('allow')+'</button><button name="decision" value="deny">'+tr('deny')+'</button></form>';
  throw Error('unsupported interaction');
}
function fresh(uid){const nonce=randomBytes(32).toString('hex');store.db.prepare('INSERT INTO form_nonce(uid,nonce,expires) VALUES(?,?,?) ON CONFLICT(uid) DO UPDATE SET nonce=excluded.nonce,expires=excluded.expires').run(uid,nonce,store.now()+300);return nonce;}
async function readForm(req){if(req.headers['content-type']?.split(';')[0]!=='application/x-www-form-urlencoded')throw Error('invalid form type');let size=0;const chunks=[];for await(const chunk of req){size+=chunk.length;if(size>4096)throw Error('form too large');chunks.push(chunk);}const f=new URLSearchParams(Buffer.concat(chunks).toString('utf8'));for(const key of new Set(f.keys()))if(f.getAll(key).length!==1)throw Error('duplicate field');return f;}
let checking=false;
const callback=provider.callback();
const server=createServer({cert:readFileSync(cfg.cert),key:privateRead(cfg.key),maxHeaderSize:16384},async(req,res)=>{
  // Only direct trusted loopback TLS during this acceptance; no proxy-header trust.
  if(req.headers.host!==issuer.host&&req.headers.host!==('127.0.0.1:'+cfg.port)){res.writeHead(403);res.end();return;}
  if(!/^\/interaction\/[A-Za-z0-9_-]+$/.test(req.url??'')){return callback(req,res);}
  const tr=translator(pickLanguage(req.headers['accept-language']));
  try{
    const d=await provider.interactionDetails(req,res);
    if(d.params.client_id!==client){page(res,403,'<p>'+tr('idp.client_denied')+'</p>',tr);return;}
    if(req.method==='GET'){page(res,200,form(d,fresh(d.uid),'',tr),tr);return;}
    if(req.method!=='POST'||req.headers.origin!==issuer.origin){page(res,403,'<p>'+tr('idp.request_denied')+'</p>',tr);return;}
    const f=await readForm(req),nonce=f.get('csrf')??'';
    const valid=store.db.prepare('DELETE FROM form_nonce WHERE uid=? AND nonce=? AND expires>?').run(d.uid,nonce,store.now());
    if(valid.changes!==1){page(res,403,'<p>'+tr('idp.invalid_form')+'</p>',tr);return;}
    if(d.prompt.name==='login'&&f.get('decision')==='login'){
      const attempts=store.db.prepare('SELECT count(*) n FROM failures WHERE time>?').get(store.now()-300).n;
      if(attempts>=6||checking){page(res,429,'<p>'+tr('idp.too_many')+'</p>',tr);return;}
      const pass=f.get('password')??'';
      if(Buffer.byteLength(pass)>256||Buffer.byteLength(pass)<1){page(res,400,'<p>'+tr('idp.bad_password')+'</p>',tr);return;}
      checking=true;
      let ok;
      try{const candidate=await scryptAsync(pass,salt,32,{N:32768,r:8,p:1,maxmem:64*1024*1024});ok=timingSafeEqual(candidate,digest);}finally{checking=false;}
      if(!ok){store.db.prepare('INSERT INTO failures(time) VALUES(?)').run(store.now());page(res,401,form(d,fresh(d.uid),tr('idp.wrong_password'),tr),tr);return;}
      store.db.exec('DELETE FROM failures');
      await provider.interactionFinished(req,res,{login:{accountId:owner.subject}},{mergeWithLastSubmission:false});return;
    }
    if(d.prompt.name==='consent'&&f.get('decision')==='deny'){await provider.interactionFinished(req,res,{error:'access_denied',error_description:'Owner denied consent'},{mergeWithLastSubmission:false});return;}
    if(d.prompt.name==='consent'&&f.get('decision')==='allow'&&d.session?.accountId===owner.subject){
      const grant=d.grantId?await provider.Grant.find(d.grantId):new provider.Grant({accountId:owner.subject,clientId:client});
      const details=d.prompt.details;
      if(details.missingOIDCScope)grant.addOIDCScope(details.missingOIDCScope.join(' '));
      if(details.missingOIDCClaims)grant.addOIDCClaims(details.missingOIDCClaims);
      for(const [r,scopes] of Object.entries(details.missingResourceScopes??{})){
        if(r!==cfg.resource||scopes.some(x=>x!=='kassentra.read'))throw Error('unexpected grant');
        grant.addResourceScope(r,scopes.join(' '));
      }
      await provider.interactionFinished(req,res,{consent:{grantId:await grant.save()}},{mergeWithLastSubmission:true});return;
    }
    page(res,403,'<p>'+tr('idp.request_denied')+'</p>',tr);
  }catch{if(!res.headersSent)page(res,400,'<p>'+tr('idp.invalid_session')+'</p>',tr);else res.end();}
});
server.requestTimeout=10000;server.headersTimeout=5000;server.keepAliveTimeout=3000;
server.listen(cfg.port,'127.0.0.1',()=>console.log('OWNER_IDP_READY'));
process.on('SIGINT',()=>server.close(()=>{store.close();process.exit(0);}));
