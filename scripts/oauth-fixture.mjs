// TEST ONLY: real oidc-provider library with synthetic accounts and automatic
// fixture-only login/consent. Never deploy this file or use real credentials.
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const [entry, configPath] = process.argv.slice(2);
const { default: Provider } = await import(pathToFileURL(entry));
const cfg = JSON.parse(readFileSync(configPath));
const accounts = new Set(['alice', 'bob', 'mallory']);
const provider = new Provider(cfg.issuer, {
  clients: [
    { client_id:'fixture-client', redirect_uris:[cfg.redirect], response_types:['code'],
      grant_types:['authorization_code'], token_endpoint_auth_method:'none' },
    { client_id:'unapproved-client', redirect_uris:[cfg.redirect], response_types:['code'],
      grant_types:['authorization_code'], token_endpoint_auth_method:'none' },
    { client_id:'fixture-resource', client_secret:cfg.secret, response_types:[],
      grant_types:['client_credentials'], token_endpoint_auth_method:'client_secret_basic' }
  ],
  cookies:{ keys:[randomBytes(32).toString('hex')] },
  features:{
    devInteractions:{enabled:false},
    clientCredentials:{enabled:true},
    introspection:{enabled:true,allowedPolicy:async (_ctx,client)=>client.clientId==='fixture-resource'},
    revocation:{enabled:true},
    resourceIndicators:{enabled:true,getResourceServerInfo:async (_ctx,resource)=>{
      if (![cfg.resource,cfg.resource+'/other'].includes(resource)) throw new Error('invalid fixture resource');
      return {scope:'kassentra.read other.read',audience:resource,accessTokenTTL:60,accessTokenFormat:'opaque'};
    }},
  },
  pkce:{required:()=>true},
  interactions:{url:(_ctx,interaction)=>'/interaction/'+interaction.uid},
  findAccount:async (_ctx,accountId)=>accounts.has(accountId)?{accountId,claims:async()=>({sub:accountId})}:undefined,
});
provider.on("server_error", (_ctx,error)=>console.error("provider server error",String(error),error.error_description));
provider.on("introspection.error", (_ctx,error)=>console.error("introspection error",String(error),error.error_description));
const callback=provider.callback();
const server=createServer({key:readFileSync(cfg.key),cert:readFileSync(cfg.cert)},async(req,res)=>{
  if (!req.url.startsWith('/interaction/')) return callback(req,res);
  try {
    const details=await provider.interactionDetails(req,res);
    if(details.prompt.name==='login'){
      const accountId=details.params.login_hint;
      if(!accounts.has(accountId))throw new Error('unknown synthetic account');
      await provider.interactionFinished(req,res,{login:{accountId}},{mergeWithLastSubmission:false});
    }else if(details.prompt.name==='consent'){
      let grant=details.grantId?await provider.Grant.find(details.grantId):new provider.Grant({accountId:details.session.accountId,clientId:details.params.client_id});
      const d=details.prompt.details;
      if(d.missingOIDCScope)grant.addOIDCScope(d.missingOIDCScope.join(' '));
      if(d.missingOIDCClaims)grant.addOIDCClaims(d.missingOIDCClaims);
      for(const [resource,scopes] of Object.entries(d.missingResourceScopes||{}))grant.addResourceScope(resource,scopes.join(' '));
      await provider.interactionFinished(req,res,{consent:{grantId:await grant.save()}},{mergeWithLastSubmission:true});
    }else throw new Error('unhandled fixture interaction');
  }catch(e){console.error(String(e));res.statusCode=500;res.end('fixture error');}
});
server.listen(Number(new URL(cfg.issuer).port),'127.0.0.1',()=>console.log('OAUTH_FIXTURE_READY'));
process.on('SIGINT',()=>server.close(()=>process.exit(0)));
