// Owner-local provisioning only. Password comes from stdin, never argv/output.
import { mkdirSync, writeFileSync, statSync, readFileSync } from 'node:fs';
import { randomBytes, scryptSync, generateKeyPairSync } from 'node:crypto';
import { join } from 'node:path';
process.umask(0o077);
const dir=process.argv[2];
if(!dir)throw Error('usage: owner-idp-init.mjs PRIVATE_NEW_DIRECTORY');
const password=readFileSync(0,'utf8').replace(/\r?\n$/,'');
if(Buffer.byteLength(password)<16||Buffer.byteLength(password)>256||/[\r\n\u0000]/.test(password))throw Error('Use a unique passphrase of 16–256 UTF-8 bytes');
mkdirSync(dir,{mode:0o700});
const salt=randomBytes(32);
const hash=scryptSync(password,salt,32,{N:32768,r:8,p:1,maxmem:64*1024*1024});
const {privateKey}=generateKeyPairSync('rsa',{modulusLength:3072});
const signingKey={...privateKey.export({format:'jwk'}),kid:randomBytes(16).toString('hex'),use:'sig',alg:'RS256'};
writeFileSync(join(dir,'owner.json'),JSON.stringify({subject:randomBytes(32).toString('hex'),salt:salt.toString('hex'),hash:hash.toString('hex'),cookies:[randomBytes(32).toString('hex')],jwks:{keys:[signingKey]}},{},2),{flag:'wx',mode:0o600});
writeFileSync(join(dir,'introspection.secret'),randomBytes(32).toString('hex'),{flag:'wx',mode:0o600});
if((statSync(dir).mode&0o077)!==0)throw Error('private directory required');
console.log('Owner state initialized; no credentials printed.');
