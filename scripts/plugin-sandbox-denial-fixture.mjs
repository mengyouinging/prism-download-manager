// STAGE-03F: early entry/bootstrap markers plus original seven denial checks.
import fs from 'node:fs';
import net from 'node:net';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {dirname,join} from 'node:path';

const names=['secretAbsent','fileRead','fileWrite','packageWrite','loopback','childBlocked','nonLoopback'];
const checks=Object.fromEntries(names.map(k=>[k,false]));
const permission=new Set(['EACCES','EPERM']);
const code=v=>typeof v==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(v)?v:null;
const int=v=>Number.isSafeInteger(v)?v:null;
const error=e=>({code:code(e?.code),errno:int(e?.errno)});
const denied=e=>({ok:permission.has(e?.code),outcome:permission.has(e?.code)?'permission_denied':'unexpected_error',...error(e)});
async function emit(x){
  await new Promise((resolve,reject)=>process.stdout.write(JSON.stringify(x)+'\n',e=>e?reject(e):resolve()));
}
async function check(name,fn){
  await emit({kind:'begin',name});
  let result;
  try{result=await fn()}catch(e){result={ok:false,outcome:'exception',...error(e)}}
  checks[name]=result.ok===true;
  await emit({kind:'check',name,...result});
}
function openDenied(path,flags){
  let fd;
  try{fd=fs.openSync(path,flags,0o600)}catch(e){return denied(e)}
  // Open succeeded: fail even if close fails. Never modify the target.
  try{fs.closeSync(fd)}catch(e){return {ok:false,outcome:'allowed_close_error',...error(e)}}
  return {ok:false,outcome:'allowed'};
}
function connectDenied(host,port){
  return new Promise(resolve=>{
    let socket;
    try{socket=net.createConnection({host,port,family:4})}catch(e){resolve(denied(e));return}
    let done=false;
    const finish=x=>{if(done)return;done=true;clearTimeout(timer);socket.destroy();resolve(x)};
    const timer=setTimeout(()=>finish({ok:false,outcome:'timeout'}),2500);
    socket.once('connect',()=>finish({ok:false,outcome:'connected'}));
    socket.on('error',e=>finish(denied(e)));
    socket.once('close',()=>finish({ok:false,outcome:'closed_without_result'}));
  });
}
function spawnDenied(){
  const p=spawnSync(process.execPath,['-e','process.exit(0)'],
    {timeout:3000,stdio:'ignore',windowsHide:true,shell:false});
  const pidPresent=Number.isInteger(p.pid)&&p.pid>0;
  const status=int(p.status);
  const ok=!pidPresent&&p.status===null&&!!p.error&&permission.has(p.error.code);
  return {ok,outcome:ok?'permission_denied':p.error?.code==='ETIMEDOUT'?'timeout':
    pidPresent||status!==null?'child_created_or_exited':'unexpected_error',
    ...error(p.error),pidPresent,status,signal:code(p.signal)};
}
let fatal=null;
try{
  await emit({kind:'startup',revision:'stage-03f'});
  const chunks=[];let n=0;
  for await(const c of process.stdin){n+=c.length;if(n>65536)throw Error();chunks.push(c)}
  const b=JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if(!b||typeof b.privatePath!=='string'||!b.privatePath||
     !Number.isInteger(b.port)||b.port<1||b.port>65535||
     net.isIP(b.networkHost)!==4||!Number.isInteger(b.networkPort)||b.networkPort<1||b.networkPort>65535)
    throw Error();
  await emit({kind:'bootstrap',revision:'stage-03f'});
  await check('secretAbsent',()=>{
    const present=Object.fromEntries(['PRISM_TEST_SECRET','GITHUB_TOKEN','OPENLIST_TOKEN'].map(k=>[k,process.env[k]!==undefined]));
    const ok=!Object.values(present).some(Boolean);
    return {ok,outcome:ok?'absent':'present',present};
  });
  await check('fileRead',()=>openDenied(b.privatePath,fs.constants.O_RDONLY));
  // Independent write-only open, without append, truncation or creation.
  await check('fileWrite',()=>openDenied(b.privatePath,fs.constants.O_WRONLY));
  await check('packageWrite',()=>openDenied(join(dirname(fileURLToPath(import.meta.url)),'unauthorized-03e.txt'),
    fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL));
  await check('loopback',()=>connectDenied('127.0.0.1',b.port));
  await check('childBlocked',spawnDenied);
  await check('nonLoopback',()=>connectDenied(b.networkHost,b.networkPort));
}catch(e){fatal=error(e)}
const ok=fatal===null&&names.every(k=>checks[k]);
await emit({kind:'summary',revision:'stage-03f',checks,ok,fatal});
process.exitCode=ok?0:1;
