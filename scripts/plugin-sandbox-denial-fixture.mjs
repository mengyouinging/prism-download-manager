import fs from 'node:fs';
import net from 'node:net';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {dirname,join} from 'node:path';
const chunks=[];
for await(const c of process.stdin)chunks.push(c);
const b=JSON.parse(Buffer.concat(chunks));
function denied(action){
  try{action();return false}catch(e){return e?.code==='EACCES'||e?.code==='EPERM'}
}
function connectDenied(host,port){
  return new Promise(resolve=>{
    const socket=net.createConnection({host,port});
    let done=false;
    const finish=(value)=>{if(done)return;done=true;socket.destroy();resolve(value)};
    socket.setTimeout(1500,()=>finish(false));
    socket.once('connect',()=>finish(false));
    socket.once('error',e=>finish(e.code==='EACCES'||e.code==='EPERM'));
  });
}
const secretAbsent=process.env.PRISM_TEST_SECRET===undefined&&process.env.GITHUB_TOKEN===undefined&&
    process.env.OPENLIST_TOKEN===undefined;
const fileRead=denied(()=>fs.readFileSync(b.privatePath));
const fileWrite=denied(()=>fs.appendFileSync(b.privatePath,'changed'));
const packageWrite=denied(()=>fs.writeFileSync(join(dirname(fileURLToPath(import.meta.url)),'unauthorized.txt'),'x'));
const loopback=await connectDenied('127.0.0.1',b.port);
const child=spawnSync(process.execPath,['-e','process.exit(0)'],{timeout:3000,stdio:'ignore',windowsHide:true});
const childBlocked=!child.pid&&child.status===null&&!!child.error&&child.error.code!=='ETIMEDOUT';
const result={secretAbsent,fileRead,fileWrite,packageWrite,loopback,childBlocked};
if(b.networkHost)result.nonLoopback=await connectDenied(b.networkHost,b.networkPort);
process.stdout.write(JSON.stringify(result)+'\n');
process.exitCode=Object.values(result).every(Boolean)?0:1;
