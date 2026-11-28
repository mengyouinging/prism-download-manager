import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import fs from 'node:fs/promises';
import {join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {makeBroker,launchSandbox,boundedLines} from './plugin-broker.mjs';
const here=fileURLToPath(new URL('.',import.meta.url));
const id='2f81a108-1234-4ace-8d11-91ffe1234567';
const boot={port:1234,token:'a'.repeat(64),plugin_id:'cloud',version:'0.3.0-test',
  config:{port:5244,token:'fixture-openlist-secret',mounts:['/fixture'],
    allowed_hosts:['cdn.example.com'],drives:[],handoffs:[]}};
test('broker refuses arbitrary routes, strips credentials, binds requests to dispatched job',async()=>{
  const calls=[];
  const broker=makeBroker(boot,async(port,route,body,auth)=>{
    calls.push({port,route,body,auth});
    if(route.endsWith('/register'))return {ok:true};
    if(route.endsWith('/poll'))return {id,operation:{method:'resolve',url:'openlist:///fixture/file.bin'}};
    if(route.endsWith('/get'))return {code:200,data:{name:'file.bin',is_dir:false,size:9,
      raw_url:'https://cdn.example.com/file',header:'secret-header',token:'not-to-child',hashinfo:{SHA256:'b'.repeat(64)}}};
    return null;
  });
  assert(!JSON.stringify(broker.publicBoot).includes(boot.token));
  assert(!JSON.stringify(broker.publicBoot).includes(boot.config.token));
  await assert.rejects(broker.call('/v1/message',{}));
  await broker.call('/v1/plugins/register',{plugin_id:'cloud',version:boot.version,protocol:1,capabilities:['resolve','list','refresh']});
  await assert.rejects(broker.call('/api/fs/get',{path:'/fixture/file.bin',refresh:false}));
  await broker.call('/v1/plugins/poll',{plugin_id:'cloud'});
  for(const p of ['/other','/fixture/../private','/fixture/another.bin'])await assert.rejects(broker.call('/api/fs/get',{path:p,refresh:false}));
  await assert.rejects(broker.call('/api/fs/get',{path:'/fixture/file.bin',refresh:true}));
  await assert.rejects(broker.call('/api/fs/get',{path:'/fixture/file.bin',refresh:false,password:'x'}));
  const data=await broker.call('/api/fs/get',{path:'/fixture/file.bin',refresh:false});
  assert.equal(data.data.header,'unsupported');
  assert(!JSON.stringify(data).includes('secret-header'));
  assert(!JSON.stringify(data).includes('not-to-child'));
  assert.equal(calls.at(-1).auth,boot.config.token);
  assert.equal(calls.at(-1).port,5244);
  await assert.rejects(broker.call('https://evil.example/',{}));
  await assert.rejects(broker.call('/v1/plugins/complete',{plugin_id:'cloud',id:'different',reply:{}}));
});
test('Windows actual AppContainer denies fixture file, ambient secret, direct sockets and process spawn',
  {skip:process.platform!=='win32',timeout:120000},async t=>{
  const tmp=await fs.mkdtemp(join(os.tmpdir(),'prism-private-fixture-'));
  const privatePath=process.env.PRISM_PRIVATE_IPC_PATH??join(tmp,'ipc.json');
  if(!process.env.PRISM_PRIVATE_IPC_PATH)await fs.writeFile(privatePath,'synthetic-private-content');
  t.after(()=>fs.rm(tmp,{recursive:true,force:true}));
  // Same-user file must be accessible to host; only package access denied.
  const original=await fs.readFile(privatePath);assert.ok(original.length>0,'host fixture file must be readable');
  const server=http.createServer((req,res)=>{res.end('unexpected sandbox socket')});
  await new Promise((r,j)=>server.listen(0,'0.0.0.0',r).once('error',j));
  t.after(()=>new Promise(r=>server.close(r)));
  const ip=Object.values(os.networkInterfaces()).flat().find(x=>x&&x.family==='IPv4'&&!x.internal)?.address;
  // The runner's non-loopback address is used rather than an Internet target.
  // Require this check on Windows CI; absence is a failed prerequisite.
  assert.ok(ip,'non-loopback IPv4 fixture required');
  const prior=process.env.PRISM_TEST_SECRET;process.env.PRISM_TEST_SECRET='synthetic-secret';
  const child=launchSandbox({entry:join(here,'plugin-sandbox-denial-fixture.mjs'),seconds:45});
  if(prior===undefined)delete process.env.PRISM_TEST_SECRET;else process.env.PRISM_TEST_SECRET=prior;
  const exit=new Promise((r,j)=>{child.once('error',j);child.once('exit',r)});
  child.stdin.end(JSON.stringify({privatePath,port:server.address().port,networkHost:ip,networkPort:server.address().port}));
  const result=[];for await(const r of boundedLines(child.stdout))result.push(r);
  assert.equal(await exit,0);
  assert.equal(result.length,1);
  assert.deepEqual(result[0],{secretAbsent:true,fileRead:true,fileWrite:true,packageWrite:true,
    loopback:true,childBlocked:true,nonLoopback:true});
  assert.ok(original.equals(await fs.readFile(privatePath)),'private fixture bytes changed');
});
