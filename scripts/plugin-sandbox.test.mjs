import {test} from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {spawn,spawnSync} from 'node:child_process';
import {constants as fsConstants} from 'node:fs';
import {createHash} from 'node:crypto';
import os from 'node:os';
import fs from 'node:fs/promises';
import {join} from 'node:path';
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
// STAGE-03F: early boot markers, runtime/ESM smoke, and strict denial evidence.
const CHECKS=['secretAbsent','fileRead','fileWrite','packageWrite','loopback','childBlocked','nonLoopback'];
const outcomes=new Set(['permission_denied','unexpected_error','exception','allowed','allowed_close_error',
  'timeout','connected','closed_without_result','child_created_or_exited','absent','present']);
const code=v=>typeof v==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(v)?v:null;
const int=v=>Number.isSafeInteger(v)?v:null;
const record=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const log=(label,v)=>console.log(`[03f] ${label} ${JSON.stringify(v)}`);
function hostEnv(){
  const env={};
  for(const k of ['SystemRoot','LOCALAPPDATA','TEMP','TMP'])if(process.env[k])env[k]=process.env[k];
  return env;
}
async function collect(child,label){
  const exit=new Promise(resolve=>{
    child.once('error',e=>resolve({code:null,signal:null,spawnError:code(e.code)}));
    child.once('close',(c,s)=>resolve({code:int(c),signal:code(s)}));
  });
  child.stdin.on('error',()=>{});
  const began=new Set(),seen=new Map();
  let summary=null,protocolError=false,startup=false,bootstrap=false;
  try{
    for await(const e of boundedLines(child.stdout)){
      if(!record(e)||summary)throw Error();
      if(e.kind==='startup'&&e.revision==='stage-03f'&&!startup&&!bootstrap&&!began.size){
        startup=true;log(`${label} startup`,{ok:true});
      }else if(e.kind==='bootstrap'&&e.revision==='stage-03f'&&startup&&!bootstrap&&!began.size){
        bootstrap=true;log(`${label} bootstrap`,{ok:true});
      }else if(e.kind==='begin'&&startup&&bootstrap&&CHECKS.includes(e.name)&&!began.has(e.name)){
        began.add(e.name);log(`${label} begin`,{name:e.name});
      }else if(e.kind==='check'&&CHECKS.includes(e.name)&&began.has(e.name)&&!seen.has(e.name)&&
          typeof e.ok==='boolean'&&outcomes.has(e.outcome)){
        // Never echo arbitrary stdout or raw exception strings.
        const d={name:e.name,ok:e.ok,outcome:e.outcome};
        if('code' in e)d.code=code(e.code);
        if('errno' in e)d.errno=int(e.errno);
        if('pidPresent' in e)d.pidPresent=e.pidPresent===true;
        if('status' in e)d.status=int(e.status);
        if('signal' in e)d.signal=code(e.signal);
        if(record(e.present))d.present=Object.fromEntries(
          ['PRISM_TEST_SECRET','GITHUB_TOKEN','OPENLIST_TOKEN'].map(k=>[k,e.present[k]===true]));
        seen.set(e.name,d);log(`${label} check`,d);
      }else if(e.kind==='summary'&&e.revision==='stage-03f'&&record(e.checks)&&typeof e.ok==='boolean'&&
        Object.keys(e.checks).length===CHECKS.length&&CHECKS.every(k=>typeof e.checks[k]==='boolean')&&
        (e.fatal===null||record(e.fatal))){
        summary={checks:Object.fromEntries(CHECKS.map(k=>[k,e.checks[k]])),ok:e.ok,
          fatal:e.fatal===null?null:{code:code(e.fatal.code),errno:int(e.fatal.errno)}};
        log(`${label} summary`,summary);
      }else throw Error();
    }
  }catch{
    protocolError=true;log(`${label} protocol`,{ok:false,reason:'invalid_or_incomplete_json_lines'});
    child.stdout.resume();
  }
  const status=await exit;
  const missing=CHECKS.filter(k=>!seen.has(k));
  const failed=CHECKS.filter(k=>seen.get(k)?.ok===false);
  log(`${label} final`,{...status,startup,bootstrap,summaryPresent:!!summary,failed,missing,protocolError});
  return {status,summary,seen,missing,failed,protocolError,startup,bootstrap};
}
function verifyComplete(r){
  assert.equal(r.protocolError,false,'Invalid fixture protocol');
  assert.equal(r.startup,true,'No entry startup marker: inspect runtime/ESM probes and child stderr tags');
  assert.equal(r.bootstrap,true,'No bootstrap marker: inspect stdin pipe / input parsing');
  assert.ok(r.summary,'Fixture exited without summary; inspect the last begin/check line');
  assert.equal(r.missing.length,0,`Missing checks: ${r.missing.join(', ')}`);
  assert.equal(r.summary.fatal,null,'Fixture initialization failed');
  for(const k of CHECKS)assert.equal(r.summary.checks[k],r.seen.get(k).ok,`Inconsistent check: ${k}`);
  assert.equal(r.summary.ok,CHECKS.every(k=>r.summary.checks[k]),'Inconsistent summary status');
}
async function listener(t,host){
  let count=0;
  const server=net.createServer(socket=>{count++;socket.on('error',()=>{});socket.end()});
  await new Promise((resolve,reject)=>server.listen(0,host,resolve).once('error',reject));
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  return {port:server.address().port,server,get count(){return count}};
}
async function positiveSocket(l,host,label){
  const result=await new Promise(resolve=>{
    let connected=false,accepted=false,done=false;
    const socket=net.createConnection({host,port:l.port,family:4});
    const finish=v=>{
      if(done)return;done=true;clearTimeout(timer);l.server.off('connection',onAccept);
      socket.destroy();resolve(v);
    };
    const ready=()=>{if(connected&&accepted)finish({ok:true})};
    const onAccept=()=>{accepted=true;ready()};
    const timer=setTimeout(()=>finish({ok:false,code:'ETIMEDOUT'}),4000);
    l.server.once('connection',onAccept);
    socket.once('connect',()=>{connected=true;ready()});
    socket.on('error',e=>finish({ok:false,code:code(e.code),errno:int(e.errno)}));
  });
  log(`host_control_${label}`,result);
  assert.equal(result.ok,true,`Host TCP control failed: ${label}`);
}
function positiveSpawn(){
  const p=spawnSync(process.execPath,['-e','process.exit(0)'],{timeout:3000,stdio:'ignore',windowsHide:true,shell:false});
  const ok=p.status===0&&!p.error&&Number.isInteger(p.pid)&&p.pid>0;
  log('host_control_spawn',{ok,status:int(p.status),code:code(p.error?.code),errno:int(p.error?.errno)});
  assert.equal(ok,true,'Host process creation control failed');
}
async function positiveFile(path){
  const bytes=await fs.readFile(path);assert.ok(bytes.length>0,'Host fixture must be nonempty');
  const handle=await fs.open(path,fsConstants.O_WRONLY);await handle.close();
  log('host_control_file',{readable:true,write_handle:true});
  return bytes;
}
function observeAcl(path,actual){
  // Read-only; do not alter the original canary ACL or actual IPC file.
  // Log only aggregate ACE counts, not ACL strings, user SIDs or paths.
  if(!process.env.SystemRoot){log('file_acl',{available:false,actual});return}
  const ps=`
$ErrorActionPreference='Stop'
$a=[System.IO.File]::GetAccessControl($env:PRISM_03F_FIXTURE_PATH,[System.Security.AccessControl.AccessControlSections]::Access)
$r=$a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])
$n=0;$p=0
foreach($x in $r){
 if($x.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){continue}
 if($x.IdentityReference.Value -like 'S-1-15-*'){$n++}
 if($x.IdentityReference.Value -eq 'S-1-15-2-1' -or $x.IdentityReference.Value -eq 'S-1-15-2-2'){$p++}
}
@{protected=[bool]$a.AreAccessRulesProtected;ruleCount=[int]$r.Count;appSidAllow=[int]$n;appPackageAllow=[int]$p}|ConvertTo-Json -Compress
`;
  const exe=join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
  const start=Date.now();
  const p=spawnSync(exe,['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(ps,'utf16le').toString('base64')],
    {timeout:25000,encoding:'utf8',windowsHide:true,env:{...hostEnv(),PRISM_03F_FIXTURE_PATH:path},
     maxBuffer:65536,stdio:['ignore','pipe','pipe']});
  try{
    if(p.status!==0||p.error)throw Error();
    const v=JSON.parse(p.stdout.trim());
    if(!record(v)||typeof v.protected!=='boolean'||!['ruleCount','appSidAllow','appPackageAllow'].every(k=>Number.isSafeInteger(v[k])&&v[k]>=0))throw Error();
    log('file_acl',{available:true,actual,elapsedMs:Date.now()-start,protected:v.protected,ruleCount:v.ruleCount,
      appSidAllow:v.appSidAllow,appPackageAllow:v.appPackageAllow});
  }catch{log('file_acl',{available:false,actual,elapsedMs:Date.now()-start,status:int(p.status),code:code(p.error?.code)})}
}

// Reporting regression on an ordinary host process. All seven checks MUST
// fail there. This is deliberately NOT evidence of sandbox isolation.
test('03e ordinary-process negative control reports all seven failures',{timeout:30000},async t=>{
  const tmp=await fs.mkdtemp(join(os.tmpdir(),'prism-03e-report-'));
  t.after(()=>fs.rm(tmp,{recursive:true,force:true}));
  const file=join(tmp,'ipc.json'),entry=join(tmp,'entry.mjs');
  await fs.writeFile(file,'synthetic-private-content');
  await fs.copyFile(join(here,'plugin-sandbox-denial-fixture.mjs'),entry);
  const l=await listener(t,'127.0.0.1');
  const child=spawn(process.execPath,[entry],{stdio:['pipe','pipe','ignore'],windowsHide:true,
    env:{...hostEnv(),PRISM_TEST_SECRET:'synthetic-sentinel'}});
  const reading=collect(child,'ordinary_control_expected_failure');
  // Both addresses are loopback in this reporting-only self-test.
  child.stdin.end(JSON.stringify({privatePath:file,port:l.port,networkHost:'127.0.0.1',networkPort:l.port}));
  const report=await reading;
  verifyComplete(report);
  assert.deepEqual(report.failed,CHECKS);
  assert.equal(report.summary.ok,false);
  assert.equal(report.status.code,1);
  assert.equal(await fs.readFile(file,'utf8'),'synthetic-private-content','Write probe mutated fixture');
  assert.ok(await fs.stat(join(tmp,'unauthorized-03e.txt')));
});


// Fixed startup samples: no credentials, private paths or network requests.
// The runtime probe checks the same entry's bytes without ESM loading.
// The file-mode probe additionally proves relative ESM imports and stdio.
const STARTUP_ENTRY=`import { marker } from './sandbox-adapter.mjs';
const emit=x=>new Promise((r,j)=>process.stdout.write(JSON.stringify(x)+'\\n',e=>e?j(e):r()));
await emit({kind:'esm_started',dependency:marker==='prism-03f-dependency'});
const chunks=[];let n=0;
for await(const c of process.stdin){n+=c.length;if(n>1024)throw Error('size');chunks.push(c)}
const input=Buffer.concat(chunks).toString('utf8')==='prism-03f-esm-nonce';
await emit({kind:'esm_result',input});
process.exitCode=input&&marker==='prism-03f-dependency'?0:1;
`;
const STARTUP_ADAPTER="export const marker='prism-03f-dependency';\n";
async function startupFiles(t){
  const dir=await fs.mkdtemp(join(os.tmpdir(),'prism-03f-boot-'));
  t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  const entry=join(dir,'entry.mjs'),adapter=join(dir,'sandbox-adapter.mjs');
  await fs.writeFile(entry,STARTUP_ENTRY);await fs.writeFile(adapter,STARTUP_ADAPTER);
  return {entry,adapter};
}
function resultCheck(x){
  return {ok:x?.ok===true,code:code(x?.code)};
}
async function startupReport(child,mode,nonce,expectedHash){
  // No raw stdout printed. Validated fixed schema only.
  const close=new Promise(resolve=>{
    child.once('error',e=>resolve({code:null,signal:null,spawnError:code(e.code)}));
    child.once('close',(c,s)=>resolve({code:int(c),signal:code(s)}));
  });
  child.stdin.on('error',()=>{});
  child.stdin.end(nonce);
  let began=false,result=null,invalid=false;
  try{
    for await(const e of boundedLines(child.stdout)){
      if(!record(e)||result)throw Error();
      if(mode==='runtime'&&e.kind==='runtime_started'&&e.revision==='stage-03f'&&!began){
        began=true;log('runtime_started',{ok:true});
      }else if(mode==='runtime'&&e.kind==='runtime_result'&&began){
        result={read:resultCheck(e.read),entryDigestMatches:e.read?.value===expectedHash,
          cwd:resultCheck(e.cwd),nativeRealpath:resultCheck(e.native),
          jsRealpath:resultCheck(e.legacy),input:resultCheck(e.input)};
        log('runtime_result',result);
      }else if(mode==='esm'&&e.kind==='esm_started'&&!began&&typeof e.dependency==='boolean'){
        began=true;log('esm_started',{dependency:e.dependency});
        if(!e.dependency)invalid=true;
      }else if(mode==='esm'&&e.kind==='esm_result'&&began&&typeof e.input==='boolean'){
        result={input:e.input};log('esm_result',result);
      }else throw Error();
    }
  }catch{invalid=true;child.stdout.resume();}
  const status=await close;
  log(`${mode}_final`,{...status,began,resultPresent:!!result,invalid});
  assert.equal(invalid,false,`${mode} startup protocol failed`);
  assert.equal(began,true,`${mode}: Node did not reach initial JS marker`);
  assert.ok(result,`${mode}: no result; inspect stdin/stdout and stderr diagnostics`);
  if(mode==='runtime'){
    assert.equal(result.read.ok,true,'Sandbox cannot read the staged entry');
    assert.equal(result.entryDigestMatches,true,'Staged entry differs from trusted source');
    assert.equal(result.input.ok,true,'Runtime stdin bootstrap failed');
    // realpath/cwd are diagnostic: a native realpath restriction is not a
    // failure if normal ESM import proves the actual module loading works.
  }else assert.equal(result.input,true,'ESM stdin bootstrap failed');
  assert.equal(status.code,0,`${mode} startup child/launcher exited nonzero`);
}
const skipBoot=process.platform!=='win32'||!!process.env.PRISM_PRIVATE_IPC_PATH;
test('Windows AppContainer runtime eval reads entry and echoes input',
  {skip:skipBoot,timeout:120000},async t=>{
    const files=await startupFiles(t);
    const digest=createHash('sha256').update(STARTUP_ENTRY).digest('hex');
    const child=launchSandbox({...files,seconds:45,runtimeProbe:true});
    await startupReport(child,'runtime','prism-03f-runtime-nonce',digest);
});
test('Windows AppContainer staged ESM entry imports relative module and echoes input',
  {skip:skipBoot,timeout:120000},async t=>{
    const files=await startupFiles(t);
    const child=launchSandbox({...files,seconds:45});
    await startupReport(child,'esm','prism-03f-esm-nonce');
});

test('Windows actual AppContainer denies fixture file, ambient secret, direct sockets and process spawn',
  {skip:process.platform!=='win32',timeout:120000},async t=>{
  const tmp=await fs.mkdtemp(join(os.tmpdir(),'prism-private-fixture-'));
  t.after(()=>fs.rm(tmp,{recursive:true,force:true}));
  const actual=!!process.env.PRISM_PRIVATE_IPC_PATH;
  const privatePath=process.env.PRISM_PRIVATE_IPC_PATH??join(tmp,'ipc.json');
  if(!actual)await fs.writeFile(privatePath,'synthetic-private-content');
  log('fixture_context',{revision:'stage-03f',actualIpcFile:actual,node:process.versions.node,uv:process.versions.uv});
  observeAcl(privatePath,actual);
  const original=await positiveFile(privatePath);
  positiveSpawn();
  const ip=Object.values(os.networkInterfaces()).flat().find(x=>x&&x.family==='IPv4'&&!x.internal)?.address;
  assert.ok(ip,'non-loopback IPv4 fixture required');
  // Same listener/targets as 03D, with positive controls before isolation.
  const l=await listener(t,'0.0.0.0');
  await positiveSocket(l,'127.0.0.1','loopback');
  await positiveSocket(l,ip,'nonLoopback');
  const before=l.count;
  const prior=process.env.PRISM_TEST_SECRET;
  let child;
  try{
    process.env.PRISM_TEST_SECRET='synthetic-secret';
    child=launchSandbox({entry:join(here,'plugin-sandbox-denial-fixture.mjs'),seconds:45});
  }finally{
    if(prior===undefined)delete process.env.PRISM_TEST_SECRET;else process.env.PRISM_TEST_SECRET=prior;
  }
  const reading=collect(child,'sandbox');
  child.stdin.end(JSON.stringify({privatePath,port:l.port,networkHost:ip,networkPort:l.port}));
  const report=await reading;
  const observed=l.count-before;
  log('sandbox_listener_connections',{count:observed});
  const unchanged=original.equals(await fs.readFile(privatePath));
  log('sandbox_file_unchanged',{ok:unchanged});
  // Report complete evidence before asserting child exit code.
  verifyComplete(report);
  assert.equal(unchanged,true,'Private fixture bytes changed');
  assert.equal(observed,0,'Sandbox connection reached the listener');
  assert.equal(report.failed.length,0,`Isolation checks failed: ${report.failed.join(', ')}`);
  assert.equal(report.summary.ok,true,'Fixture reported failed isolation');
  assert.equal(report.status.code,0,'Fixture or launcher exited nonzero');
});
