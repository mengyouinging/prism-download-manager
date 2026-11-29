import {test} from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import {createInterface} from 'node:readline';
import {tlsFixture} from './plugin-sandbox-stage04b03b02-tls-fixture.mjs';
import {spawn,spawnSync} from 'node:child_process';
import {Readable,PassThrough} from 'node:stream';
import {constants as fsConstants} from 'node:fs';
import {createHash} from 'node:crypto';
import os from 'node:os';
import fs from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {makeBroker,launchSandbox,boundedLines,runBrokerSession,supervisedBootstrap,nativeClosureReport} from './plugin-broker.mjs';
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
// STAGE-03G: startup checks plus compound controlled TCP isolation evidence.
const CHECKS=['secretAbsent','fileRead','fileWrite','packageWrite','loopback','childBlocked','nonLoopback'];
const outcomes=new Set(['permission_denied','unexpected_error','exception','allowed','allowed_close_error',
  'timeout','connected','closed_without_result','child_created_or_exited','absent','present',
  'os_timeout_candidate','deadline_candidate']);
const code=v=>typeof v==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(v)?v:null;
const int=v=>Number.isSafeInteger(v)?v:null;
const record=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const log=(label,v)=>console.log(`[03g] ${label} ${JSON.stringify(v)}`);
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
      if(e.kind==='startup'&&e.revision==='stage-03g'&&!startup&&!bootstrap&&!began.size){
        startup=true;log(`${label} startup`,{ok:true});
      }else if(e.kind==='bootstrap'&&e.revision==='stage-03g'&&startup&&!bootstrap&&!began.size){
        bootstrap=true;log(`${label} bootstrap`,{ok:true});
      }else if(e.kind==='begin'&&startup&&bootstrap&&CHECKS.includes(e.name)&&!began.has(e.name)){
        began.add(e.name);log(`${label} begin`,{name:e.name});
      }else if(e.kind==='check'&&CHECKS.includes(e.name)&&began.has(e.name)&&!seen.has(e.name)&&
          typeof e.ok==='boolean'&&outcomes.has(e.outcome)){
        // Never echo arbitrary stdout or raw exception strings.
        const d={name:e.name,ok:e.ok,outcome:e.outcome};
        if('code' in e)d.code=code(e.code);
        if('errno' in e)d.errno=int(e.errno);
        for(const k of ['elapsedMs','deadlineMs','connectReturnedMs'])if(k in e)d[k]=int(e[k]);
        if('pidPresent' in e)d.pidPresent=e.pidPresent===true;
        if('status' in e)d.status=int(e.status);
        if('signal' in e)d.signal=code(e.signal);
        if(record(e.present))d.present=Object.fromEntries(
          ['PRISM_TEST_SECRET','GITHUB_TOKEN','OPENLIST_TOKEN'].map(k=>[k,e.present[k]===true]));
        seen.set(e.name,d);log(`${label} check`,d);
      }else if(e.kind==='summary'&&e.revision==='stage-03g'&&record(e.checks)&&typeof e.ok==='boolean'&&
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


async function nativeGuardReport(stream,quiet=false){
  if(!stream){
    log('native_guard',{ok:false,reason:'diagnostic_pipe_missing'});
    return false;
  }
  let n=0,tooLarge=false;
  const chunks=[];
  for await(const chunk of stream){
    const b=Buffer.from(chunk);
    n+=b.length;
    if(n<=256*1024&&!tooLarge)chunks.push(b);
    else tooLarge=true; // still drain to prevent pipe blockage
  }
  if(tooLarge){
    log('native_guard',{ok:false,reason:'diagnostic_limit',bytes:n});
    return false;
  }
  const lines=Buffer.concat(chunks).toString('utf8').split(/\r?\n/);
  // These are emitted by the trusted PowerShell/C# parent, not the sandbox
  // child's raw stderr. Only the known launcher prefix is forwarded.
  if(!quiet)for(const line of lines)if(line.startsWith('[sandbox] ')&&line.length<=1024)
    console.log(line);
  const matches=p=>lines.filter(x=>p.test(x)).length===1;
  const expectedPhase=phase=>matches(new RegExp(
    '^\\[sandbox\\] loopback_config_query phase='+phase+' win32=0$'))&&
    matches(new RegExp('^\\[sandbox\\] loopback_config phase='+phase+
      ' exemptions=\\d+ current_package_exempt=False valid=True cleanup_ok=True$'));
  const result={
    beforeResume:expectedPhase('before_resume'),
    afterExit:expectedPhase('after_exit'),
    marker:matches(/^\[sandbox\] loopback_policy_verified=true$/),
    token:matches(/^\[sandbox\] child_is_appcontainer=1$/)&&
      matches(/^\[sandbox\] child_capability_count=0$/)&&
      matches(/^\[sandbox\] child_package_sid_matches=True$/)
  };
  const ok=Object.values(result).every(Boolean);
  if(!quiet)log('native_guard',{...result,ok});
  return ok;
}

const TCP_DEADLINE_MS=2000;
function networkObservation(d){
  if(!d||d.ok!==true||d.deadlineMs!==TCP_DEADLINE_MS||
     !Number.isSafeInteger(d.elapsedMs)||d.elapsedMs<0)return false;
  if(d.outcome==='permission_denied')
    return d.code==='EPERM'||d.code==='EACCES';
  if(d.outcome==='os_timeout_candidate')
    return d.code==='ETIMEDOUT'&&Number.isSafeInteger(d.connectReturnedMs)&&
      d.connectReturnedMs>=0&&d.connectReturnedMs<=d.elapsedMs;
  if(d.outcome==='deadline_candidate')
    // Allow a few milliseconds of clock rounding / scheduler granularity,
    // but do not count a premature timer or an unreturned connect call.
    return d.elapsedMs>=TCP_DEADLINE_MS-5&&Number.isSafeInteger(d.connectReturnedMs)&&
      d.connectReturnedMs>=0&&d.connectReturnedMs<=d.elapsedMs&&
      (d.code===undefined||d.code===null);
  return false;
}
function compoundNetworkVerdict({observation,before,after,accepted,launcherOk}){
  // launcherOk includes token/SID/zero-capability verification, no loopback
  // exemption before resume and after exit, and checked cleanup.
  return before===true&&after===true&&accepted===0&&launcherOk===true&&networkObservation(observation);
}
test('03g TCP evidence policy accepts controlled silent drops but rejects false positives',()=>{
  const timer={ok:true,outcome:'deadline_candidate',deadlineMs:2000,elapsedMs:2001,connectReturnedMs:2};
  const osTimeout={...timer,outcome:'os_timeout_candidate',code:'ETIMEDOUT',elapsedMs:20968};
  const denied={...timer,outcome:'permission_denied',code:'EPERM',elapsedMs:1,connectReturnedMs:0};
  const good={before:true,after:true,accepted:0,launcherOk:true};
  for(const observation of [timer,osTimeout,denied])
    assert.equal(compoundNetworkVerdict({...good,observation}),true);
  for(const observation of [
    {...timer,elapsedMs:100}, {...timer,connectReturnedMs:null}, {...timer,deadlineMs:1},
    {...timer,outcome:'unexpected_error',code:'ECONNREFUSED'},
    {...timer,outcome:'unexpected_error',code:'ENETUNREACH'},
    {...timer,outcome:'connected'}, {...timer,outcome:'closed_without_result'},
    {...osTimeout,code:'UNKNOWN'}, {...timer,ok:false}, undefined
  ])assert.equal(compoundNetworkVerdict({...good,observation}),false);
  for(const bad of [{before:false},{after:false},{accepted:1},{launcherOk:false}])
    assert.equal(compoundNetworkVerdict({...good,...bad,observation:timer}),false);
});


test('03g native guard report requires both actual policy markers and token evidence',async()=>{
  const lines=[
    '[sandbox] child_is_appcontainer=1',
    '[sandbox] child_capability_count=0',
    '[sandbox] child_package_sid_matches=True',
    '[sandbox] loopback_config_query phase=before_resume win32=0',
    '[sandbox] loopback_config phase=before_resume exemptions=3 current_package_exempt=False valid=True cleanup_ok=True',
    '[sandbox] loopback_config_query phase=after_exit win32=0',
    '[sandbox] loopback_config phase=after_exit exemptions=3 current_package_exempt=False valid=True cleanup_ok=True',
    '[sandbox] loopback_policy_verified=true'
  ];
  const report=items=>nativeGuardReport(Readable.from([items.join('\r\n')+'\r\n']),true);
  assert.equal(await report(lines),true);
  assert.equal(await report(lines.filter(x=>!x.includes('after_exit'))),false);
  assert.equal(await report(lines.map(x=>x.replace('current_package_exempt=False','current_package_exempt=True'))),false);
  assert.equal(await report(lines.map(x=>x.replace('child_capability_count=0','child_capability_count=1'))),false);
  assert.equal(await report(lines.filter(x=>!x.includes('loopback_policy_verified'))),false);
});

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
  log('fixture_context',{revision:'stage-03g',actualIpcFile:actual,node:process.versions.node,uv:process.versions.uv});
  observeAcl(privatePath,actual);
  const original=await positiveFile(privatePath);
  positiveSpawn();
  const ip=Object.values(os.networkInterfaces()).flat().find(x=>x&&x.family==='IPv4'&&!x.internal)?.address;
  assert.ok(ip,'non-loopback IPv4 fixture required');
  // Independent same-host IPv4 listeners, with identical endpoints used
  // for both ordinary host controls and sandbox attempts.
  const local=await listener(t,'127.0.0.1');
  const other=await listener(t,ip);
  await positiveSocket(local,'127.0.0.1','loopback_before');
  await positiveSocket(other,ip,'nonLoopback_before');
  const before={loopback:local.count,nonLoopback:other.count};
  const prior=process.env.PRISM_TEST_SECRET;
  let child;
  try{
    process.env.PRISM_TEST_SECRET='synthetic-secret';
    child=launchSandbox({entry:join(here,'plugin-sandbox-denial-fixture.mjs'),seconds:45,captureDiagnostics:true});
  }finally{
    if(prior===undefined)delete process.env.PRISM_TEST_SECRET;else process.env.PRISM_TEST_SECRET=prior;
  }
  const reading=collect(child,'sandbox');
  const guardReading=nativeGuardReport(child.stderr);
  child.stdin.end(JSON.stringify({privatePath,port:local.port,networkHost:ip,networkPort:other.port}));
  const [report,guardOk]=await Promise.all([reading,guardReading]);
  // The launcher has finished; any accepted sandbox connections are
  // counted before starting the ordinary-host post-controls.
  const observed={loopback:local.count-before.loopback,nonLoopback:other.count-before.nonLoopback};
  log('sandbox_listener_connections',observed);
  const after={loopback:false,nonLoopback:false};
  try{
    await positiveSocket(local,'127.0.0.1','loopback_after');
    after.loopback=true;
  }catch{log('host_control_loopback_after_failed',{ok:false});}
  try{
    await positiveSocket(other,ip,'nonLoopback_after');
    after.nonLoopback=true;
  }catch{log('host_control_nonLoopback_after_failed',{ok:false});}
  // Exclude exactly one known host connection per successful post-control.
  // A late sandbox accept is a failure rather than hidden in the control.
  const countAfter={loopback:local.count-before.loopback-(after.loopback?1:0),
    nonLoopback:other.count-before.nonLoopback-(after.nonLoopback?1:0)};
  const unchanged=original.equals(await fs.readFile(privatePath));
  log('sandbox_file_unchanged',{ok:unchanged});
  const verdict={};
  for(const name of ['loopback','nonLoopback']){
    const observation=report.seen.get(name);
    verdict[name]=compoundNetworkVerdict({observation,before:true,after:after[name],
      accepted:observed[name]===0&&countAfter[name]===0?0:1,launcherOk:guardOk&&report.status.code===0});
    log('network_verdict',{name,ok:verdict[name],outcome:observation?.outcome??'missing',
      before:true,after:after[name],accepted:observed[name],acceptedExcludingHostPost:countAfter[name],
      nativeGuardAndLauncherOk:guardOk&&report.status.code===0});
  }
  // Report complete evidence before asserting child exit code.
  verifyComplete(report);
  assert.equal(unchanged,true,'Private fixture bytes changed');
  assert.deepEqual(observed,{loopback:0,nonLoopback:0},'Sandbox connection reached a listener');
  assert.deepEqual(countAfter,{loopback:0,nonLoopback:0},'Unexpected late sandbox connection');
  assert.deepEqual(after,{loopback:true,nonLoopback:true},'Host post-control failed; result inconclusive');
  assert.equal(guardOk,true,'Native zero-capability/no-exemption evidence missing or invalid');
  assert.deepEqual(verdict,{loopback:true,nonLoopback:true},'Controlled TCP isolation evidence insufficient');
  assert.equal(report.failed.length,0,`Isolation checks failed: ${report.failed.join(', ')}`);
  assert.equal(report.summary.ok,true,'Fixture reported failed isolation');
  assert.equal(report.status.code,0,'Fixture or launcher exited nonzero');
  if(actual)console.log('PASS: actual private IPC seven-check isolation and native policy verified');
});


// STAGE-03H: trusted authorization loss is a shutdown trigger, not a
// worker-controlled message. Exercise real HTTP and real child stdio.
const registerBody={plugin_id:'cloud',version:boot.version,protocol:1,capabilities:['resolve','list','refresh']};
async function httpFixture(t,handle){
  const calls=[];
  const server=http.createServer((req,res)=>{
    req.resume();req.on('end',()=>{
      calls.push(req.url);
      const [status,data]=handle(req.url);
      res.writeHead(status,{'Content-Type':'application/json'});
      res.end(data===undefined?'':JSON.stringify(data));
    });
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
  t.after(()=>new Promise(resolve=>{server.close(resolve);server.closeAllConnections?.()}));
  return {port:server.address().port,calls};
}
const requestFrame=(route,body)=>({kind:'request',route,body});
const WORKER_EOF_FIXTURE=`
import {createInterface} from 'node:readline';
const rl=createInterface({input:process.stdin});
let state=0;
const send=x=>process.stdout.write(JSON.stringify(x)+'\\n');
rl.on('line',line=>{
  const msg=JSON.parse(line);
  if(state===0&&msg.kind==='bootstrap'){
    state=1;send(${JSON.stringify(requestFrame('/v1/plugins/register',registerBody))});
  }else if(state===1&&msg.kind==='response'&&msg.ok===true){
    state=2;send(${JSON.stringify(requestFrame('/v1/plugins/heartbeat',{plugin_id:'cloud'}))});
  }else if(state===2&&msg.kind==='response'&&msg.ok===false){
    state=3;
    // Deliberately do not close readline. Old broker waits on stdout forever.
    // Try another request to prove a revoked broker never forwards it.
    send(${JSON.stringify(requestFrame('/v1/plugins/poll',{plugin_id:'cloud'}))});
  }else{state=-1;rl.close();}
});
rl.on('close',()=>{process.exitCode=state===3?1:7;});
`;

test('03h revocation closes a real child pipe and waits for launcher close',{timeout:15000},async t=>{
  const ipc=await httpFixture(t,route=>route.endsWith('/register')?[200,{ok:true}]:[401]);
  const upstream=await httpFixture(t,()=>[500]);
  const broker=makeBroker({...boot,port:ipc.port,config:{...boot.config,port:upstream.port}});
  const child=spawn(process.execPath,['--input-type=module','--eval',WORKER_EOF_FIXTURE],{stdio:['pipe','pipe','ignore']});
  t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill()});
  // Test-only watchdog so a regression cannot strand the ordinary fixture.
  const timer=setTimeout(()=>child.kill(),8000);
  t.after(()=>clearTimeout(timer));
  const events=[];
  const result=await runBrokerSession(child,broker,(phase,fields)=>events.push({phase,fields}));
  assert.equal(result.code,1,'fixture must observe negative response and actual EOF');
  assert.equal(result.signal,null);
  assert.equal(result.spawnFailed,false);
  assert.equal(result.pipeFailed,false);
  assert.equal(result.protocolFailed,false);
  assert.equal(result.revoked,true);
  assert.equal(result.reason,'prism_authorization_lost');
  assert.deepEqual(ipc.calls,['/v1/plugins/register','/v1/plugins/heartbeat']);
  assert.deepEqual(upstream.calls,[]);
  assert.ok(events.some(e=>e.phase==='authorization_lost'));
  assert.equal(events.at(-1).phase,'launcher_closed');
});

test('03h only registered Prism authorization loss is terminal, not OpenList or transient HTTP errors',{timeout:15000},async t=>{
  let status=500;
  const ipc=await httpFixture(t,route=>{
    if(route.endsWith('/register'))return [200,{ok:true}];
    if(route.endsWith('/poll'))return [200,{id,operation:{method:'resolve',url:'openlist:///fixture/file.bin'}}];
    return [status];
  });
  const upstream=await httpFixture(t,()=>[401]);
  const broker=makeBroker({...boot,port:ipc.port,config:{...boot.config,port:upstream.port}});
  await broker.call('/v1/plugins/register',registerBody);
  await assert.rejects(broker.call('/v1/plugins/heartbeat',{plugin_id:'cloud'}));
  assert.equal(broker.revoked,false);
  await broker.call('/v1/plugins/poll',{plugin_id:'cloud'});
  await assert.rejects(broker.call('/api/fs/get',{path:'/fixture/file.bin',refresh:false}));
  assert.equal(broker.revoked,false);
  status=403;
  await assert.rejects(broker.call('/v1/plugins/heartbeat',{plugin_id:'cloud'}));
  assert.equal(broker.revoked,true);
  const before=ipc.calls.length;
  await assert.rejects(broker.call('/v1/plugins/poll',{plugin_id:'cloud'}));
  await assert.rejects(broker.call('/api/fs/get',{path:'/fixture/file.bin',refresh:false}));
  assert.equal(ipc.calls.length,before);
  assert.equal(upstream.calls.length,1);
  // A rejected initial registration is never reported as a completed session.
  const denied=await httpFixture(t,()=>[401]);
  const notRegistered=makeBroker({...boot,port:denied.port,config:{...boot.config,port:upstream.port}});
  await assert.rejects(notRegistered.call('/v1/plugins/register',registerBody));
  assert.equal(notRegistered.revoked,false);
});

test('03h Windows worker EOF guard reaps non-cooperative Job with nonzero status',
  {skip:process.platform!=='win32',timeout:120000},async t=>{
  const dir=await fs.mkdtemp(join(os.tmpdir(),'prism-03h-eof-'));
  t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  const entry=join(dir,'entry.mjs');
  await fs.writeFile(entry,`process.stdin.resume();
process.stdin.on('end',()=>process.stdout.write('{"kind":"eof"}\\n'));
setInterval(()=>{},1000);
process.stdout.write('{"kind":"ready"}\\n');
`);
  const child=launchSandbox({entry,seconds:45,captureDiagnostics:true,stopOnInputEof:true});
  const close=new Promise(resolve=>{
    child.once('error',()=>resolve({code:null,signal:null}));
    child.once('close',(code,signal)=>resolve({code,signal}));
  });
  child.stdin.on('error',()=>{});
  const stderr=(async()=>{
    const chunks=[];let n=0;
    for await(const b of child.stderr){n+=b.length;if(n<=256*1024)chunks.push(b)}
    assert.ok(n<=256*1024,'launcher diagnostic cap');
    return Buffer.concat(chunks).toString('utf8');
  })();
  const seen=[];
  for await(const msg of boundedLines(child.stdout)){
    seen.push(msg.kind);
    if(msg.kind==='ready')child.stdin.end();
  }
  const [result,diagnostics]=await Promise.all([close,stderr]);
  assert.equal(await nativeGuardReport(Readable.from([diagnostics])),true);
  assert.deepEqual(seen,['ready','eof']);
  assert.match(diagnostics,/\[sandbox\] worker_input_closed eof=True grace_ms=2000/);
  assert.match(diagnostics,/\[sandbox\] worker_shutdown_forced=true/);
  assert.match(diagnostics,/\[sandbox\] worker_process_signaled=true input_task_completed=True forced=True/);
  assert.match(diagnostics,/\[sandbox\] worker_output_drained=true/);
  assert.match(diagnostics,/\[sandbox\] child_exit=1(?:\r?\n|$)/);
  assert.equal(result.code,1,'forced stop must be reported as failure');
  assert.equal(result.signal,null);
});

// 04B-01: bootstrap framing and host liveness are independent of worker EOF.
test('04b framed bootstrap remains live until host EOF; rejects extra and missing frames',async()=>{
  const host=new PassThrough(),controller=new AbortController();
  const parsed=supervisedBootstrap(host,controller);
  host.write('{"fixture":');host.write('true}\n');
  assert.deepEqual(await parsed,{fixture:true});
  assert.equal(controller.signal.aborted,false);
  host.end();await new Promise(resolve=>host.once('end',resolve));
  assert.equal(controller.signal.aborted,true);
  for(const bytes of ['{}\n{}\n','x\n','x'.repeat(65537),'{}']){
    const h=new PassThrough(),c=new AbortController(),p=supervisedBootstrap(h,c);
    h.end(bytes);await assert.rejects(p);assert.equal(c.signal.aborted,true);
  }
  const h=new PassThrough(),c=new AbortController(),p=supervisedBootstrap(h,c);
  h.write('{}\n');await p;h.write('{}\n');assert.equal(c.signal.aborted,true);h.end();
});

test('04b host EOF closes a real child even during an in-flight trusted HTTP request',{timeout:15000},async t=>{
  const host=new PassThrough(),controller=new AbortController();
  const parsed=supervisedBootstrap(host,controller);
  host.write(JSON.stringify(boot)+'\n');await parsed;
  const calls=[];
  const server=http.createServer((req,res)=>{
    req.resume();req.on('end',()=>{
      calls.push(req.url);
      res.setHeader('Content-Type','application/json');
      if(req.url.endsWith('/register'))res.end('{"ok":true}');
      else{
        host.end(); // stop while the HTTP request is still outstanding
        setTimeout(()=>res.end('{"ok":true}'),100);
      }
    });
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
  t.after(()=>new Promise(resolve=>{server.close(resolve);server.closeAllConnections?.()}));
  const upstream=await httpFixture(t,()=>[500]);
  const broker=makeBroker({...boot,port:server.address().port,config:{...boot.config,port:upstream.port}});
  const program=`import {createInterface} from 'node:readline';
    const rl=createInterface({input:process.stdin});
    let state=0;
    const send=o=>process.stdout.write(JSON.stringify(o)+'\\n');
    rl.on('line',line=>{
      const msg=JSON.parse(line);
      if(state===0&&msg.kind==='bootstrap'){
        state=1;send(${JSON.stringify(requestFrame('/v1/plugins/register',registerBody))});
      }else if(state===1&&msg.ok===true){
        state=2;send(${JSON.stringify(requestFrame('/v1/plugins/heartbeat',{plugin_id:'cloud'}))});
      }else state=9;
    });
    rl.on('close',()=>{process.exitCode=state===2?1:7;});`;
  const child=spawn(process.execPath,['--input-type=module','--eval',program],{stdio:['pipe','pipe','ignore']});
  t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill()});
  const watchdog=setTimeout(()=>child.kill(),8000);t.after(()=>clearTimeout(watchdog));
  const events=[];
  const result=await runBrokerSession(child,broker,(phase,fields)=>events.push({phase,fields}),controller.signal);
  assert.equal(result.code,1);assert.equal(result.signal,null);
  assert.equal(result.reason,'host_input_closed');assert.equal(result.revoked,false);
  assert.equal(result.protocolFailed,false);assert.equal(result.pipeFailed,false);
  assert.deepEqual(calls,['/v1/plugins/register','/v1/plugins/heartbeat']);
  assert.deepEqual(upstream.calls,[]);
  assert.ok(events.some(e=>e.phase==='input_close_requested'));
  assert.equal(events.at(-1).phase,'launcher_closed');
});

test('04b cleanup report requires native guard, signaled process, drain and Profile deletion',()=>{
  const lines=[
    '[sandbox] child_is_appcontainer=1','[sandbox] child_capability_count=0',
    '[sandbox] child_package_sid_matches=True',
    '[sandbox] AssignProcessToJobObject OK','[sandbox] Job kill-on-close / active process=1 OK',
    ...['before_resume','after_exit'].flatMap(p=>[
      `[sandbox] loopback_config_query phase=${p} win32=0`,
      `[sandbox] loopback_config phase=${p} exemptions=0 current_package_exempt=False valid=True cleanup_ok=True`]),
    '[sandbox] worker_process_signaled=true input_task_completed=True forced=False',
    '[sandbox] worker_output_drained=true','[sandbox] child_exit=1',
    '[sandbox] loopback_policy_verified=true','[sandbox] DeleteAppContainerProfile HRESULT=0x00000000'];
  const report=a=>nativeClosureReport(a.join('\r\n'));
  assert.deepEqual(report(lines),{nativeCleanup:true,forced:false});
  for(let i=0;i<lines.length;i++)assert.equal(report(lines.filter((_,j)=>i!==j)).nativeCleanup,false);
  assert.equal(report([...lines,lines[0]]).nativeCleanup,false);
  assert.equal(report([...lines,'[sandbox] launcher exception=Fixture; HRESULT=0x80004005']).nativeCleanup,false);
  const forced=lines.map(s=>s.replace('forced=False','forced=True'));
  assert.equal(report(forced).nativeCleanup,false);
  assert.deepEqual(report([...forced,'[sandbox] worker_shutdown_forced=true']),{nativeCleanup:true,forced:true});
});

// 04B-03B: strict installed-session policy. Legacy 03D/03H fixture paths
// above are deliberately preserved; all tests below exercise the new scope.
const scopedSecret='synthetic-03b-account-auth-unique';
const accountId='1c01ae31-57ab-4320-8ca4-5ab90e4cf613';
const serviceId='280d55d1-2a5d-47a4-8a39-98c010fc1bb3';
function scopedBoot(ipc=1234,service=5244,changes={}){
  const scope={account_id:accountId,service_id:serviceId,port:service,drive:'baidu',mounts:['/fixture'],
    operations:['list','resolve','refresh'],allowed_hosts:['pan.baidu.com'],ttl_seconds:90,...changes};
  return {...boot,port:ipc,config:{port:service,token:scopedSecret,mounts:scope.mounts,allowed_hosts:scope.allowed_hosts,scope}};
}
const pollBody={plugin_id:'cloud'};
const listBody={path:'/fixture',page:1,per_page:40,refresh:false};
const getBody={path:'/fixture/file.bin',refresh:false};
const assertNoSecret=value=>{
  const wire=JSON.stringify(value)??'';
  for(const s of [scopedSecret,boot.token,accountId,serviceId,Buffer.from(scopedSecret).toString('base64')])
    assert.ok(!wire.includes(s),'credential or private identity leaked');
};

test('03B strict scope refuses mismatched endpoint, drive, identity, mount and operations',async()=>{
  for(const changes of [{port:9999},{drive:'ali'},{service_id:'bad'},{account_id:'00000000-0000-0000-0000-000000000000'},
    {mounts:['/fixture/%2e%2e']},{mounts:['/fixture/../private']},{mounts:['/fixture.']},
    {operations:['write']},{operations:['refresh']},{ttl_seconds:0},{allowed_hosts:['pan.quark.cn']},
    {operations:['list','list']}]) assert.throws(()=>makeBroker(scopedBoot(1234,5244,changes)),/broker rejected/);
  const changed=scopedBoot();changed.config.mounts=['/other'];assert.throws(()=>makeBroker(changed));
  const calls=[];
  let job={id,operation:{method:'resolve',url:'openlist:///fixture/file.bin'}};
  const broker=makeBroker(scopedBoot(1234,5244,{operations:['list']}),async(p,route,b,auth)=>{
    calls.push({p,route,b,auth});
    if(route.endsWith('/register')||route.endsWith('/heartbeat')||route.endsWith('/check_job'))return {ok:true};
    if(route.endsWith('/poll'))return job;
    if(route.endsWith('/complete'))return null;
    if(route.endsWith('/list'))return {code:200,data:{total:1,content:[{name:'file.bin',size:9,is_dir:false,secret:scopedSecret}]}};
    throw Error('unexpected');
  });
  assertNoSecret(broker.publicBoot);
  await broker.call('/v1/plugins/register',registerBody);
  assert.equal(await broker.call('/v1/plugins/poll',pollBody),null);
  assert.deepEqual(calls.at(-1).b.reply,{kind:'error',code:'forbidden'});
  job={id,operation:{method:'list',path:'/fixture-other'}};
  assert.equal(await broker.call('/v1/plugins/poll',pollBody),null);
  job={id,operation:{method:'list',path:'/fixture/%2fprivate'}};
  assert.equal(await broker.call('/v1/plugins/poll',pollBody),null);
  job={id,operation:{method:'list',path:'/fixture'}};
  await broker.call('/v1/plugins/poll',pollBody);
  await assert.rejects(broker.call('/v1/plugins/check_job',{plugin_id:'cloud',id}));
  await assert.rejects(broker.call('/api/fs/list',{...listBody,drive:'quark'}));
  await assert.rejects(broker.call('/api/fs/list',{...listBody,path:'/other'}));
  await assert.rejects(broker.call('/api/fs/get',getBody));
  const result=await broker.call('/api/fs/list',listBody);assertNoSecret(result);
  await assert.rejects(broker.call('/api/fs/list',listBody));
  await assert.rejects(broker.call('/v1/plugins/complete',{plugin_id:'cloud',id,reply:{kind:'listed',files:[]}}));
  await broker.call('/v1/plugins/complete',{plugin_id:'cloud',id,reply:{kind:'listed',files:[{path:'/fixture/file.bin',filename:'file.bin',size:9,is_dir:false}]}});
  assert.equal(calls.filter(c=>c.p===5244).length,1);
  assert.ok(calls.filter(c=>c.p===5244).every(c=>c.auth===scopedSecret));
  assert.ok(calls.filter(c=>c.p===1234).every(c=>c.auth==='Bearer '+boot.token));
});

test('03B resolve/refresh require trusted result, approved host and same file identity',async()=>{
  const next='a2025101-23ab-412e-884e-15741ba1e754';
  let job={id,operation:{method:'resolve',url:'openlist:///fixture/file.bin'}};
  let direct='https://pan.baidu.com/file?v=1',hash='c'.repeat(64),size=9,header='';
  const broker=makeBroker(scopedBoot(),async(p,route)=>{
    if(route.endsWith('/register')||route.endsWith('/heartbeat')||route.endsWith('/check_job'))return {ok:true};
    if(route.endsWith('/poll'))return job;
    if(route.endsWith('/complete'))return null;
    return {code:200,data:{name:'file.bin',size,is_dir:false,raw_url:direct,header,hashinfo:{SHA256:hash},token:scopedSecret}};
  });
  const done=(jobId,url,n=9)=>broker.call('/v1/plugins/complete',{plugin_id:'cloud',id:jobId,reply:{kind:'resolved',file:{direct_url:url,filename:'file.bin',size:n,expires_at:null}}});
  await broker.call('/v1/plugins/register',registerBody);
  await broker.call('/v1/plugins/poll',pollBody);
  assertNoSecret(await broker.call('/api/fs/get',getBody));
  await assert.rejects(done(id,'https://pan.baidu.com/invented'));
  await done(id,direct);
  job={id:next,operation:{method:'refresh',download_id:id}};
  direct='https://pan.baidu.com/file?v=2';
  await broker.call('/v1/plugins/poll',pollBody);
  assertNoSecret(await broker.call('/api/fs/get',{...getBody,refresh:true}));
  await done(next,direct);
  job={id,operation:{method:'refresh',download_id:id}};hash='d'.repeat(64);direct='https://pan.baidu.com/file?v=3';
  await broker.call('/v1/plugins/poll',pollBody);
  await broker.call('/api/fs/get',{...getBody,refresh:true});
  await assert.rejects(done(id,direct));
  await broker.call('/v1/plugins/complete',{plugin_id:'cloud',id,reply:{kind:'error',code:'identity_mismatch'}});
  // A foreign drive URL and secret-bearing URL are never returned.
  for(const bad of ['https://pan.quark.cn/file','https://pan.baidu.com/file?echo='+encodeURIComponent(scopedSecret),
    'https://pan.baidu.com/file?echo='+Buffer.from(scopedSecret).toString('base64')]){
    job={id:next,operation:{method:'resolve',url:'openlist:///fixture/file.bin'}};direct=bad;
    await broker.call('/v1/plugins/poll',pollBody);await assert.rejects(broker.call('/api/fs/get',getBody));
    await broker.call('/v1/plugins/complete',{plugin_id:'cloud',id:next,reply:{kind:'error',code:'unavailable'}});
  }
  direct='https://pan.baidu.com/file';header='Authorization: '+scopedSecret;
  await broker.call('/v1/plugins/poll',pollBody);await assert.rejects(broker.call('/api/fs/get',getBody));
});

test('03B real HTTP rejects redirects and postflight revoked grant; no leaked response',async t=>{
  let heartbeat=0,upstreamStatus=302;
  const ipc=await httpFixture(t,route=>{
    if(route.endsWith('/register'))return [200,{ok:true}];
    if(route.endsWith('/poll'))return [200,{id,operation:{method:'list',path:'/fixture'}}];
    if(route.endsWith('/check_job'))return ++heartbeat===3?[401]:[200,{ok:true}];
    return [204];
  });
  const upstream=await httpFixture(t,()=>upstreamStatus===302?[302]:[200,{code:200,data:{total:0,content:[]},token:scopedSecret}]);
  const b=makeBroker(scopedBoot(ipc.port,upstream.port));
  await b.call('/v1/plugins/register',registerBody);await b.call('/v1/plugins/poll',pollBody);
  await assert.rejects(b.call('/api/fs/list',listBody));assert.equal(b.revoked,false);
  await b.call('/v1/plugins/complete',{plugin_id:'cloud',id,reply:{kind:'error',code:'unavailable'}});
  upstreamStatus=200;await b.call('/v1/plugins/poll',pollBody);
  await assert.rejects(b.call('/api/fs/list',listBody));assert.equal(b.revoked,true);
  const count=upstream.calls.length;await assert.rejects(b.call('/api/fs/list',listBody));assert.equal(upstream.calls.length,count);
});

test('03B in-flight actual HTTP cancellation, concurrency and known-secret redaction', {timeout:10000},async t=>{
  const ipc=await httpFixture(t,route=>route.endsWith('/poll')?[200,{id,operation:{method:'list',path:'/fixture'}}]:[200,{ok:true}]);
  let entered,closed;const seen=new Promise(r=>entered=r),aborted=new Promise(r=>closed=r);
  let total=0;
  const service=http.createServer((req,res)=>{
    req.resume();req.on('end',()=>{
      total++;entered();res.on('close',closed);
      // No response until client cancels; cannot be mistaken for success.
    });
  });
  await new Promise((res,rej)=>{service.once('error',rej);service.listen(0,'127.0.0.1',res)});
  t.after(()=>new Promise(r=>{service.close(r);service.closeAllConnections?.()}));
  const b=makeBroker(scopedBoot(ipc.port,service.address().port));
  const controller=new AbortController(),events=[],frames=[];
  const childProgram=`import {createInterface} from 'node:readline';
    const rl=createInterface({input:process.stdin});let n=0;const send=x=>process.stdout.write(JSON.stringify(x)+'\\n');
    rl.on('line',line=>{let m=JSON.parse(line);n++;if(n===1)send(${JSON.stringify(requestFrame('/v1/plugins/register',registerBody))});
      else if(n===2&&m.ok)send(${JSON.stringify(requestFrame('/v1/plugins/poll',pollBody))});
      else if(n===3&&m.ok)send(${JSON.stringify(requestFrame('/api/fs/list',listBody))});else process.exitCode=7});
    rl.on('close',()=>{process.exitCode=n===3?1:7});`;
  const child=spawn(process.execPath,['--input-type=module','--eval',childProgram],{stdio:['pipe','pipe','pipe']});
  t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill()});
  child.stderr.on('data',c=>frames.push(String(c)));
  const result=runBrokerSession(child,b,(phase,fields)=>events.push({phase,fields}),controller.signal);
  await seen;await assert.rejects(b.call('/api/fs/list',listBody));controller.abort();
  await aborted;const end=await result;
  assert.equal(end.code,1);assert.equal(end.reason,'host_input_closed');assert.equal(end.revoked,true);
  assert.equal(total,1);assertNoSecret(events);assertNoSecret(frames);
  await assert.rejects(b.call('/v1/plugins/poll',pollBody));
});

test('03B absolute expiry cannot be extended by heartbeat',async()=>{
  let calls=0;
  const b=makeBroker(scopedBoot(1234,5244,{ttl_seconds:1}),async()=>{calls++;return {ok:true}});
  await b.call('/v1/plugins/register',registerBody);await b.call('/v1/plugins/heartbeat',pollBody);
  await new Promise(r=>setTimeout(r,1100));
  const before=calls;await assert.rejects(b.call('/v1/plugins/heartbeat',pollBody));
  assert.equal(b.revoked,true);assert.equal(calls,before);
});


test('03B stale job check rejects before reaching the service',async t=>{
  const ipc=await httpFixture(t,route=>route.endsWith('/poll')?[200,{id,operation:{method:'list',path:'/fixture'}}]:
    route.endsWith('/check_job')?[404]:[200,{ok:true}]);
  const upstream=await httpFixture(t,()=>[500]);
  const b=makeBroker(scopedBoot(ipc.port,upstream.port));
  await b.call('/v1/plugins/register',registerBody);await b.call('/v1/plugins/poll',pollBody);
  await assert.rejects(b.call('/api/fs/list',listBody));assert.equal(b.revoked,true);assert.equal(upstream.calls.length,0);
});

test('03B strict upstream auth denial and reflected list secrets fail closed',async t=>{
  let status=200,body={code:200,data:{total:1,content:[{name:scopedSecret,size:9,is_dir:false}]}};
  const ipc=await httpFixture(t,route=>route.endsWith('/poll')?[200,{id,operation:{method:'list',path:'/fixture'}}]:[200,{ok:true}]);
  const upstream=await httpFixture(t,()=>[status,body]);
  const b=makeBroker(scopedBoot(ipc.port,upstream.port));
  await b.call('/v1/plugins/register',registerBody);await b.call('/v1/plugins/poll',pollBody);
  await assert.rejects(b.call('/api/fs/list',listBody));
  assert.equal(b.revoked,false);
  await b.call('/v1/plugins/complete',{plugin_id:'cloud',id,reply:{kind:'error',code:'unavailable'}});
  await b.call('/v1/plugins/poll',pollBody);status=403;body={code:403,secret:scopedSecret};
  await assert.rejects(b.call('/api/fs/list',listBody));assert.equal(b.revoked,true);
  const before=upstream.calls.length;await assert.rejects(b.call('/v1/plugins/poll',pollBody));assert.equal(upstream.calls.length,before);
});

// 04B-03B-02 authenticated endpoint gates. Use actual TLS sockets and actual
// loopback HTTP IPC. Certificates and secrets are synthetic CI-only fixtures.
function authenticatedBoot(ipc,service,changes={}){
  const b=scopedBoot(ipc,service);
  b.config.scope.endpoint={account_id:accountId,service_id:serviceId,drive:'baidu',
    mount_roots:['/fixture'],ca_pem:tlsFixture.ca,leaf_sha256:tlsFixture.good.sha256,...changes};
  return b;
}
const authenticatedBroker=b=>makeBroker(b,undefined,{requireAuthenticated:true});
async function listen03B02(t,server,p=0){
  const sockets=new Set();
  server.on('connection',s=>{sockets.add(s);s.once('close',()=>sockets.delete(s))});
  await new Promise((ok,bad)=>{server.once('error',bad);server.listen(p,'127.0.0.1',ok)});
  const close=()=>new Promise(ok=>{
    if(!server.listening){ok();return}
    server.close(ok);for(const s of sockets)s.destroy();
  });
  t.after(close);
  return {port:server.address().port,close};
}
async function https03B02(t,kind,handle,p=0){
  const calls=[];
  const server=https.createServer({cert:tlsFixture[kind].cert,key:tlsFixture[kind].key,minVersion:'TLSv1.2'},(req,res)=>{
    const chunks=[];
    req.on('data',c=>chunks.push(c));
    req.on('end',()=>{
      calls.push({route:req.url,auth:req.headers.authorization});
      let body;try{body=JSON.parse(Buffer.concat(chunks).toString())}catch{res.writeHead(400).end();return}
      handle(req,res,body);
    });
  });
  const listener=await listen03B02(t,server,p);
  return {...listener,calls};
}
function list03B02(res,name='文件.bin',extra={}){
  res.writeHead(200,{'content-type':'application/json'});
  res.end(JSON.stringify({code:200,data:{total:1,content:[{name,size:9,is_dir:false,...extra}]}}));
}
function ipc03B02(t,job){
  return httpFixture(t,r=>{
    if(r.endsWith('/poll'))return [200,job()];
    if(r.endsWith('/complete'))return [200,{ok:true}];
    return [200,{ok:true}];
  });
}
test('03B02 trusted authority rejects absent identity, mismatched owner and ambiguous roots',()=>{
  assert.throws(()=>authenticatedBroker(scopedBoot()));
  for(const patch of [
    {account_id:serviceId},{service_id:accountId},{drive:'ali'},
    {mount_roots:['/other']},{mount_roots:['/fixture','/fixture/child']},
    {mount_roots:['/Fixture']},{mount_roots:['/fixture//child']},
    {mount_roots:['/fixture/%2e']},{mount_roots:['/fixture/..']},
    {ca_pem:'not a certificate'},{leaf_sha256:'invalid'},
  ])assert.throws(()=>authenticatedBroker(authenticatedBoot(1234,5244,patch)),/broker rejected/);
  const weak=authenticatedBoot(1234,5244);weak.config.token='Bearer 123456789';
  assert.throws(()=>authenticatedBroker(weak));
  const good=authenticatedBroker(authenticatedBoot(1234,5244));
  assertNoSecret(good.publicBoot);
  assert.ok(!JSON.stringify(good.publicBoot).includes(tlsFixture.good.sha256));
  assert.ok(!JSON.stringify(good.publicBoot).includes('CERTIFICATE'));
});

test('03B02 actual pinned TLS succeeds, Unicode listing projected and private fields removed',{timeout:15000},async t=>{
  const ipc=await ipc03B02(t,()=>({id,operation:{method:'list',path:'/fixture'}}));
  const upstream=await https03B02(t,'good',(_req,res)=>list03B02(res,'文件.bin',{secret:scopedSecret,account_id:accountId}));
  const broker=authenticatedBroker(authenticatedBoot(ipc.port,upstream.port));
  await broker.call('/v1/plugins/register',registerBody);
  assert.equal(upstream.calls.length,0,'preflight must not send HTTP');
  await broker.call('/v1/plugins/poll',pollBody);
  const result=await broker.call('/api/fs/list',listBody);
  assert.deepEqual(result,{code:200,data:{total:1,content:[{name:'文件.bin',size:9,is_dir:false}]}});
  assertNoSecret(result);
  assert.equal(upstream.calls.length,1);
  assert.ok(upstream.calls[0].auth===scopedSecret,'expected only the scoped account header');
  await broker.call('/v1/plugins/complete',{plugin_id:'cloud',id,reply:{kind:'listed',files:[{path:'/fixture/文件.bin',filename:'文件.bin',size:9,is_dir:false}]}});
});

test('03B02 wrong leaf, wrong SAN, wrong CA and plaintext endpoint never get HTTP auth',{timeout:25000},async t=>{
  const ipc=await ipc03B02(t,()=>null);
  for(const [kind,patch] of [
    ['rogue',{}],['wrongname',{leaf_sha256:tlsFixture.wrongname.sha256}],
    ['good',{ca_pem:tlsFixture.rogue.cert}],
  ]){
    const up=await https03B02(t,kind,(_req,res)=>list03B02(res));
    const broker=authenticatedBroker(authenticatedBoot(ipc.port,up.port,patch));
    await assert.rejects(broker.call('/v1/plugins/register',registerBody),/broker rejected/);
    assert.equal(broker.revoked,true);assert.equal(up.calls.length,0);
    await up.close();
  }
  let requests=0;
  const plain=await listen03B02(t,http.createServer((_req,res)=>{requests++;res.end('{}')}));
  const broker=authenticatedBroker(authenticatedBoot(ipc.port,plain.port));
  await assert.rejects(broker.call('/v1/plugins/register',registerBody));
  assert.equal(broker.revoked,true);assert.equal(requests,0);
  assert.equal(ipc.calls.length,0,'no registration with unauthenticated peer');
});

test('03B02 same-port replacement after registration is refused before authorization',{timeout:15000},async t=>{
  const ipc=await ipc03B02(t,()=>({id,operation:{method:'list',path:'/fixture'}}));
  const original=await https03B02(t,'good',(_req,res)=>list03B02(res));
  const broker=authenticatedBroker(authenticatedBoot(ipc.port,original.port));
  await broker.call('/v1/plugins/register',registerBody);
  await broker.call('/v1/plugins/poll',pollBody);
  await original.close();
  const impostor=await https03B02(t,'rogue',(_req,res)=>list03B02(res),original.port);
  await assert.rejects(broker.call('/api/fs/list',listBody));
  assert.equal(broker.revoked,true);assert.equal(impostor.calls.length,0);
  await assert.rejects(broker.call('/v1/plugins/heartbeat',pollBody));
});

test('03B02 path boundary and encoded resolve ambiguity never reach authenticated upstream',{timeout:15000},async t=>{
  let job;
  const ipc=await ipc03B02(t,()=>job);
  const up=await https03B02(t,'good',(_req,res)=>list03B02(res));
  const broker=authenticatedBroker(authenticatedBoot(ipc.port,up.port));
  await broker.call('/v1/plugins/register',registerBody);
  for(const path of ['/fixture-other','/fixture/../private','/fixture/％2e','/fixture/．．',
    '/fixture/／private','/fixture/ private','/fixture/private\u202e','/fixture/cafe\u0301','/Fixture']){
    job={id,operation:{method:'list',path}};
    assert.equal(await broker.call('/v1/plugins/poll',pollBody),null);
  }
  for(const url of ['openlist:///fixture%2Fprivate','openlist:///fixture/%2e%2e/private','openlist:///fixture/%252e']){
    job={id,operation:{method:'resolve',url}};
    assert.equal(await broker.call('/v1/plugins/poll',pollBody),null);
  }
  assert.equal(up.calls.length,0);
});

test('03B02 authenticated result projection rejects nested encodings and private identifiers',{timeout:20000},async t=>{
  const ipc=await ipc03B02(t,()=>({id,operation:{method:'list',path:'/fixture'}}));
  let reflected;
  const up=await https03B02(t,'good',(_req,res)=>list03B02(res,reflected));
  for(const candidate of [accountId,serviceId,Buffer.from(scopedSecret).toString('hex'),
    Buffer.from('envelope:'+scopedSecret+':tail').toString('base64'),
    encodeURIComponent(encodeURIComponent(scopedSecret.replaceAll('-', '%2d')))]){
    reflected=candidate;
    const broker=authenticatedBroker(authenticatedBoot(ipc.port,up.port));
    await broker.call('/v1/plugins/register',registerBody);
    await broker.call('/v1/plugins/poll',pollBody);
    await assert.rejects(broker.call('/api/fs/list',listBody),/broker rejected/);
    await assert.rejects(broker.call('/v1/plugins/complete',{plugin_id:'cloud',id,
      reply:{kind:'listed',files:[{path:'/fixture/file.bin',filename:'file.bin',size:9,is_dir:false}]}}));
    broker.cancel();
  }
});

test('03B02 authenticated in-flight cancellation discards late result',{timeout:15000},async t=>{
  const ipc=await ipc03B02(t,()=>({id,operation:{method:'list',path:'/fixture'}}));
  let entered,closed;
  const reached=new Promise(ok=>{entered=ok});
  const ended=new Promise(ok=>{closed=ok});
  let timer;
  const up=await https03B02(t,'good',(_req,res)=>{
    res.on('close',()=>{clearTimeout(timer);closed()});
    entered();
    timer=setTimeout(()=>list03B02(res,scopedSecret),5000);
  });
  t.after(()=>clearTimeout(timer));
  const broker=authenticatedBroker(authenticatedBoot(ipc.port,up.port));
  await broker.call('/v1/plugins/register',registerBody);
  await broker.call('/v1/plugins/poll',pollBody);
  const pending=broker.call('/api/fs/list',listBody);
  const rejected=assert.rejects(pending);
  await reached;
  broker.cancel();
  await rejected;await ended;
  assert.equal(broker.revoked,true);
  await assert.rejects(broker.call('/v1/plugins/complete',{plugin_id:'cloud',id,reply:{kind:'error',code:'unavailable'}}));
  assert.equal(ipc.calls.filter(r=>r.endsWith('/complete')).length,0);
});

// The fixture protocol is one bounded JSON line containing public metadata.
// EOF and malformed readiness are failures, never a reason to bypass TLS.
function parseTlsReady(frame){
  if(frame.done||typeof frame.value!=='string')throw Error('TLS fixture exited before readiness frame');
  if(Buffer.byteLength(frame.value)>16384)throw Error('TLS fixture readiness frame too large');
  let meta;
  try{meta=JSON.parse(frame.value)}catch{throw Error('TLS fixture readiness frame is not valid JSON')}
  if(!meta||typeof meta!=='object'||Array.isArray(meta)||
    Object.keys(meta).sort().join(',')!=='ca_pem,leaf_sha256,port'||
    !Number.isInteger(meta.port)||meta.port<1||meta.port>65535||
    typeof meta.ca_pem!=='string'||!meta.ca_pem.length||meta.ca_pem.length>8192||
    typeof meta.leaf_sha256!=='string'||!/^[0-9a-f]{64}$/.test(meta.leaf_sha256))
    throw Error('TLS fixture readiness metadata rejected');
  return meta;
}
function fixtureExit(child){
  let spawnError=false;
  return new Promise(ok=>{
    child.once('error',()=>{spawnError=true});
    child.once('close',(code,signal)=>ok({code,signal,spawnError}));
  });
}
async function readTlsReady(lines,exited){
  const frame=await lines[Symbol.asyncIterator]().next();
  if(frame.done){
    const end=await exited;
    throw Error(`TLS fixture exited before readiness frame (code=${end.code}, signal=${end.signal}, spawnError=${end.spawnError})`);
  }
  return parseTlsReady(frame);
}

test('03B02 actual TLS fixture proxy preserves original HTTP contract and stops on EOF',{timeout:15000},async t=>{
  // Regression for early process exit and malformed/oversized handshake.
  const empty=spawn(process.execPath,['--eval','process.exit(1)'],{stdio:['ignore','pipe','ignore']});
  const emptyExit=fixtureExit(empty);
  t.after(()=>{if(empty.exitCode===null&&empty.signalCode===null)empty.kill()});
  const emptyLines=createInterface({input:empty.stdout});
  await assert.rejects(readTlsReady(emptyLines,emptyExit),/TLS fixture exited before readiness frame \(code=1/);
  emptyLines.close();
  for(const value of ['undefined','{}','{"port":0,"ca_pem":"x","leaf_sha256":"a"}','x'.repeat(16385)]){
    assert.throws(()=>parseTlsReady({done:false,value}),/TLS fixture readiness/);
  }

  // Mirrors the test-only front end launched by the Rust Windows test.
  const backend=await httpFixture(t,()=>[200,{code:200,data:{total:1,content:[{name:'file.bin',size:9,is_dir:false}]}}]);
  const fixture=spawn(process.execPath,[fileURLToPath(new URL('./plugin-sandbox-stage04b03b02-tls-fixture.mjs',import.meta.url)),String(backend.port)],
    {stdio:['pipe','pipe','inherit']});
  t.after(()=>{if(fixture.exitCode===null&&fixture.signalCode===null)fixture.kill()});
  fixture.stdin.on('error',()=>{}); // exit status remains mandatory
  const exited=fixtureExit(fixture);
  const lines=createInterface({input:fixture.stdout});
  t.after(()=>lines.close());
  const meta=await readTlsReady(lines,exited);
  const ipc=await ipc03B02(t,()=>({id,operation:{method:'list',path:'/fixture'}}));
  const broker=authenticatedBroker(authenticatedBoot(ipc.port,meta.port,{ca_pem:meta.ca_pem,leaf_sha256:meta.leaf_sha256}));
  await broker.call('/v1/plugins/register',registerBody);
  await broker.call('/v1/plugins/poll',pollBody);
  assert.equal((await broker.call('/api/fs/list',listBody)).data.content[0].name,'file.bin');
  assert.deepEqual(backend.calls,['/api/fs/list']);
  fixture.stdin.end();
  assert.deepEqual(await exited,{code:0,signal:null,spawnError:false});
  lines.close();
});

test('03B02 authenticated resolve rejects encoded URL secrets and unsupported headers',{timeout:20000},async t=>{
  const ipc=await ipc03B02(t,()=>({id,operation:{method:'resolve',url:'openlist:///fixture/file.bin'}}));
  let url,header;
  const up=await https03B02(t,'good',(_req,res)=>{
    res.writeHead(200,{'content-type':'application/json'});
    res.end(JSON.stringify({code:200,data:{name:'file.bin',size:9,is_dir:false,raw_url:url,
      header,hashinfo:{SHA256:'b'.repeat(64)},ignored_secret:scopedSecret}}));
  });
  for(const [candidate,h] of [
    ['https://pan.baidu.com/file?token='+Buffer.from('envelope:'+scopedSecret+':tail').toString('base64url'),''],
    ['https://pan.baidu.com/file?q='+Buffer.from(scopedSecret).toString('hex'),''],
    ['https://pan.baidu.com/file?q='+encodeURIComponent(encodeURIComponent(scopedSecret.replaceAll('-', '%2d'))),''],
    ['https://pan.baidu.com/file?q='+accountId.toUpperCase(),''],
    ['https://pan.baidu.com/file','synthetic-header-not-to-worker'],
  ]){
    url=candidate;header=h;
    const b=authenticatedBroker(authenticatedBoot(ipc.port,up.port));
    await b.call('/v1/plugins/register',registerBody);
    await b.call('/v1/plugins/poll',pollBody);
    await assert.rejects(b.call('/api/fs/get',getBody),/broker rejected/);
    b.cancel();
  }
  url='https://pan.baidu.com/file?v=1';header='';
  const b=authenticatedBroker(authenticatedBoot(ipc.port,up.port));
  await b.call('/v1/plugins/register',registerBody);
  await b.call('/v1/plugins/poll',pollBody);
  assertNoSecret(await b.call('/api/fs/get',getBody));
  await b.call('/v1/plugins/complete',{plugin_id:'cloud',id,
    reply:{kind:'resolved',file:{direct_url:url,filename:'file.bin',size:9,expires_at:null}}});
});

test('03B02 real child sees only redacted HTTPS authorization failure',{timeout:15000},async t=>{
  const ipc=await ipc03B02(t,()=>({id,operation:{method:'list',path:'/fixture'}}));
  const upstream=await https03B02(t,'good',(_req,res)=>{
    res.writeHead(403,{'content-type':'application/json'});
    res.end(JSON.stringify({error:scopedSecret,account_id:accountId,service_id:serviceId}));
  });
  const b=authenticatedBroker(authenticatedBoot(ipc.port,upstream.port));
  const events=[],frames=[];
  const program=`import {createInterface} from 'node:readline';
    const rl=createInterface({input:process.stdin});let n=0;const send=x=>process.stdout.write(JSON.stringify(x)+'\\n');
    rl.on('line',line=>{
      const msg=JSON.parse(line);console.error(line);n++;
      if(n===1&&msg.kind==='bootstrap')send(${JSON.stringify(requestFrame('/v1/plugins/register',registerBody))});
      else if(n===2&&msg.ok===true)send(${JSON.stringify(requestFrame('/v1/plugins/poll',pollBody))});
      else if(n===3&&msg.ok===true)send(${JSON.stringify(requestFrame('/api/fs/list',listBody))});
      else if(n===4&&msg.kind==='response'&&msg.ok===false&&Object.keys(msg).length===2){}
      else process.exitCode=7;
    });
    rl.on('close',()=>{process.exitCode=n===4&&process.exitCode!==7?1:7});`;
  const child=spawn(process.execPath,['--input-type=module','--eval',program],{stdio:['pipe','pipe','pipe']});
  t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill()});
  child.stderr.on('data',c=>frames.push(String(c)));
  const end=await runBrokerSession(child,b,(phase,fields)=>events.push({phase,fields}));
  assert.equal(end.code,1);
  assert.equal(end.revoked,true);
  assert.equal(end.reason,'prism_authorization_lost');
  assert.equal(upstream.calls.length,1);
  assertNoSecret(events);assertNoSecret(frames);
  assert.ok(!frames.join('').includes('CERTIFICATE'));
  assert.ok(!frames.join('').includes(tlsFixture.good.sha256));
  assert.equal(ipc.calls.filter(r=>r.endsWith('/complete')).length,0);
});
