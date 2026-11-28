// Trusted host broker candidate. No generic URL proxy, no DNS or redirects.
// The sandbox receives neither port nor token of either privileged service.
// Only a fixed OpenList read-only API and existing Prism plugin routes.
import http from 'node:http';
import {spawn} from 'node:child_process';
import {resolve,join} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';

const here=fileURLToPath(new URL('.',import.meta.url));
const fail=()=>{throw Error('broker rejected')};
const record=o=>!!o&&typeof o==='object'&&!Array.isArray(o);
const exact=(o,keys)=>record(o)&&Object.keys(o).every(k=>keys.includes(k));
const port=p=>Number.isInteger(p)&&p>0&&p<65536;
const text=(v,n)=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v)<=n&&!/[\x00-\x1f\x7f]/.test(v);
export const pathOk=p=>text(p,1024)&&p.startsWith('/')&&p!=='/'&&p.slice(1).split('/').every(x=>x&&x!=='.'&&x!=='..'&&!x.includes('\\'));
const inMount=(p,m)=>pathOk(p)&&m.some(x=>p===x||p.startsWith(x+'/'));
const idOk=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(x);
const authOk=s=>text(s,16384);
function hostOk(h){
  return typeof h==='string'&&h.length<=253&&h===h.toLowerCase()&&h.includes('.')&&
    !h.endsWith('.')&&!['.localhost','.local','.internal'].some(x=>h.endsWith(x))&&
    h.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))&&
    /[a-z]/.test(h.split('.').at(-1))&&(()=>{try{return new URL('https://'+h).hostname===h}catch{return false}})();
}
function checkedHosts(a){if(!Array.isArray(a)||a.length>128||!a.every(hostOk)||new Set(a).size!==a.length)fail();return [...a]}
function httpsUrl(raw,hosts){
  if(!text(raw,8192)||/[\x00-\x20\\]/.test(raw))fail();
  let u;try{u=new URL(raw)}catch{fail()}
  if(u.protocol!=='https:'||u.username||u.password||u.port||u.hash||!hosts.includes(u.hostname))fail();
  return raw;
}
// HTTP status is trusted host-only metadata, never sent to the worker.
class UpstreamHttpError extends Error {
  constructor(status){super('broker upstream rejected');this.status=status;}
}
function localPost(p,route,body,authorization){
  if(!port(p)||!authOk(authorization))fail();
  const bytes=Buffer.from(JSON.stringify(body));
  if(bytes.length>64*1024)fail();
  return new Promise((resolve,reject)=>{
    const error=()=>reject(Error('broker upstream rejected'));
    const q=http.request({host:'127.0.0.1',port:p,path:route,method:'POST',agent:false,
      headers:{Authorization:authorization,'Content-Type':'application/json','Content-Length':bytes.length}},r=>{
      if(r.statusCode===204){r.resume();resolve(null);return}
      if(r.statusCode!==200){reject(new UpstreamHttpError(r.statusCode));r.destroy();return}
      let n=0;const chunks=[];
      r.on('data',c=>{n+=c.length;if(n>512*1024){r.destroy();error()}else chunks.push(c)});
      r.on('aborted',error);r.on('error',error);
      r.on('end',()=>{try{resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')))}catch{error()}});
    });
    const timer=setTimeout(()=>{q.destroy();error()},8000);
    q.on('error',error);q.on('close',()=>clearTimeout(timer));q.end(bytes);
  });
}
const cleanHash=h=>{
  if(typeof h==='string'){try{h=JSON.parse(h)}catch{return null}}
  if(!record(h))return null;
  const out={};
  for(const [k,v] of Object.entries(h)){
    if(k.toLowerCase().replace(/-/g,'')==='sha256'&&typeof v==='string'&&/^[0-9a-f]{64}$/i.test(v)){
      if(out.SHA256&&out.SHA256!==v.toLowerCase())fail();
      out.SHA256=v.toLowerCase();
    }
  }
  return Object.keys(out).length?out:null;
};
const fileName=n=>text(n,255)&&!n.includes('/')&&!n.includes('\\')&&n!=='.'&&n!=='..';
const fileSize=n=>Number.isSafeInteger(n)&&n>=0;

export function makeBroker(boot,request=localPost){
  if(!record(boot)||!port(boot.port)||boot.plugin_id!=='cloud'||!text(boot.version,64)||
     typeof boot.token!=='string'||!/^[0-9a-f]{64}$/.test(boot.token))fail();
  const cfg=boot.config;
  if(!record(cfg)||!port(cfg.port)||cfg.port===boot.port||!authOk(cfg.token)||
     !Array.isArray(cfg.mounts)||cfg.mounts.length>128||!cfg.mounts.every(pathOk)||
     !Array.isArray(cfg.drives??[])||(cfg.drives??[]).length>8||
     !Array.isArray(cfg.handoffs??[])||(cfg.handoffs??[]).length>32)fail();
  const hosts=checkedHosts(cfg.allowed_hosts);
  const mounts=[...cfg.mounts];
  // Explicit pick-list. Never spread the config (which contains credentials).
  const drives=(cfg.drives??[]).map(d=>{
    if(!record(d)||typeof d.enabled!=='boolean')fail();
    return {enabled:d.enabled,share_hosts:checkedHosts(d.share_hosts),
      direct_hosts:checkedHosts(d.direct_hosts??[])};
  });
  const shareHosts=drives.filter(d=>d.enabled).flatMap(d=>d.share_hosts);
  const handoffs=(cfg.handoffs??[]).map(h=>{
    if(!exact(h,['share_url','direct_url','filename','size','expires_at'])||
       !fileName(h.filename)||!fileSize(h.size))fail();
    const share_url=httpsUrl(h.share_url,shareHosts);
    const drive=drives.find(d=>d.enabled&&d.share_hosts.includes(new URL(share_url).hostname));
    const direct_url=httpsUrl(h.direct_url,hosts.filter(x=>drive.direct_hosts.includes(x)));
    if(h.expires_at!==undefined&&h.expires_at!==null&&(!text(h.expires_at,40)||!Number.isFinite(Date.parse(h.expires_at))))fail();
    return {share_url,direct_url,filename:h.filename,size:h.size,expires_at:h.expires_at??null};
  });
  const publicBoot={kind:'bootstrap',plugin_id:'cloud',version:boot.version,
    config:{mounts,allowed_hosts:hosts,drives,handoffs}};
  const grant='Bearer '+boot.token,openlistAuth=cfg.token;
  let registered=false,active=null,revoked=false;
  let totalRequests=0;
  // Only a real HTTP auth rejection from the existing Prism IPC, after
  // registration, ends this session. OpenList failures and worker data cannot
  // trigger this transition. No retry or forwarding after authorization loss.
  async function prismPost(route,body){
    try{return await request(boot.port,route,body,grant)}
    catch(e){
      if(registered&&e instanceof UpstreamHttpError&&(e.status===401||e.status===403)){
        revoked=true;active=null;resolvedPaths.clear();
      }
      throw e;
    }
  }
  async function call(route,b){
    if(revoked||++totalRequests>10000||!record(b))fail();
    if(route==='/v1/plugins/register'){
      if(registered||!exact(b,['plugin_id','version','protocol','capabilities'])||
        b.plugin_id!=='cloud'||b.version!==boot.version||b.protocol!==1||
        !Array.isArray(b.capabilities)||b.capabilities.length!==3||
        new Set(b.capabilities).size!==3||!['resolve','list','refresh'].every(x=>b.capabilities.includes(x)))fail();
      const r=await prismPost(route,b);
      if(r?.ok!==true)fail();
      registered=true;return {ok:true,protocol:1,heartbeat_seconds:10};
    }
    if(!registered)fail();
    if(route==='/v1/plugins/heartbeat'||route==='/v1/plugins/poll'){
      if(!exact(b,['plugin_id'])||b.plugin_id!=='cloud')fail();
      const r=await prismPost(route,{plugin_id:'cloud'});
      if(route.endsWith('/heartbeat'))return {ok:r?.ok===true};
      if(r===null)return null;
      if(active||!idOk(r?.id)||!record(r.operation))fail();
      const o=r.operation;
      if(o.method==='list'){
        if(!exact(o,['method','path']))fail();
      }else if(o.method==='resolve'){
        if(!exact(o,['method','url'])||!text(o.url,8192))fail();
      }else if(o.method==='refresh'){
        if(!exact(o,['method','download_id'])||!idOk(o.download_id))fail();
      }else fail();
      active={id:r.id,operation:o};return active;
    }
    if(route==='/v1/plugins/complete'){
      if(!exact(b,['plugin_id','id','reply'])||b.plugin_id!=='cloud'||!active||b.id!==active.id||!record(b.reply))fail();
      // Prism's existing scoped registry performs result type/domain checks.
      const r=await prismPost(route,b);
      active=null;return r;
    }
    if(route!=='/api/fs/list'&&route!=='/api/fs/get')fail();
    if(!active||!inMount(b.path,mounts))fail();
    let payload;
    if(route.endsWith('/list')){
      if(active.operation.method!=='list'||b.path!==active.operation.path||
         !exact(b,['path','page','per_page','refresh'])||b.page!==1||b.per_page!==40||b.refresh!==false)fail();
      payload={path:b.path,page:1,per_page:40,refresh:false};
    }else{
      if(!exact(b,['path','refresh'])||typeof b.refresh!=='boolean')fail();
      const o=active.operation;
      if(o.method==='resolve'){
        if(!o.url.startsWith('openlist:///')||b.refresh)fail();
        let p;try{p=decodeURIComponent(o.url.slice('openlist://'.length))}catch{fail()}
        if(p!==b.path)fail();
      }else if(o.method==='refresh'){
        if(!b.refresh||resolvedPaths.get(o.download_id)!==b.path)fail();
      }else fail();
      payload={path:b.path,refresh:b.refresh};
    }
    const r=await request(cfg.port,route,payload,openlistAuth);
    if(r?.code!==200||!record(r.data))fail();
    const d=r.data;
    if(route.endsWith('/list')){
      if(!Number.isSafeInteger(d.total)||d.total<0)fail();
      if(d.total>40)return {code:200,data:{total:d.total,content:[]}};
      const a=d.content===null&&d.total===0?[]:d.content;
      if(!Array.isArray(a)||a.length>40||a.length!==d.total)fail();
      const content=a.map(f=>{
        if(!record(f)||!fileName(f.name)||!fileSize(f.size)||typeof f.is_dir!=='boolean')fail();
        return {name:f.name,size:f.size,is_dir:f.is_dir};
      });
      return {code:200,data:{total:d.total,content}};
    }
    if(!fileName(d.name)||!fileSize(d.size)||d.is_dir!==false)fail();
    // Do not send arbitrary upstream fields, cookies, error messages or headers.
    const hasHeader=!(d.header===undefined||d.header===null||d.header===''||
      (typeof d.header==='object'&&Object.keys(d.header).length===0));
    const raw_url=httpsUrl(d.raw_url,hosts);
    if(!hasHeader&&active.operation.method==='resolve'){
      if(resolvedPaths.size>=128)fail();
      resolvedPaths.set(active.id,b.path);
    }
    return {code:200,data:{name:d.name,size:d.size,is_dir:false,raw_url,
      header:hasHeader?'unsupported':'',hashinfo:cleanHash(d.hashinfo),hash_info:cleanHash(d.hash_info)}};
  }
  const resolvedPaths=new Map();
  return {publicBoot,call,get revoked(){return revoked}};
}

export function launchSandbox({node=process.execPath,entry,adapter='',seconds=90,runtimeProbe=false,captureDiagnostics=false,stopOnInputEof=false}){
  if(process.platform!=='win32')fail();
  const systemRoot=process.env.SystemRoot;
  if(!systemRoot)fail();
  const powershell=join(systemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
  return spawn(powershell,['-NoProfile','-NonInteractive','-File',join(here,'plugin-sandbox-launch.ps1'),
    '-NodePath',resolve(node),'-EntryPath',resolve(entry),...(adapter?['-AdapterPath',resolve(adapter)]:[]),
    '-Seconds',String(seconds),...(runtimeProbe?['-RuntimeProbe']:[]),...(stopOnInputEof?['-StopOnInputEof']:[])],{windowsHide:true,stdio:['pipe','pipe',captureDiagnostics?'pipe':'inherit'],
    env:{SystemRoot:systemRoot,LOCALAPPDATA:process.env.LOCALAPPDATA??'',TEMP:process.env.TEMP??'',TMP:process.env.TMP??''}});
}
export async function* boundedLines(stream,max=64*1024){
  let pending=Buffer.alloc(0);
  for await(const chunk of stream){
    pending=Buffer.concat([pending,Buffer.from(chunk)]);
    for(;;){
      const i=pending.indexOf(10);if(i<0)break;
      if(i>max)fail();
      const line=pending.subarray(0,i).toString('utf8');pending=pending.subarray(i+1);
      yield JSON.parse(line);
    }
    if(pending.length>max)fail();
  }
  if(pending.length)fail();
}
// Session driver is separate from Windows launch so EOF/revocation races can
// be regression-tested with a real ordinary child and loopback HTTP fixtures.
const stageLog=(phase,fields={})=>console.error('[03h] broker '+phase+' '+JSON.stringify(fields));
const routeLabels=new Map(Object.entries({
  '/v1/plugins/register':'register','/v1/plugins/heartbeat':'heartbeat',
  '/v1/plugins/poll':'poll','/v1/plugins/complete':'complete',
  '/api/fs/list':'list','/api/fs/get':'get'
}));
const routeLabel=route=>routeLabels.get(route)??'rejected';
export async function runBrokerSession(child,broker,log=stageLog){
  let spawnFailed=false,pipeFailed=false,closing=false,reason='worker_stdout_eof';
  let count=0;
  const started=Date.now();
  const closed=new Promise(resolve=>{
    child.once('error',()=>{spawnFailed=true;log('launcher_error')});
    // close, not exit: wait for the stdio handles to close as well.
    child.once('close',(code,signal)=>resolve({code,signal,spawnFailed}));
  });
  child.stdin.on('error',()=>{pipeFailed=true});
  function send(o){
    const s=JSON.stringify(o);if(Buffer.byteLength(s)>512*1024)fail();
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{reject(Error('broker pipe write deadline'));child.stdin.destroy()},4000);
      try{child.stdin.write(s+'\n',err=>{
        clearTimeout(timer);if(err)reject(err);else resolve();
      })}catch(e){clearTimeout(timer);reject(e)}
    });
  }
  function closeInput(why){
    if(closing)return;
    closing=true;reason=why;
    log('input_close_requested',{reason});
    if(!child.stdin.destroyed)child.stdin.end();
  }
  let protocolFailed=false;
  try{
    await send(broker.publicBoot);
    log('bootstrap_sent');
    for await(const msg of boundedLines(child.stdout)){
      if(!exact(msg,['kind','route','body'])||msg.kind!=='request'||typeof msg.route!=='string')fail();
      // Still drain stdout after EOF, but never forward a new operation.
      if(closing)continue;
      const route=routeLabel(msg.route);
      const seq=++count;
      // Bounded redacted progress: no paths, tokens, request or reply bodies.
      const trace=seq<=24||(seq<=10000&&seq%100===0);
      if(trace)log('request_begin',{seq,route});
      let response;
      try{response={kind:'response',ok:true,data:await broker.call(msg.route,msg.body)}}
      catch{response={kind:'response',ok:false}}
      if(trace)log('request_end',{seq,route,ok:response.ok});
      if(broker.revoked){
        log('authorization_lost',{seq,route});
        // Keep the existing protocol: final negative response, then EOF.
        // EOF is an actual native shutdown trigger in the worker launcher.
        try{await send(response)}finally{closeInput('prism_authorization_lost')}
      }else await send(response);
    }
  }catch{
    protocolFailed=true;
    log('session_error',{phase:closing?'shutdown':'protocol'});
    closeInput('session_error');
  }finally{closeInput('worker_stdout_eof')}
  const result=await closed;
  const final={...result,reason,revoked:broker.revoked,protocolFailed,pipeFailed,elapsedMs:Date.now()-started};
  log('launcher_closed',final);
  return final;
}
async function main(){
  if(process.argv.length!==4||process.argv[2]!=='--integration-test'||process.platform!=='win32')fail();
  const root=resolve(process.argv[3]);
  const chunks=[];let n=0;
  // This EOF only delimits the Rust bootstrap; it is NOT a shutdown signal.
  for await(const c of process.stdin){n+=c.length;if(n>65536)fail();chunks.push(c)}
  const boot=JSON.parse(Buffer.concat(chunks).toString('utf8'));
  const broker=makeBroker(boot);
  stageLog('bootstrap_received');
  const child=launchSandbox({entry:join(root,'src','sandbox-worker.mjs'),
      adapter:join(root,'src','sandbox-adapter.mjs'),stopOnInputEof:true});
  const r=await runBrokerSession(child,broker);
  // Never turn a forced stop, protocol failure, signal or child error into success.
  if(r.code!==0||r.signal||r.spawnFailed||r.protocolFailed||r.pipeFailed)process.exitCode=1;
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url)
  main().catch(()=>{console.error('Plugin broker stopped (redacted)');process.exitCode=1});
