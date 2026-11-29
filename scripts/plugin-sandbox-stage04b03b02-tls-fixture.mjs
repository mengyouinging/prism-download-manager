// TEST-ONLY synthetic certificates and ephemeral keys. No private key is
// committed, and no installation package uses this module. A subprocess is
// used only by the Windows integration test. Never provision this test CA.
import https from 'node:https';
import http from 'node:http';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {X509Certificate,createHash} from 'node:crypto';

let cached;
function makeTestCertificates(){
  const dir=mkdtempSync(join(tmpdir(),'prism-ci-tls-'));
  const run=(...args)=>{
    const r=spawnSync('openssl',args,{cwd:dir,stdio:['ignore','pipe','pipe'],windowsHide:true,timeout:15000});
    if(r.error||r.status!==0)throw Error('test-only OpenSSL certificate generation failed');
  };
  const read=n=>readFileSync(join(dir,n),'utf8');
  try{
    // Fast ephemeral P-256 keys; the CA key never leaves the temp directory.
    run('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes',
      '-keyout','ca.key','-out','ca.pem','-sha256','-days','2','-subj','/CN=Prism CI only CA',
      '-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign');
    const out={ca:read('ca.pem')};
    for(const [name,san,serial] of [['good','IP:127.0.0.1','1001'],
      ['rogue','IP:127.0.0.1','1002'],['wrongname','DNS:wrong.invalid','1003']]){
      run('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes',
        '-keyout',name+'.key','-out',name+'.csr','-subj','/CN=Prism CI '+name);
      writeFileSync(join(dir,name+'.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName='+san+'\n');
      run('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-set_serial',serial,
        '-out',name+'.pem','-days','2','-sha256','-extfile',name+'.ext');
      const cert=read(name+'.pem');
      out[name]={cert,key:read(name+'.key'),sha256:createHash('sha256').update(new X509Certificate(cert).raw).digest('hex')};
    }
    return out;
  }finally{rmSync(dir,{recursive:true,force:true})}
}
const get=()=>cached??=makeTestCertificates();
// Lazy: old fixture-only filters do not require OpenSSL at all.
export const tlsFixture={
  get ca(){return get().ca},get good(){return get().good},
  get rogue(){return get().rogue},get wrongname(){return get().wrongname},
};

async function proxy(backend){
  if(!Number.isInteger(backend)||backend<1||backend>65535)throw Error('invalid fixture backend');
  const server=https.createServer({key:tlsFixture.good.key,cert:tlsFixture.good.cert,minVersion:'TLSv1.2'},(req,res)=>{
    if(req.method!=='POST'||req.url!=='/api/fs/list'){res.writeHead(404).end();req.resume();return}
    const upstream=http.request({host:'127.0.0.1',port:backend,path:req.url,method:'POST',agent:false,
      headers:{'content-type':'application/json','authorization':req.headers.authorization??''}},r=>{
      res.writeHead(r.statusCode??502,{'content-type':'application/json'});r.pipe(res);
      r.on('error',()=>res.destroy());
    });
    upstream.on('error',()=>{if(!res.headersSent)res.writeHead(502).end();else res.destroy()});
    req.on('aborted',()=>upstream.destroy());
    res.on('close',()=>{if(!res.writableFinished)upstream.destroy()});
    req.pipe(upstream);
  });
  await new Promise((ok,bad)=>{server.once('error',bad);server.listen(0,'127.0.0.1',ok)});
  // Only test port and public certificate metadata, no authentication header.
  process.stdout.write(JSON.stringify({port:server.address().port,ca_pem:tlsFixture.ca,leaf_sha256:tlsFixture.good.sha256})+'\n');
  process.stdin.resume();
  const stop=()=>{server.close();server.closeAllConnections();};
  process.stdin.once('end',stop);process.stdin.once('error',stop);
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url)
  proxy(Number(process.argv[2])).catch(()=>{console.error('synthetic TLS fixture failed');process.exitCode=1});
