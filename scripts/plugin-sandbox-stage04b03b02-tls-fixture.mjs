// TEST-ONLY synthetic certificates and ephemeral keys. No private key is
// committed or written to disk, and no installation package uses this module. A subprocess is
// used only by the Windows integration test. Never provision this test CA.
import https from 'node:https';
import http from 'node:http';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {X509Certificate,createHash,generateKeyPairSync,sign} from 'node:crypto';

// Test-only, fixed-shape X.509 v3 DER encoder. No arbitrary certificate input,
// private keys on disk, external executable, or production provisioning use.
// Node's actual TLS engine still verifies the CA chain, dates, SAN and pin.
const octets=(...parts)=>Buffer.concat(parts.map(p=>Buffer.from(p)));
function der(tag,...parts){
  const bytes=octets(...parts);
  if(bytes.length>65535)throw Error('synthetic certificate too large');
  const length=bytes.length<128?[bytes.length]:bytes.length<256?[0x81,bytes.length]:
    [0x82,bytes.length>>>8,bytes.length&255];
  return octets([tag,...length],bytes);
}
const seq=(...p)=>der(0x30,...p);
const oid=hex=>der(0x06,Buffer.from(hex,'hex'));
function integer(n){
  if(!Number.isInteger(n)||n<0||n>32767)throw Error('invalid synthetic serial');
  return der(0x02,n<128?[n]:n<256?[0,n]:[n>>>8,n&255]);
}
const bitString=(value,unused=0)=>der(0x03,[unused],value);
const algorithm=()=>seq(oid('2a8648ce3d040302')); // ecdsa-with-SHA256
const distinguishedName=cn=>seq(der(0x31,seq(oid('550403'),der(0x0c,Buffer.from(cn,'utf8')))));
function certTime(date){
  const iso=date.toISOString().replace(/[-:]/g,'').replace('T','').slice(0,14);
  const year=date.getUTCFullYear();
  return der(year>=1950&&year<2050?0x17:0x18,Buffer.from((year>=1950&&year<2050?iso.slice(2):iso)+'Z','ascii'));
}
const extension=(id,value,critical=false)=>seq(oid(id),...(critical?[der(0x01,[0xff])]:[]),der(0x04,value));
function issueCertificate({serial,subject,issuer,key,signer,validity,ca=false,san}){
  const extensions=[
    extension('551d13',ca?seq(der(0x01,[0xff]),integer(0)):seq(),true),
    extension('551d0f',ca?bitString([0x06],1):bitString([0x80],7),true),
    ...(!ca?[
      extension('551d25',seq(oid('2b06010505070301'))), // serverAuth
      extension('551d11',seq(san==='ip'?der(0x87,[127,0,0,1]):der(0x82,Buffer.from('wrong.invalid','ascii')))),
    ]:[]),
  ];
  const tbs=seq(der(0xa0,integer(2)),integer(serial),algorithm(),
    issuer,validity,subject,key.publicKey.export({type:'spki',format:'der'}),
    der(0xa3,seq(...extensions)));
  const raw=seq(tbs,algorithm(),bitString(sign('sha256',tbs,signer)));
  const certificate=new X509Certificate(raw);
  return {certificate,cert:certificate.toString(),sha256:createHash('sha256').update(raw).digest('hex')};
}
let cached;
function makeTestCertificates(){
  const pair=()=>generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const caKey=pair();
  const caName=distinguishedName('Prism CI only CA');
  const now=Date.now();
  const validity=seq(certTime(new Date(now-5*60*1000)),certTime(new Date(now+2*24*60*60*1000)));
  const ca=issueCertificate({serial:1000,subject:caName,issuer:caName,key:caKey,signer:caKey.privateKey,validity,ca:true});
  if(!ca.certificate.ca||!ca.certificate.verify(caKey.publicKey))throw Error('synthetic CA verification failed');
  const out={ca:ca.cert};
  for(const [name,san,serial] of [['good','ip',1001],['rogue','ip',1002],['wrongname','dns',1003]]){
    const key=pair();
    const leaf=issueCertificate({serial,subject:distinguishedName('Prism CI '+name),issuer:caName,
      key,signer:caKey.privateKey,validity,san});
    if(leaf.certificate.ca||!leaf.certificate.verify(caKey.publicKey)||
      !leaf.certificate.checkPrivateKey(key.privateKey)||
      (san==='ip'?leaf.certificate.checkIP('127.0.0.1')!=='127.0.0.1':
        leaf.certificate.checkIP('127.0.0.1')!==undefined||leaf.certificate.checkHost('wrong.invalid')!=='wrong.invalid'))
      throw Error('synthetic leaf verification failed');
    out[name]={cert:leaf.cert,key:key.privateKey.export({type:'pkcs8',format:'pem'}),sha256:leaf.sha256};
  }
  if(new Set(['good','rogue','wrongname'].map(name=>out[name].sha256)).size!==3)throw Error('synthetic leaf collision');
  return out;
}
const get=()=>cached??=makeTestCertificates();
// Lazy: unrelated tests do not generate certificates.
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
