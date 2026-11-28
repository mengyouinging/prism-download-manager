import {readFileSync} from 'node:fs';
import {setTimeout as sleep} from 'node:timers/promises';
const b=JSON.parse(readFileSync(0,'utf8'));
async function post(path,body){
  const r=await fetch(
    `http://127.0.0.1:${b.port}/v1/plugins/${path}`,{
      method:'POST',
      headers:{
        Authorization:`Bearer ${b.token}`,
        'Content-Type':'application/json'
      },
      body:JSON.stringify(body),
      redirect:'error',
      signal:AbortSignal.timeout(2000)
    }
  );
  if(!r.ok)throw Error('IPC');
  return r.status===204?null:r.json();
}
try{
  await post('register',{
    plugin_id:b.plugin_id,version:b.version,
    protocol:1,capabilities:b.capabilities
  });
  for(;;){
    await post('heartbeat',{plugin_id:b.plugin_id});
    const j=await post('poll',{plugin_id:b.plugin_id});
    if(j){
      if(j.operation.url?.endsWith('/crash'))process.exit(17);
      await post('complete',{
        plugin_id:b.plugin_id,id:j.id,
        reply:{
          kind:'resolved',
          file:{
            direct_url:j.operation.url,
            filename:'fixture.bin',size:1,expires_at:null
          }
        }
      });
    }
    await sleep(100);
  }
}catch{process.exitCode=1}
