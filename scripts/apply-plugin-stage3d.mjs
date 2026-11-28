// Minimal idempotent wiring: only Windows ipc.json publication changes.
import {readFileSync,writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
const root=fileURLToPath(new URL('..',import.meta.url));
const f=resolve(root,'crates/prism-core/src/ipc.rs');
const before=readFileSync(f,'utf8');
const crlf=before.includes('\r\n');
let s=before.replace(/\r\n/g,'\n');
const old='fn write_info(path: &Path, info: &IpcInfo) -> std::io::Result<()> {';
const replacement=`#[cfg(windows)]
#[path = "ipc_private_windows.rs"]
mod private_windows;

#[cfg(windows)]
fn write_info(path: &Path, info: &IpcInfo) -> std::io::Result<()> {
    private_windows::write_private(path, &serde_json::to_vec_pretty(info)?)
}

#[cfg(not(windows))]
${old}`;
if(s.includes(replacement)){
  console.log('Stage 3D IPC ACL wiring already applied');
}else{
  if(s.split(old).length!==2)throw Error('IPC source anchor missing or ambiguous; no writes made');
  s=s.replace(old,replacement);
  writeFileSync(f,crlf?s.replace(/\n/g,'\r\n'):s,'utf8');
  console.log('Stage 3D private IPC metadata writer applied');
}
