from pathlib import Path
import subprocess
root = Path(__file__).resolve().parents[1]
subprocess.run([
    'git','merge-base','--is-ancestor',
    'ba408edc7977c15f8dbaabbaa373a6d716e555c7','HEAD'
], cwd=root, check=True)
f=root/'crates/prism-core/src/plugin.rs'
s=f.read_text(encoding='utf-8')
for a,b in [
 ('pub const PROTOCOL_VERSION:',
  'mod dispatch;\npub use dispatch::{Reply, CallError, ErrorCode};\n#[cfg(test)] mod supervisor;\npub const PROTOCOL_VERSION:'),
 ('    deadline: Instant,\n}',
  '    deadline: Instant,\n    work: dispatch::Work,\n}'),
 ('registered: false, deadline: now + LEASE,',
  'registered: false, deadline: now + LEASE, work: dispatch::Work::default(),'),
 ('        .with_state(registry)\n}',
  '        .with_state(registry.clone())\n        .merge(dispatch::routes(registry))\n}')]:
    if b in s:
        continue
    if s.count(a)!=1:
        raise SystemExit('Unexpected source anchor: '+a)
    s=s.replace(a,b,1)
f.write_text(s, encoding='utf-8', newline='\n')
print('Stage 2a wiring applied; review git diff.')
