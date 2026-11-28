// Run from any working directory. Only patch known source anchors; fail closed
// on a different layout. New files are already supplied by the overlay.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
const root = fileURLToPath(new URL('..', import.meta.url));
const base = '232dd7045a58f6428c793d1e96fd4d796ac43f66';
const git = (...args) => execFileSync('git', args, {cwd: root, encoding: 'utf8', stdio: ['ignore','pipe','pipe']});
try { git('merge-base','--is-ancestor',base,'HEAD'); }
catch { throw new Error('Not descended from official v1.2.7 release commit; fetch the upstream tag and create the correct branch first.'); }
if (!existsSync(resolve(root,'crates/prism-core/src/plugin.rs'))) throw new Error('Missing overlay plugin.rs');
const changes = [
  ['crates/prism-core/src/lib.rs', [
    ['pub mod platform;', 'pub mod platform;\npub mod plugin;'],
  ]],
  ['crates/prism-core/src/ipc.rs', [
    ['    pub info: IpcInfo,\n    file: PathBuf,', '    pub info: IpcInfo,\n    pub plugins: Arc<crate::plugin::PluginRegistry>,\n    file: PathBuf,'],
    ['        let app = Router::new()\n            .route("/v1/health", get(health))',
     '        let plugins = Arc::new(crate::plugin::PluginRegistry::default());\n        let app = Router::new()\n            .route("/v1/health", get(health))'],
    ['            .route("/v1/message", post(message))\n            .with_state(state);',
     '            .route("/v1/message", post(message))\n            .with_state(state)\n            .merge(crate::plugin::routes(plugins.clone()));'],
    ['        Ok(Self {\n            info,\n            file:', '        Ok(Self {\n            info,\n            plugins,\n            file:'],
  ]]
];
const staged = [];
for (const [name, edits] of changes) {
  const file = resolve(root,name);
  const old = readFileSync(file,'utf8');
  const crlf = old.includes('\r\n');
  let text = old.replace(/\r\n/g,'\n');
  for (const [from,to] of edits) {
    if (text.includes(to)) {
      if (text.split(to).length !== 2) throw new Error(`Ambiguous applied anchor in ${name}`);
      continue;
    }
    if (text.split(from).length !== 2) throw new Error(`Missing or ambiguous anchor in ${name}; no writes made.`);
    text = text.replace(from,to);
  }
  staged.push([file,crlf ? text.replace(/\n/g,'\r\n') : text]);
}
for (const [file,text] of staged) writeFileSync(file,text,'utf8');
console.log('Stage 1 IPC wiring applied. Review git diff; commit the module, wiring, workflow, scripts and docs.');
