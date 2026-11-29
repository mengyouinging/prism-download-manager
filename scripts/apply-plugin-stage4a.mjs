// Minimal, idempotent wiring. Verify all anchors before modifying any file.
import {readFileSync,writeFileSync,readdirSync,existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
const root=fileURLToPath(new URL('..',import.meta.url));
const pending=new Map();
function load(rel){
  if(pending.has(rel))return pending.get(rel);
  const raw=readFileSync(resolve(root,rel),'utf8');
  const entry={raw,text:raw.replace(/\r\n/g,'\n'),crlf:raw.includes('\r\n')};pending.set(rel,entry);return entry;
}
function edit(rel,old,updated){
  const f=load(rel);
  if(f.text.includes(updated)){
    if(f.text.split(updated).length!==2)throw Error(`Ambiguous applied anchor: ${rel}`);
    return;
  }
  if(f.text.split(old).length!==2)throw Error(`Missing or ambiguous anchor: ${rel}`);
  f.text=f.text.replace(old,updated);
}
const core='crates/prism-core/src/plugin.rs',main='app/src-tauri/src/main.rs',settings='app/src/views/sheets/SettingsSheet.tsx';
for(const rel of ['crates/prism-core/src/plugin/catalog.rs','crates/prism-core/src/plugin/idm.rs',
'app/src-tauri/src/plugin_settings.rs','app/src/views/sheets/PluginSettings.tsx'])if(!existsSync(resolve(root,rel)))throw Error(`Missing ${rel}`);
// Check declarations independently: later stages may insert other modules or uses.
function wireCoreModules(rel){
  const f=load(rel), lines=f.text.split('\n');
  const anchors=lines.map((line,i)=>/^mod[ \t]+dispatch[ \t]*;[ \t]*$/.test(line)?i:-1).filter(i=>i>=0);
  if(anchors.length!==1)throw Error(`Missing or ambiguous dispatch anchor: ${rel}`);
  const missing=[];
  for(const name of ['catalog','idm']){
    const declaration=new RegExp(`^(?:pub(?:\\([^)]*\\))?[ \\t]+)?mod[ \\t]+${name}[ \\t]*;[ \\t]*$`);
    const publicDeclaration=new RegExp(`^pub[ \\t]+mod[ \\t]+${name}[ \\t]*;[ \\t]*$`);
    const matches=lines.filter(line=>declaration.test(line));
    if(matches.length>1 || (matches.length===1 && !publicDeclaration.test(matches[0])))
      throw Error(`Ambiguous or incompatible ${name} module declaration: ${rel}`);
    if(matches.length===0)missing.push(`pub mod ${name};`);
  }
  if(missing.length){
    lines.splice(anchors[0]+1,0,...missing);
    f.text=lines.join('\n');
  }
}
wireCoreModules(core);
edit(main,'mod commands;','mod commands;\nmod plugin_settings;');
edit(main,'            commands::bootstrap,',`            commands::bootstrap,
            plugin_settings::plugin_catalog_status,
            plugin_settings::plugin_catalog_preferences,
            plugin_settings::plugin_catalog_stage,
            plugin_settings::plugin_catalog_rollback,
            plugin_settings::plugin_catalog_open_inbox,
            plugin_settings::plugin_catalog_check_release,
            plugin_settings::plugin_idm_scan,
            plugin_settings::plugin_idm_open,`);
edit(settings,'import { checkForUpdates } from "../UpdateBanner";',
`import { checkForUpdates } from "../UpdateBanner";
import { PluginSettings, IdmMigration } from "./PluginSettings";`);
edit(settings,'  { id: "browser", label: tk("Browser integration"), icon: "browser" },',
`  { id: "browser", label: tk("Browser integration"), icon: "browser" },
  { id: "plugins", label: tk("Plugins"), icon: "options" },`);
edit(settings,'    case "browser":\n      return <BrowserIntegration />;',
`    case "browser":
      return <><BrowserIntegration /><IdmMigration /></>;
    case "plugins":
      return <PluginSettings />;`);
const zh=JSON.parse(readFileSync(resolve(root,'scripts/plugin-stage4-locales.json'),'utf8'));
const locales=readdirSync(resolve(root,'app/src/locales')).filter(x=>x.endsWith('.json'));
if(!locales.includes('zh.json')||!locales.includes('en.json'))throw Error('Missing locale catalogs');
for(const file of locales){
  const rel='app/src/locales/'+file, f=load(rel), data=JSON.parse(f.text);
  const add=Object.entries(zh).filter(([k])=>!Object.hasOwn(data,k)).map(([k,v])=>[k,file==='zh.json'?v:k]);
  if(add.length){
    const trimmed=f.text.trimEnd();
    if(!trimmed.endsWith('}'))throw Error(`Invalid catalog shape ${rel}`);
    const before=trimmed.slice(0,-1).trimEnd();
    const separator=Object.keys(data).length?',\n':'\n';
    f.text=before+separator+add.map(([k,v])=>'  '+JSON.stringify(k)+': '+JSON.stringify(v)).join(',\n')+'\n}\n';
    JSON.parse(f.text);
  }
}
for(const [rel,f] of pending){
  const out=f.crlf?f.text.replace(/\n/g,'\r\n'):f.text;
  if(out!==f.raw)writeFileSync(resolve(root,rel),out,'utf8');
}
console.log('Stage 4A settings + locale wiring applied. Review and commit all changes.');
