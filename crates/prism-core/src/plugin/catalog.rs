//! Local, non-executable plugin candidate catalog. A checksum verifies bytes,
//! not publisher identity. Production loading remains disabled.
use super::Manifest;
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},sync::Mutex,time::Duration};

const MAX_PACKAGE:usize=32*1024*1024;
const MAX_MANIFEST:usize=128*1024;
const REPO:&str="https://github.com/mengyouinging/prism-cloud-plugins";
static LOCK:Mutex<()>=Mutex::new(());
const DRIVES:[(&str,u8);8]=[("baidu",8),("ali",16),("quark",8),("123",8),("mobile",8),("tianyi",8),("xunlei",8),("uc",8)];

type R<T>=Result<T,String>;
fn err(_:impl std::fmt::Display)->String{"Plugin catalog operation failed".into()}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Drive {enabled:bool,threads:u8}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    requested:bool,
    drives:BTreeMap<String,Drive>,
    staged:Option<Manifest>,
    previous:Option<Manifest>,
}
impl Default for State{
    fn default()->Self{
        Self{requested:false,drives:DRIVES.into_iter().map(|(id,threads)|
            (id.to_string(),Drive{enabled:false,threads})).collect(),staged:None,previous:None}
    }
}
fn valid_digest(x:&str)->bool{x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit())}
fn validate(m:&Manifest)->R<()>{
    m.validate().map_err(|_|"Invalid plugin manifest".to_string())?;
    if m.id!="cloud"||m.upstream_repo!=REPO||m.update_url!=format!("{REPO}/releases"){
        return Err("Unexpected plugin identity".into())
    }
    Ok(())
}
fn bounded(path:&Path,max:usize)->R<Vec<u8>>{
    let meta=fs::symlink_metadata(path).map_err(err)?;
    if !meta.file_type().is_file()||meta.len()>max as u64{return Err("Invalid plugin file".into())}
    let mut bytes=Vec::new();
    File::open(path).map_err(err)?.take(max as u64+1).read_to_end(&mut bytes).map_err(err)?;
    if bytes.len()>max{return Err("Plugin file too large".into())}
    Ok(bytes)
}
fn read_state(root:&Path)->R<State>{
    let p=root.join("catalog.json");
    if !p.try_exists().map_err(err)?{return Ok(State::default())}
    let s:State=serde_json::from_slice(&bounded(&p,MAX_MANIFEST)?).map_err(err)?;
    if s.drives.len()!=8||DRIVES.iter().any(|(id,_)|
        !s.drives.get(*id).is_some_and(|x|(1..=32).contains(&x.threads))){
        return Err("Invalid plugin settings".into())
    }
    for m in [&s.staged,&s.previous].into_iter().flatten(){validate(m)?}
    Ok(s)
}
fn atomic(root:&Path,file:&str,bytes:&[u8])->R<()>{
    fs::create_dir_all(root).map_err(err)?;
    let tmp=root.join(format!(".{}.tmp",uuid::Uuid::new_v4()));
    let dst=root.join(file);
    let result=(||{
        let mut f=OpenOptions::new().create_new(true).write(true).open(&tmp).map_err(err)?;
        f.write_all(bytes).map_err(err)?;f.sync_all().map_err(err)?;drop(f);
        fs::rename(&tmp,&dst).map_err(err)
    })();
    if result.is_err(){let _=fs::remove_file(&tmp);}
    result
}
fn save(root:&Path,s:&State)->R<()>{
    atomic(root,"catalog.json",&serde_json::to_vec(s).map_err(err)?)
}
pub fn inbox(root:&Path)->R<PathBuf>{
    let p=root.join("incoming");fs::create_dir_all(&p).map_err(err)?;Ok(p)
}
fn incoming(root:&Path)->R<Option<(Manifest,Vec<u8>)>>{
    let p=root.join("incoming");
    let m=p.join("manifest.json");let z=p.join("cloud-payload.zip");
    let has_m=m.try_exists().map_err(err)?;let has_z=z.try_exists().map_err(err)?;
    if !has_m&&!has_z{return Ok(None)}
    if !has_m||!has_z{return Err("Incomplete candidate".into())}
    let m:Manifest=serde_json::from_slice(&bounded(&m,MAX_MANIFEST)?).map_err(err)?;
    validate(&m)?;
    let bytes=bounded(&z,MAX_PACKAGE)?;
    m.verify_payload(&bytes).map_err(|_|"Plugin checksum mismatch".to_string())?;
    Ok(Some((m,bytes)))
}
fn installed(root:&Path,m:&Manifest)->R<()>{
    validate(m)?;
    let p=root.join("packages").join(format!("{}.zip",m.checksum.to_ascii_lowercase()));
    m.verify_payload(&bounded(&p,MAX_PACKAGE)?).map_err(|_|"Staged checksum mismatch".into())
}
fn summary(m:&Manifest)->Value{json!({"version":m.version,"checksum":m.checksum,"upstream":m.upstream_version_or_commit})}
fn snapshot_unlocked(root:&Path,s:&State)->R<Value>{
    let staged=if let Some(m)=&s.staged{installed(root,m)?;summary(m)}else{Value::Null};
    let previous=if let Some(m)=&s.previous{installed(root,m)?;summary(m)}else{Value::Null};
    let (candidate,candidate_error)=match incoming(root){
        Ok(Some((m,_)))=>(summary(&m),false),
        Ok(None)=>(Value::Null,false),
        Err(_)=>(Value::Null,true),
    };
    let update_available=(!candidate.is_null())&&(staged.is_null()||candidate["checksum"]!=staged["checksum"]);
    Ok(json!({"runtime_ready":false,"running":false,"requested":s.requested,"drives":s.drives,
        "staged":staged,"previous":previous,"candidate":candidate,"candidate_error":candidate_error,
        "update_available":update_available}))
}
pub fn snapshot(root:&Path)->R<Value>{
    let _guard=LOCK.lock().map_err(err)?;snapshot_unlocked(root,&read_state(root)?)
}
pub fn preferences(root:&Path,requested:Option<bool>,drive:Option<String>,enabled:Option<bool>,threads:Option<u8>)->R<Value>{
    let _guard=LOCK.lock().map_err(err)?;let mut s=read_state(root)?;
    if let Some(v)=requested{s.requested=v;}
    match drive{
        Some(id)=>{
            let d=s.drives.get_mut(&id).ok_or("Unknown drive")?;
            if let Some(v)=enabled{d.enabled=v}
            if let Some(n)=threads{if !(1..=32).contains(&n){return Err("Invalid thread count".into())}d.threads=n;}
        },
        None=>{if enabled.is_some()||threads.is_some(){return Err("Missing drive".into())}},
    }
    // These are future preferences, not permission to start arbitrary code.
    save(root,&s)?;snapshot_unlocked(root,&s)
}
pub fn stage(root:&Path,expected:&str)->R<Value>{
    let _guard=LOCK.lock().map_err(err)?;
    if !valid_digest(expected){return Err("Independent SHA-256 required".into())}
    let mut s=read_state(root)?;
    let (m,bytes)=incoming(root)?.ok_or("Candidate missing")?;
    if !m.checksum.eq_ignore_ascii_case(expected){return Err("Independent SHA-256 mismatch".into())}
    let packages=root.join("packages");
    let name=format!("{}.zip",m.checksum.to_ascii_lowercase());
    if packages.join(&name).try_exists().map_err(err)?{
        installed(root,&m)?;
    }else{
        atomic(&packages,&name,&bytes)?;
        installed(root,&m)?;
    }
    if s.staged.as_ref().is_none_or(|old|!old.checksum.eq_ignore_ascii_case(&m.checksum)){
        s.previous=s.staged.take();s.staged=Some(m);save(root,&s)?;
    }
    snapshot_unlocked(root,&s)
}
pub fn rollback(root:&Path)->R<Value>{
    let _guard=LOCK.lock().map_err(err)?;let mut s=read_state(root)?;
    let p=s.previous.as_ref().ok_or("No previous candidate")?;
    installed(root,p)?;
    if let Some(m)=&s.staged{installed(root,m)?}
    std::mem::swap(&mut s.staged,&mut s.previous);save(root,&s)?;
    snapshot_unlocked(root,&s)
}
/// Fixed public metadata endpoint. No token, redirects, payload download or
/// automatic execution. A 404 is "no published release", not "up to date".
pub async fn check_release()->R<Value>{
    let client=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(12)).user_agent("Prism-plugin-candidate/1").build().map_err(err)?;
    let mut r=client.get("https://api.github.com/repos/mengyouinging/prism-cloud-plugins/releases/latest")
        .header("Accept","application/vnd.github+json").send().await.map_err(err)?;
    if r.status()==reqwest::StatusCode::NOT_FOUND{return Ok(json!({"status":"not_published"}))}
    if r.status()!=reqwest::StatusCode::OK{return Err("Could not check plugin releases".into())}
    let mut bytes=Vec::new();
    while let Some(chunk)=r.chunk().await.map_err(err)?{
        if bytes.len()+chunk.len()>1024*1024{return Err("Release response too large".into())}
        bytes.extend_from_slice(&chunk);
    }
    let v:Value=serde_json::from_slice(&bytes).map_err(err)?;
    let tag=v["tag_name"].as_str().filter(|s|!s.is_empty()&&s.len()<=128&&!s.chars().any(char::is_control))
        .ok_or("Invalid release metadata")?;
    if v["draft"]!=false||v["prerelease"]!=false{return Err("Unexpected release metadata".into())}
    Ok(json!({"status":"published","tag":tag}))
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::plugin::Capability;
    use sha2::{Digest,Sha256};
    fn candidate(root:&Path,bytes:&[u8],version:&str)->String{
        let digest=hex::encode(Sha256::digest(bytes));
        let m=Manifest{id:"cloud".into(),name:"cloud".into(),version:version.into(),
            upstream_repo:REPO.into(),upstream_version_or_commit:"fixture".into(),update_url:format!("{REPO}/releases"),
            checksum:digest.clone(),capabilities:vec![Capability::Resolve],allowed_domains:vec!["example.com".into()]};
        let p=inbox(root).unwrap();
        fs::write(p.join("cloud-payload.zip"),bytes).unwrap();
        fs::write(p.join("manifest.json"),serde_json::to_vec(&m).unwrap()).unwrap();
        digest
    }
    #[test]
    fn catalog_candidate_and_rollback(){
        let d=tempfile::tempdir().unwrap();let root=d.path();
        assert_eq!(snapshot(root).unwrap()["runtime_ready"],false);
        let a=candidate(root,b"fixture a","0.1.0");
        assert!(stage(root,&"0".repeat(64)).is_err());
        assert_eq!(stage(root,&a).unwrap()["staged"]["checksum"],a);
        let b=candidate(root,b"fixture b","0.2.0");
        assert_eq!(snapshot(root).unwrap()["update_available"],true);
        assert_eq!(stage(root,&b).unwrap()["previous"]["checksum"],a);
        assert_eq!(rollback(root).unwrap()["staged"]["checksum"],a);
        let v=preferences(root,Some(true),Some("baidu".into()),Some(true),Some(12)).unwrap();
        assert_eq!(v["running"],false);assert_eq!(v["requested"],true);assert_eq!(v["drives"]["baidu"]["threads"],12);
        assert!(preferences(root,None,Some("baidu".into()),None,Some(33)).is_err());
        fs::write(root.join("incoming/cloud-payload.zip"),b"tampered").unwrap();
        assert_eq!(snapshot(root).unwrap()["candidate_error"],true);
        assert!(stage(root,&b).is_err());
    }
}
