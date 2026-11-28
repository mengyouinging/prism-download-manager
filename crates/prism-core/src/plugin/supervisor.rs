//! Embedded CI fixture only. NOT a production launcher.
use super::*;
use crate::ipc::{IpcServer,IpcHandler,BoxFuture};
use tokio::{
    io::AsyncWriteExt,process::Command,
    sync::oneshot,task::JoinHandle
};
use std::process::Stdio;
use serde_json::json;

struct Echo;
impl IpcHandler for Echo {
    fn handle(&self,_:serde_json::Value)->BoxFuture<serde_json::Value>{
        Box::pin(async{json!({"ok":true})})
    }
}

struct Run {
    stop:Option<oneshot::Sender<()>>,
    done:JoinHandle<()>
}

impl Drop for Run {
    fn drop(&mut self){
        if let Some(tx)=self.stop.take(){
            let _=tx.send(());
        }
    }
}

async fn start(s:&IpcServer,dir:&std::path::Path)->Run {
    let script=dir.join("fixture.mjs");
    std::fs::write(&script,include_str!("fixture.mjs")).unwrap();
    let m=Manifest{
        id:"cloud".into(),name:"Fixture".into(),version:"0.2.0".into(),
        upstream_repo:"https://github.com/example/cloud".into(),
        upstream_version_or_commit:"fixture".into(),
        update_url:"https://github.com/example/cloud/releases".into(),
        checksum:hex::encode(Sha256::digest(include_bytes!("fixture.mjs"))),
        capabilities:vec![Capability::Resolve,Capability::List,Capability::Refresh],
        allowed_domains:vec!["example.com".into()]
    };
    let r=s.plugins.clone();
    let g=r.authorize(m.clone()).unwrap();
    let node_name=if cfg!(windows){"node.exe"}else{"node"};
    let node=std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default()
    ).map(|p|p.join(node_name))
      .find(|p|p.is_file()).expect("Node on PATH");
    let mut cmd=Command::new(node);
    cmd.arg(&script).current_dir(dir).env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(v)=std::env::var_os("SystemRoot"){
        cmd.env("SystemRoot",v);
    }
    let mut child=cmd.spawn().unwrap();
    let mut stdin=child.stdin.take().unwrap();
    let boot=json!({
        "port":s.info.port,
        "token":&g.token,
        "plugin_id":&m.id,
        "version":&m.version,
        "capabilities":&m.capabilities
    });
    stdin.write_all(&serde_json::to_vec(&boot).unwrap()).await.unwrap();
    drop(stdin);
    let (tx,mut rx)=oneshot::channel();
    let token=g.token;
    let id=m.id;
    let done=tokio::spawn(async move{
        loop {
            tokio::select!{
                _=&mut rx=>break,
                _=tokio::time::sleep(Duration::from_millis(100))=>{
                    if child.try_wait().ok().flatten().is_some()
                        || r.status(&id)==PluginStatus::Offline{
                        break
                    }
                }
            }
        }
        r.revoke_grant(&id,&token);
        let _=child.kill().await;
        let _=child.wait().await;
    });
    Run{stop:Some(tx),done}
}

async fn running(s:&IpcServer){
    tokio::time::timeout(Duration::from_secs(10),async{
        while s.plugins.status("cloud")!=PluginStatus::Running{
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.unwrap();
}

#[tokio::test]
#[ignore="requires Node on PATH; run in stage 2 CI"]
async fn fixture_lifecycle(){
    let d=tempfile::tempdir().unwrap();
    let s=IpcServer::start(
        Arc::new(Echo),&d.path().join("ipc.json"),"test"
    ).await.unwrap();
    let mut run=start(&s,d.path()).await;
    running(&s).await;
    let (_,reply)=s.plugins.call("cloud",Operation::Resolve{
        url:"https://example.com/file".into()
    }).await.unwrap();
    assert!(matches!(reply,Reply::Resolved{..}));
    assert!(matches!(
        s.plugins.call("cloud",Operation::Resolve{
            url:"https://evil.example/file".into()
        }).await,Err(CallError::Forbidden)
    ));
    assert!(matches!(
        s.plugins.call("cloud",Operation::Resolve{
            url:"https://example.com/crash".into()
        }).await,Err(CallError::Offline)
    ));
    (&mut run.done).await.unwrap();
    assert_eq!(s.plugins.status("cloud"),PluginStatus::Offline);
    let mut run=start(&s,d.path()).await;
    running(&s).await;
    let _=run.stop.take().unwrap().send(());
    (&mut run.done).await.unwrap();
    assert_eq!(s.plugins.status("cloud"),PluginStatus::Offline);
}
