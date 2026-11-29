// Stage 3B: actual cloud repository worker in AppContainer over brokered existing Prism IPC.
// CI fixture only. Never launch a real user's plugin or use account credentials.
use axum::{Json, Router, extract::State, http::{HeaderMap, StatusCode}, routing::post};
use prism_core::{ipc::{BoxFuture, IpcHandler, IpcServer},
    plugin::{Capability, ErrorCode, Manifest, Operation, PluginStatus, Reply}};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, process::Stdio, sync::{Arc, atomic::{AtomicUsize, Ordering}}, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

struct Echo;
impl IpcHandler for Echo {
    fn handle(&self, _: Value) -> BoxFuture<Value> { Box::pin(async {json!({"ok":true})}) }
}

#[derive(Default)]
struct FakeCloud {
    seq: AtomicUsize,
    changed: AtomicUsize,
    forced_refreshes: AtomicUsize,
}

fn authenticated(h: &HeaderMap) -> bool {
    h.get("authorization").and_then(|x|x.to_str().ok())==Some("mock-openlist-only")
}
async fn list(h:HeaderMap, Json(b):Json<Value>) -> (StatusCode,Json<Value>) {
    if !authenticated(&h) || b["path"]!="/fixture" || b["per_page"]!=40 {
        return (StatusCode::FORBIDDEN,Json(json!({"code":403})));
    }
    (StatusCode::OK,Json(json!({"code":200,"data":{"total":1,
        "content":[{"name":"file.bin","size":9,"is_dir":false}]}})))
}
async fn get(State(s):State<Arc<FakeCloud>>, h:HeaderMap, Json(b):Json<Value>)
    -> (StatusCode,Json<Value>) {
    if !authenticated(&h) || b["path"]!="/fixture/file.bin" {
        return (StatusCode::FORBIDDEN,Json(json!({"code":403})));
    }
    let rev=if b["refresh"]==true {
        s.forced_refreshes.fetch_add(1,Ordering::SeqCst);
        s.seq.fetch_add(1,Ordering::SeqCst)+1
    } else {s.seq.load(Ordering::SeqCst)};
    let hash=if s.changed.load(Ordering::SeqCst)==0 {"a".repeat(64)}else{"b".repeat(64)};
    (StatusCode::OK,Json(json!({"code":200,"data":{
        "name":"file.bin","size":9,"is_dir":false,
        "raw_url":format!("https://cdn.example.com/file?revision={rev}"),
        "header":"","hashinfo":"null","hash_info":{"SHA256":hash}}})))
}

#[tokio::test]
#[ignore = "requires checked-out Stage 3D cloud repository, Node, Windows launcher, and packaged candidate; CI only"]
async fn cloud_worker_sandbox_stage3d() {
    let root=PathBuf::from(std::env::var_os("PRISM_CLOUD_ROOT").expect("PRISM_CLOUD_ROOT"));
    assert!(root.is_absolute());
    let worker=root.join("src/sandbox-worker.mjs");
    let broker=PathBuf::from(std::env::var_os("PRISM_BROKER_SCRIPT").expect("PRISM_BROKER_SCRIPT"));
    let candidate:Manifest=serde_json::from_slice(&std::fs::read(root.join("dist/manifest.json")).unwrap()).unwrap();
    let payload=std::fs::read(root.join("dist/cloud-payload.zip")).unwrap();
    candidate.verify_payload(&payload).expect("candidate package digest");
    assert!(candidate.version.starts_with("0.3.0-dev."));
    assert_eq!(candidate.id,"cloud");

    let fake=Arc::new(FakeCloud::default());
    let listener=tokio::net::TcpListener::bind(("127.0.0.1",0)).await.unwrap();
    let port=listener.local_addr().unwrap().port();
    let app=Router::new().route("/api/fs/list",post(list)).route("/api/fs/get",post(get)).with_state(fake.clone());
    let http=tokio::spawn(async move {axum::serve(listener,app).await.unwrap()});

    let dir=tempfile::tempdir().unwrap();
    let s=IpcServer::start(Arc::new(Echo),&dir.path().join("ipc.json"),"test").await.unwrap();
    // A fixture-specific manifest: production candidate remains unchanged.
    let manifest=Manifest{
        id:"cloud".into(),name:"Cloud fixture".into(),version:candidate.version,
        upstream_repo:"https://github.com/mengyouinging/prism-cloud-plugins".into(),
        upstream_version_or_commit:"ci-fixture".into(),
        update_url:"https://github.com/mengyouinging/prism-cloud-plugins/releases".into(),
        checksum:hex::encode(Sha256::digest(std::fs::read(&worker).unwrap())),
        capabilities:vec![Capability::Resolve,Capability::List,Capability::Refresh],
        allowed_domains:vec!["pan.example.com".into(),"cdn.example.com".into()],
    };
    let exe=if cfg!(windows){"node.exe"}else{"node"};
    let node=std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|p|p.join(exe)).find(|p|p.is_file()).expect("Node on PATH");
    // Validate the actual private IPC file (synthetic token) with a
    // running AppContainer before granting the actual cloud worker.
    let mut denial=Command::new(&node);
    // Keep the full Node regression under the original minimal environment,
    // including the actual private IPC file test. TAP provides an independent
    // success marker for that specific test, not merely the suite exit code.
    denial.arg("--test").arg("--test-reporter=tap")
        .arg(broker.parent().unwrap().join("plugin-sandbox.test.mjs")).env_clear()
        .env("PRISM_PRIVATE_IPC_PATH",dir.path().join("ipc.json"))
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for key in ["SystemRoot","LOCALAPPDATA","TEMP","TMP"] {
        if let Some(x)=std::env::var_os(key){denial.env(key,x);}
    }
    let denial_result=denial.output().await.expect("sanitized-env Node suite spawn failed");
    let denial_stdout=String::from_utf8_lossy(&denial_result.stdout);
    print!("{denial_stdout}");
    eprint!("{}",String::from_utf8_lossy(&denial_result.stderr));
    assert_eq!(denial_stdout.lines().filter(|line| line.trim()=="# PASS: actual private IPC seven-check isolation and native policy verified").count(),1,
        "actual private IPC isolation success evidence missing or duplicated");
    assert!(denial_result.status.success(),"sanitized-env Node regression suite failed (actual IPC evidence reported separately)");
    let grant=s.plugins.authorize(manifest.clone()).expect("fixture authorization");
    let mut cmd=Command::new(node);
    cmd.arg(&broker).arg("--integration-test").arg(&root).current_dir(&root).env_clear()
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::inherit()).kill_on_drop(true);
    for key in ["SystemRoot","LOCALAPPDATA","TEMP","TMP"] {
        if let Some(x)=std::env::var_os(key){cmd.env(key,x);}
    }
    let mut child=cmd.spawn().expect("spawn fixture worker");
    let mut stdin=child.stdin.take().unwrap();
    let boot=json!({
        "port":s.info.port,"token":grant.token,"plugin_id":"cloud","version":manifest.version,
        "config":{"port":port,"token":"mock-openlist-only","mounts":["/fixture"],
          "allowed_hosts":["cdn.example.com"],
          "drives":[{"enabled":true,"share_hosts":["pan.example.com"],"direct_hosts":["cdn.example.com"]}],
          "handoffs":[{"share_url":"https://pan.example.com/s/fixture",
              "direct_url":"https://cdn.example.com/handed-off","filename":"shared.bin","size":3}]}
    });
    stdin.write_all(&serde_json::to_vec(&boot).unwrap()).await.unwrap();
    drop(stdin);
    tokio::time::timeout(Duration::from_secs(25),async{
        while s.plugins.status("cloud")!=PluginStatus::Running {
            assert!(child.try_wait().unwrap().is_none(),"fixture exited during registration");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("worker registration timeout");

    let (_,r)=s.plugins.call("cloud",Operation::List{path:"/fixture".into()}).await.unwrap();
    match r {Reply::Listed{files}=>assert_eq!(files[0].path,"/fixture/file.bin"),_=>panic!("list failed")}
    let (id,r)=s.plugins.call("cloud",Operation::Resolve{url:"openlist:///fixture/file.bin".into()}).await.unwrap();
    let first=match r {Reply::Resolved{file}=>{assert_eq!(file.size,Some(9));file.direct_url},_=>panic!("resolve failed")};
    let (_,r)=s.plugins.call("cloud",Operation::Refresh{download_id:id.clone()}).await.unwrap();
    match r {Reply::Resolved{file}=>assert_ne!(file.direct_url,first),_=>panic!("refresh failed")}
    assert_eq!(fake.forced_refreshes.load(Ordering::SeqCst),1);
    fake.changed.store(1,Ordering::SeqCst);
    let (_,r)=s.plugins.call("cloud",Operation::Refresh{download_id:id}).await.unwrap();
    assert!(matches!(r,Reply::Error{code:ErrorCode::IdentityMismatch}));
    let (_,r)=s.plugins.call("cloud",Operation::Resolve{url:"https://pan.example.com/s/fixture".into()}).await.unwrap();
    assert!(matches!(r,Reply::Resolved{..}));
    let (_,r)=s.plugins.call("cloud",Operation::Resolve{url:"https://pan.example.com/s/unprepared".into()}).await.unwrap();
    assert!(matches!(r,Reply::Error{code:ErrorCode::NeedsBrowser}));
    let (_,r)=s.plugins.call("cloud",Operation::List{path:"/other".into()}).await.unwrap();
    assert!(matches!(r,Reply::Error{code:ErrorCode::Forbidden}));
    s.plugins.revoke("cloud");
    let status=tokio::time::timeout(Duration::from_secs(20),child.wait()).await.expect("broker shutdown timeout").expect("broker wait");
    assert!(!status.success(),"revoked grant should end worker with a protocol rejection");
    assert_eq!(s.plugins.status("cloud"),PluginStatus::Offline);
    http.abort();
    println!("PASS: AppContainer cloud worker via trusted broker; candidate digest; register/list/resolve/refresh/reject/manual handoff/revoke; synthetic service only");
}
