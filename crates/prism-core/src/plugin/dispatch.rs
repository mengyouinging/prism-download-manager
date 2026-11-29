//! Trusted host-to-sidecar jobs on existing loopback IPC.
//! No automatic download. One outstanding job per session.
use super::*;
use tokio::sync::oneshot;
use uuid::Uuid;

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all="snake_case")]
pub enum ErrorCode {
    Unavailable, InvalidInput, Forbidden, NeedsBrowser,
    NeedsHeaders, IdentityMismatch, NotRefreshed, TooManyEntries
}

#[derive(Serialize, Deserialize)]
#[serde(tag="kind", rename_all="snake_case", deny_unknown_fields)]
pub enum Reply {
    Resolved { file: ResolvedFile },
    Listed { files: Vec<ListedFile> },
    Error { code: ErrorCode }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CallError {
    Offline, Busy, Forbidden, Timeout, InvalidReply
}

#[derive(Default)]
pub(super) struct Work {
    slot: Option<Slot>
}

struct Slot {
    id: String,
    op: Option<Operation>,
    cap: Capability,
    parent: Option<String>,
    tx: oneshot::Sender<Result<Reply,CallError>>
}

#[derive(Serialize)]
struct Job {
    id: String,
    operation: Operation
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    plugin_id: String,
    id: String,
    reply: Reply
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobCheck {
    plugin_id: String,
    id: String,
}

// Trusted broker uses this existing IPC listener before/after an upstream
// request. No new grant, no lease renewal, no worker-controlled authority.
async fn check_job(
    State(r):State<Arc<PluginRegistry>>,
    h:HeaderMap,Json(b):Json<JobCheck>
)->Result<Json<serde_json::Value>,StatusCode>{
    let mut all=r.sessions.lock();
    let s=auth(&mut all,&b.plugin_id,bearer(&h)?)?;
    if !s.work.slot.as_ref().is_some_and(|q|q.id==b.id && q.op.is_none() && !q.tx.is_closed()) {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(serde_json::json!({"ok":true})))
}

fn path_ok(s:&str)->bool {
    s.len()<=1024
        && s.starts_with('/')
        && !s.contains('\\')
        && !s.chars().any(char::is_control)
        && (s=="/" || s[1..].split('/')
            .all(|x| !x.is_empty() && x!="." && x!=".."))
}

fn name_ok(s:&str)->bool {
    !s.is_empty() && s.len()<=255
        && s!="." && s!=".."
        && !s.contains('/') && !s.contains('\\')
        && !s.chars().any(char::is_control)
}

fn check_operation(m:&Manifest, op:&Operation)->Option<Capability> {
    let cap=match op {
        Operation::Resolve{url}
            if url.len()<=4096
                && (m.check_url(url).is_ok()
                || Url::parse(url).ok().is_some_and(|u|
                    u.scheme()=="openlist"
                    && u.host_str().is_none()
                    && u.query().is_none()
                    && u.fragment().is_none()
                    && percent_encoding::percent_decode_str(u.path())
                        .decode_utf8().ok().is_some_and(|p|path_ok(&p))))
            => Capability::Resolve,
        Operation::List{path} if path_ok(path)
            => Capability::List,
        Operation::Refresh{download_id}
            if Uuid::parse_str(download_id).is_ok()
            => Capability::Refresh,
        _=>return None,
    };
    m.capabilities.contains(&cap).then_some(cap)
}

fn reply_ok(m:&Manifest, slot:&Slot, reply:&Reply)->bool {
    match reply {
        Reply::Error{..}=>true,
        Reply::Resolved{file}=>
            matches!(slot.cap,Capability::Resolve|Capability::Refresh)
            && file.direct_url.len()<=8192
            && m.check_url(&file.direct_url).is_ok()
            && file.filename.as_deref().is_none_or(name_ok)
            && file.expires_at.as_deref().is_none_or(|x|
                chrono::DateTime::parse_from_rfc3339(x)
                    .is_ok_and(|t|t.with_timezone(&chrono::Utc)>chrono::Utc::now())),
        Reply::Listed{files}=>
            slot.cap==Capability::List
            && files.len()<=40
            && files.iter().all(|f|
                name_ok(&f.filename) && path_ok(&f.path)
                && slot.parent.as_ref().is_some_and(|p|
                    format!("{}/{}",p.trim_end_matches('/'),f.filename)==f.path)),
    }
}

fn live(s:&Session)->bool {
    s.registered && s.lease.live_at(Instant::now())
}

impl PluginRegistry {
    /// Provisional download association ID; manager binding pending.
    pub async fn call(
        &self, plugin_id:&str, op:Operation
    )->Result<(String,Reply),CallError> {
        let (id,rx)={
            let mut all=self.sessions.lock();
            let s=all.get_mut(plugin_id)
                .filter(|s|live(s))
                .ok_or(CallError::Offline)?;
            let cap=check_operation(&s.manifest,&op)
                .ok_or(CallError::Forbidden)?;
            if s.work.slot.as_ref().is_some_and(|q|!q.tx.is_closed()){
                return Err(CallError::Busy)
            }
            let parent=if let Operation::List{path}=&op {
                Some(path.clone())
            } else {None};
            let id=Uuid::new_v4().to_string();
            let (tx,rx)=oneshot::channel();
            s.work.slot=Some(Slot{
                id:id.clone(),op:Some(op),cap,parent,tx
            });
            (id,rx)
        };
        match tokio::time::timeout(Duration::from_secs(20),rx).await {
            Ok(Ok(r))=>r.map(|reply|(id,reply)),
            Ok(Err(_))=>Err(CallError::Offline),
            Err(_)=>{
                let mut all=self.sessions.lock();
                if let Some(s)=all.get_mut(plugin_id)
                    && s.work.slot.as_ref().is_some_and(|q|q.id==id){
                    s.work.slot=None;
                }
                Err(CallError::Timeout)
            }
        }
    }

    pub(super) fn revoke_grant(&self,id:&str,token:&str){
        let mut all=self.sessions.lock();
        if all.get(id).is_some_and(|s|same_token(token,&s.token)){
            all.remove(id);
        }
    }
}

fn auth<'a>(
    all:&'a mut HashMap<String,Session>,
    id:&str,token:&str
)->Result<&'a mut Session,StatusCode>{
    all.get_mut(id)
        .filter(|s|live(s)&&same_token(token,&s.token))
        .ok_or(StatusCode::UNAUTHORIZED)
}

async fn poll(
    State(r):State<Arc<PluginRegistry>>,
    h:HeaderMap,Json(b):Json<Heartbeat>
)->Result<Json<Option<Job>>,StatusCode>{
    let mut all=r.sessions.lock();
    let s=auth(&mut all,&b.plugin_id,bearer(&h)?)?;
    if s.work.slot.as_ref().is_some_and(|q|q.tx.is_closed()){
        s.work.slot=None;
    }
    Ok(Json(s.work.slot.as_mut().and_then(|q|
        q.op.take().map(|operation|Job{id:q.id.clone(),operation}))))
}

async fn complete(
    State(r):State<Arc<PluginRegistry>>,
    h:HeaderMap,Json(b):Json<Completion>
)->Result<StatusCode,StatusCode>{
    let mut all=r.sessions.lock();
    let s=auth(&mut all,&b.plugin_id,bearer(&h)?)?;
    if !s.work.slot.as_ref().is_some_and(|q|q.id==b.id && q.op.is_none() && !q.tx.is_closed()){
        return Err(StatusCode::NOT_FOUND)
    }
    let q=s.work.slot.take().unwrap();
    if !reply_ok(&s.manifest,&q,&b.reply){
        let _=q.tx.send(Err(CallError::InvalidReply));
        return Err(StatusCode::BAD_REQUEST)
    }
    let _=q.tx.send(Ok(b.reply));
    Ok(StatusCode::NO_CONTENT)
}

pub(super) fn routes(r:Arc<PluginRegistry>)->Router{
    Router::new()
        .route("/v1/plugins/poll",post(poll))
        .route("/v1/plugins/complete",post(complete))
        .route("/v1/plugins/check_job",post(check_job))
        .layer(DefaultBodyLimit::max(64*1024))
        .with_state(r)
}
