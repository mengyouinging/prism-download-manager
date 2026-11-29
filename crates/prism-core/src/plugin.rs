//! Stage 1 plugin foundation: manifest, scoped IPC registration, heartbeat and
//! revocation. No plugin process is launched by the desktop app in this stage.
//! A URL check is an input policy, NOT an OS/network sandbox.

use axum::{Json, Router, extract::{DefaultBodyLimit, State}, http::{HeaderMap, StatusCode}, routing::post};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::{Duration, Instant}};
use url::{Host, Url};

mod dispatch;
pub(crate) mod credentials;
use credentials::SessionToken;
pub mod catalog;
pub mod idm;
pub(crate) mod runtime;
#[cfg(windows)]
pub(crate) mod installation;
pub use dispatch::{Reply, CallError, ErrorCode};
#[cfg(test)] mod supervisor;
pub const PROTOCOL_VERSION: u32 = 1;
const LEASE: Duration = Duration::from_secs(30);
const MAX_SESSIONS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Resolve,
    List,
    Refresh,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub upstream_repo: String,
    pub upstream_version_or_commit: String,
    pub update_url: String,
    /// SHA-256 of the exact plugin artifact, not a self-hash of this manifest.
    pub checksum: String,
    pub capabilities: Vec<Capability>,
    /// Exact DNS names only; no wildcards. Redirects need separate checks.
    pub allowed_domains: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginError {
    InvalidManifest,
    DigestMismatch,
    ForbiddenUrl,
    Capacity,
    RandomUnavailable,
    SessionActive,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 80 && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn dns_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.contains('.') && !s.ends_with('.')
        && !s.ends_with(".localhost") && !s.ends_with(".local") && !s.ends_with(".internal")
        && s.split('.').all(|part| !part.is_empty() && part.len() <= 63
            && !part.starts_with('-') && !part.ends_with('-')
            && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        && matches!(Host::parse(s), Ok(Host::Domain(d)) if d == s)
}

fn https_host(raw: &str) -> Result<String, PluginError> {
    let url = Url::parse(raw).map_err(|_| PluginError::ForbiddenUrl)?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some()
        || url.port().is_some() {
        return Err(PluginError::ForbiddenUrl);
    }
    match url.host() {
        Some(Host::Domain(d)) if dns_name(d) => Ok(d.to_owned()),
        _ => Err(PluginError::ForbiddenUrl),
    }
}

impl Manifest {
    pub fn validate(&self) -> Result<(), PluginError> {
        let bounded = |s: &str, max| !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control);
        let unique_caps = self.capabilities.iter().copied().collect::<std::collections::HashSet<_>>();
        let unique_hosts = self.allowed_domains.iter().collect::<std::collections::HashSet<_>>();
        if !valid_id(&self.id) || !bounded(&self.name, 160) || !bounded(&self.version, 64)
            || !bounded(&self.upstream_version_or_commit, 256)
            || !bounded(&self.upstream_repo, 2048) || !bounded(&self.update_url, 2048)
            || https_host(&self.upstream_repo).is_err() || https_host(&self.update_url).is_err()
            || self.checksum.len() != 64 || !self.checksum.bytes().all(|b| b.is_ascii_hexdigit())
            || self.capabilities.is_empty() || unique_caps.len() != self.capabilities.len()
            || self.allowed_domains.is_empty() || self.allowed_domains.len() > 128
            || unique_hosts.len() != self.allowed_domains.len()
            || !self.allowed_domains.iter().all(|d| dns_name(d)) {
            return Err(PluginError::InvalidManifest);
        }
        Ok(())
    }

    pub fn verify_payload(&self, bytes: &[u8]) -> Result<(), PluginError> {
        self.validate()?;
        let actual = hex::encode(Sha256::digest(bytes));
        if actual.eq_ignore_ascii_case(&self.checksum) { Ok(()) }
        else { Err(PluginError::DigestMismatch) }
    }

    /// Syntax + exact-host check only. Does not constrain a child process, DNS,
    /// resolved IPs or redirect targets. Never use this alone as isolation.
    pub fn check_url(&self, raw: &str) -> Result<(), PluginError> {
        self.validate()?;
        let host = https_host(raw)?;
        if self.allowed_domains.iter().any(|d| d == &host) { Ok(()) }
        else { Err(PluginError::ForbiddenUrl) }
    }
}

// Phase 2 will transport these typed operations; no downloader or external
// network execution is exposed by stage 1. Do not Debug/log signed URLs.
#[derive(Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Resolve { url: String },
    List { path: String },
    Refresh { download_id: String },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedFile {
    pub direct_url: String,
    pub filename: Option<String>,
    pub size: Option<u64>,
    pub expires_at: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListedFile {
    pub path: String,
    pub filename: String,
    pub size: Option<u64>,
    pub is_dir: bool,
}

/// Intentionally neither Debug nor Serialize. Pass the token through a
/// restricted process bootstrap channel, never CLI args, config or logs.
pub struct LaunchGrant {
    pub token: String,
}

struct Session {
    manifest: Manifest,
    token: SessionToken,
    registered: bool,
    deadline: Instant,
    hard_deadline: Option<Instant>,
    work: dispatch::Work,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginStatus {
    Offline,
    Starting,
    Running,
}

#[derive(Default)]
pub struct PluginRegistry {
    sessions: Mutex<HashMap<String, Session>>,
}

fn same_token(a: &str, b: &SessionToken) -> bool { b.matches(a) }

impl PluginRegistry {
    /// Called only by a future trusted in-process supervisor after package
    /// approval, verification and isolation. No IPC route issues grants.
    pub fn authorize(&self, manifest: Manifest) -> Result<LaunchGrant, PluginError> {
        self.authorize_inner(manifest, false).map(|token| LaunchGrant { token: token.wire().to_owned() })
    }

    // Only the trusted supervisor uses the exclusive grant path. Existing
    // fixture callers retain their replacement semantics.
    fn authorize_exclusive(&self, manifest: Manifest) -> Result<SessionToken, PluginError> {
        self.authorize_inner(manifest, true)
    }

    fn authorize_inner(&self, manifest: Manifest, exclusive: bool) -> Result<SessionToken, PluginError> {
        self.authorize_bounded(manifest, exclusive, None)
    }

    fn authorize_bounded(&self, manifest: Manifest, exclusive: bool, lifetime: Option<Duration>) -> Result<SessionToken, PluginError> {
        manifest.validate()?;
        let mut sessions = self.sessions.lock();
        let now = Instant::now();
        sessions.retain(|_, s| s.deadline > now);
        if sessions.get(&manifest.id).is_some_and(|s| exclusive || s.hard_deadline.is_some()) {
            return Err(PluginError::SessionActive);
        }
        if sessions.len() >= MAX_SESSIONS && !sessions.contains_key(&manifest.id) {
            return Err(PluginError::Capacity);
        }
        let token = SessionToken::generate().map_err(|_| PluginError::RandomUnavailable)?;
        let hard_deadline = lifetime.map(|d| now + d);
        let deadline = hard_deadline.map_or(now + LEASE, |hard| hard.min(now + LEASE));
        sessions.insert(manifest.id.clone(), Session {
            manifest, token: token.duplicate(), registered: false, deadline, hard_deadline, work: dispatch::Work::default(),
        });
        Ok(token)
    }

    pub fn revoke(&self, plugin_id: &str) {
        self.sessions.lock().remove(plugin_id);
    }

    pub fn status(&self, plugin_id: &str) -> PluginStatus {
        let sessions = self.sessions.lock();
        match sessions.get(plugin_id) {
            Some(s) if s.deadline > Instant::now() && s.registered => PluginStatus::Running,
            Some(s) if s.deadline > Instant::now() => PluginStatus::Starting,
            _ => PluginStatus::Offline,
        }
    }

    pub(super) fn status_grant(&self, plugin_id: &str, token: &str) -> PluginStatus {
        let sessions = self.sessions.lock();
        match sessions.get(plugin_id) {
            Some(s) if s.deadline > Instant::now() && same_token(token, &s.token) => {
                if s.registered { PluginStatus::Running } else { PluginStatus::Starting }
            }
            _ => PluginStatus::Offline,
        }
    }

    fn register(&self, token: &str, req: Registration) -> Result<(), StatusCode> {
        let mut sessions = self.sessions.lock();
        let now = Instant::now();
        let s = sessions.get_mut(&req.plugin_id).ok_or(StatusCode::UNAUTHORIZED)?;
        if s.deadline <= now || !same_token(token, &s.token) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let declared = s.manifest.capabilities.iter().collect::<std::collections::HashSet<_>>();
        let requested = req.capabilities.iter().collect::<std::collections::HashSet<_>>();
        if req.protocol != PROTOCOL_VERSION || req.version != s.manifest.version
            || requested != declared || requested.len() != req.capabilities.len() {
            return Err(StatusCode::BAD_REQUEST);
        }
        s.registered = true;
        s.deadline = s.hard_deadline.map_or(now + LEASE, |hard| hard.min(now + LEASE));
        Ok(())
    }

    fn heartbeat(&self, token: &str, plugin_id: &str) -> Result<(), StatusCode> {
        let mut sessions = self.sessions.lock();
        let now = Instant::now();
        let s = sessions.get_mut(plugin_id).ok_or(StatusCode::UNAUTHORIZED)?;
        if !s.registered || s.deadline <= now || !same_token(token, &s.token) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        s.deadline = s.hard_deadline.map_or(now + LEASE, |hard| hard.min(now + LEASE));
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    plugin_id: String,
    version: String,
    protocol: u32,
    capabilities: Vec<Capability>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Heartbeat {
    plugin_id: String,
}

fn bearer(headers: &HeaderMap) -> Result<&str, StatusCode> {
    headers.get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(StatusCode::UNAUTHORIZED)
}

async fn register_route(
    State(registry): State<Arc<PluginRegistry>>, headers: HeaderMap, Json(req): Json<Registration>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    registry.register(bearer(&headers)?, req)?;
    Ok(Json(serde_json::json!({"ok":true,"protocol":PROTOCOL_VERSION,"heartbeat_seconds":10})))
}

async fn heartbeat_route(
    State(registry): State<Arc<PluginRegistry>>, headers: HeaderMap, Json(req): Json<Heartbeat>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    registry.heartbeat(bearer(&headers)?, &req.plugin_id)?;
    Ok(Json(serde_json::json!({"ok":true})))
}

pub(crate) fn routes(registry: Arc<PluginRegistry>) -> Router {
    Router::new()
        .route("/v1/plugins/register", post(register_route))
        .route("/v1/plugins/heartbeat", post(heartbeat_route))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(registry.clone())
        .merge(dispatch::routes(registry))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{BoxFuture, IpcHandler, IpcServer};
    use serde_json::json;

    fn manifest() -> Manifest {
        Manifest {
            id: "cloud".into(), name: "Test cloud".into(), version: "0.1.0".into(),
            upstream_repo: "https://github.com/example/cloud".into(),
            upstream_version_or_commit: "fixture".into(),
            update_url: "https://github.com/example/cloud/releases".into(),
            checksum: hex::encode(Sha256::digest(b"fixture")),
            capabilities: vec![Capability::Resolve, Capability::List, Capability::Refresh],
            allowed_domains: vec!["example.com".into()],
        }
    }

    #[test]
    fn manifest_digest_and_host_policy() {
        let m = manifest();
        assert!(m.verify_payload(b"fixture").is_ok());
        assert_eq!(m.verify_payload(b"tampered"), Err(PluginError::DigestMismatch));
        assert!(m.check_url("https://example.com/a").is_ok());
        for bad in ["http://example.com/a", "https://example.com.evil.net/",
                    "https://x.example.com/", "https://127.0.0.1/",
                    "https://example.com:444/", "https://user@example.com/",
                    "https://[::1]/", "https://localhost/"] {
            assert_eq!(m.check_url(bad), Err(PluginError::ForbiddenUrl));
        }
        let mut bad = m.clone();
        bad.allowed_domains = vec!["*.example.com".into()];
        assert_eq!(bad.validate(), Err(PluginError::InvalidManifest));
        bad = m;
        bad.capabilities.push(Capability::Resolve);
        assert_eq!(bad.validate(), Err(PluginError::InvalidManifest));
    }

    struct Echo;
    impl IpcHandler for Echo {
        fn handle(&self, _message: serde_json::Value) -> BoxFuture<serde_json::Value> {
            Box::pin(async { json!({"ok":true}) })
        }
    }

    #[tokio::test]
    async fn scoped_ipc_register_heartbeat_and_revoke() {
        let tmp = tempfile::tempdir().unwrap();
        let server = IpcServer::start(Arc::new(Echo), &tmp.path().join("ipc.json"), "test").await.unwrap();
        let base = format!("http://127.0.0.1:{}", server.info.port);
        let http = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build().unwrap();
        let grant = server.plugins.authorize(manifest()).unwrap();
        assert_eq!(server.plugins.status("cloud"), PluginStatus::Starting);
        let registration = json!({"plugin_id":"cloud","version":"0.1.0","protocol":1,
            "capabilities":["resolve","list","refresh"]});
        let reg = format!("{base}/v1/plugins/register");
        let beat = format!("{base}/v1/plugins/heartbeat");
        let ping = json!({"plugin_id":"cloud"});
        assert_eq!(http.post(&reg).json(&registration).send().await.unwrap().status(), 401);
        assert_eq!(http.post(&reg).bearer_auth(&server.info.token).json(&registration)
            .send().await.unwrap().status(), 401);
        // Even an account secret shaped like a 256-bit IPC token has no
        // authority on either IPC route. It was not issued by either registry.
        let account_secret = "c".repeat(64);
        assert_eq!(http.post(&reg).bearer_auth(&account_secret).json(&registration)
            .send().await.unwrap().status(), 401);
        assert_eq!(http.post(format!("{base}/v1/message")).bearer_auth(&account_secret)
            .json(&json!({"type":"hello"})).send().await.unwrap().status(), 401);
        assert_eq!(http.post(format!("{base}/v1/message")).bearer_auth(&grant.token)
            .json(&json!({"type":"hello"})).send().await.unwrap().status(), 401);
        assert_eq!(http.post(&beat).bearer_auth(&grant.token).json(&ping)
            .send().await.unwrap().status(), 401);
        let mut wrong = registration.clone();
        wrong["version"] = json!("wrong");
        assert_eq!(http.post(&reg).bearer_auth(&grant.token).json(&wrong)
            .send().await.unwrap().status(), 400);
        assert_eq!(http.post(&reg).bearer_auth(&grant.token).json(&registration)
            .send().await.unwrap().status(), 200);
        assert_eq!(server.plugins.status("cloud"), PluginStatus::Running);
        assert_eq!(http.post(&beat).bearer_auth(&grant.token).json(&ping)
            .send().await.unwrap().status(), 200);
        server.plugins.revoke("cloud");
        assert_eq!(server.plugins.status("cloud"), PluginStatus::Offline);
        assert_eq!(http.post(&beat).bearer_auth(&grant.token).json(&ping)
            .send().await.unwrap().status(), 401);
        assert_eq!(http.post(format!("{base}/v1/message")).bearer_auth(&server.info.token)
            .json(&json!({"type":"hello"})).send().await.unwrap().status(), 200);
        println!("PASS: browser/session/account credential separation over actual IPC");
    }

    #[test]
    fn expired_and_replaced_sessions_are_rejected() {
        let registry = PluginRegistry::default();
        let first = registry.authorize(manifest()).unwrap();
        let second = registry.authorize(manifest()).unwrap();
        let req = || Registration { plugin_id: "cloud".into(), version: "0.1.0".into(),
            protocol: 1, capabilities: vec![Capability::Resolve, Capability::List, Capability::Refresh] };
        assert_eq!(registry.register(&first.token, req()), Err(StatusCode::UNAUTHORIZED));
        assert!(registry.register(&second.token, req()).is_ok());
        registry.sessions.lock().get_mut("cloud").unwrap().deadline = Instant::now();
        assert_eq!(registry.status("cloud"), PluginStatus::Offline);
        assert_eq!(registry.heartbeat(&second.token, "cloud"), Err(StatusCode::UNAUTHORIZED));
    }
}
