//! 04B-01: internal, bounded Windows broker lifecycle.
//! Not an installer, not a public start command. The catalog and Tauri UI
//! remain locked until trusted runtime delivery, installation and download
//! policy are accepted. No caller may turn candidate paths into authority.
use super::{Manifest, PluginRegistry, PluginStatus, credentials::SessionToken, production};
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{sync::Arc, time::Duration};
use tokio::{sync::Mutex, task::JoinHandle};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// The trusted launcher reported a completed process/pipe/Profile cleanup.
    /// A nonzero broker status is retained even for an intentional stop.
    Reaped { requested: bool, broker_code: i32, forced: bool },
    /// No native closure proof. No subsequent start in this IPC lifetime.
    Unconfirmed,
}
impl End {
    pub(crate) fn cleanup_confirmed(self) -> bool { matches!(self, Self::Reaped { .. }) }
}

struct Session {
    generation: uuid::Uuid,
    cancel: CancellationToken,
    task: JoinHandle<End>,
    grant: Option<(String, SessionToken)>,
}
#[derive(Default)]
struct State {
    session: Option<Session>,
    last_end: Option<End>,
    #[cfg(windows)]
    install_lease: Option<Arc<super::installation::Prepared>>,
    #[cfg(windows)]
    account_lease: Option<Arc<windows::AccountLease>>,
}

pub(crate) struct Runtime {
    port: u16,
    registry: Arc<PluginRegistry>,
    closing: CancellationToken,
    state: Mutex<State>,
    #[cfg(windows)]
    account_gate: Arc<Mutex<()>>,
    #[cfg(windows)]
    checking: Arc<AtomicBool>,
}

impl Runtime {
    pub(crate) fn new(port: u16, registry: Arc<PluginRegistry>) -> Self {
        Self { port, registry, closing: CancellationToken::new(), state: Mutex::new(State::default()),
            #[cfg(windows)] account_gate: Arc::new(Mutex::new(())),
            #[cfg(windows)] checking: Arc::new(AtomicBool::new(false)) }
    }

    /// Permanently disable new sessions. Safe to call from synchronous Drop.
    pub(crate) fn close(&self) { self.closing.cancel(); }

    // Read the actual generation slot. A completed but unobserved actor is
    // still Stopping; only the retained End can establish native cleanup.
    pub(crate) async fn production_readiness(&self) -> production::Readiness {
        let state = self.state.lock().await;
        self.readiness_for(&state, production::LocalInputs::Unchecked)
    }

    fn readiness_for(&self, state: &State, evidence: production::LocalInputs) -> production::Readiness {
        let active = state.session.as_ref().map(|s| production::Active {
            cancelled: s.cancel.is_cancelled(), finished: s.task.is_finished(),
            grant: s.grant.as_ref().map_or(PluginStatus::Offline,
                |(id, token)| self.registry.status_grant(id, token.wire())),
        });
        #[cfg(windows)]
        let checking = self.checking.load(Ordering::Acquire);
        #[cfg(not(windows))]
        let checking = false;
        let phase = production::phase(production::Observation {
            active, closing: self.closing.is_cancelled(), checking, last_end: state.last_end,
        });
        production::Readiness::assess(cfg!(windows), true, phase, evidence)
    }

    pub(crate) async fn production_stop(&self) -> production::StopOutcome {
        #[cfg(windows)]
        let _gate = self.account_gate.lock().await;
        let result = self.stop_inner().await;
        let state = self.state.lock().await;
        // Retain unconfirmed cleanup even on repeated stop.
        production::StopOutcome::from_end(result.or(state.last_end))
    }

    /// Await the actor instead of abandoning a child's wait future. Keep the
    /// task in the slot until observed, even if this caller is cancelled.
    pub(crate) async fn stop(&self) -> Option<End> {
        #[cfg(windows)]
        let _gate = self.account_gate.lock().await;
        self.stop_inner().await
    }

    async fn stop_inner(&self) -> Option<End> {
        let mut state = self.state.lock().await;
        let session = state.session.as_mut()?;
        // Invalidate the exact generation before signalling the actor. The
        // actor's eventual Drop can never revoke a replacement grant.
        if let Some((id,token)) = &session.grant { self.registry.revoke_grant(id,token.wire()); }
        session.cancel.cancel();
        let result = (&mut session.task).await.unwrap_or(End::Unconfirmed);
        state.session = None;
        state.last_end = Some(result);
        if !result.cleanup_confirmed() { self.close(); }
        #[cfg(windows)]
        if result.cleanup_confirmed() { state.install_lease = None; state.account_lease = None; }
        Some(result)
    }
}
impl Drop for Runtime {
    fn drop(&mut self) { self.close(); }
}

// Own a particular grant; old actor cleanup must never revoke a replacement.
struct Grant {
    registry: Arc<PluginRegistry>,
    id: String,
    token: SessionToken,
}
impl Grant {
    fn revoke(&self) { self.registry.revoke_grant(&self.id, self.token.wire()); }
    fn status(&self) -> PluginStatus { self.registry.status_grant(&self.id, self.token.wire()) }
}
impl Drop for Grant {
    fn drop(&mut self) { self.revoke(); }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::plugin::{installation, credentials::{self, AccountPolicy, OpenListAccount, OpenListAuthorization, Vault}};
    use serde::{Deserialize, Serialize};
    #[cfg(test)]
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{fs::{self, File}, io::Read, os::windows::fs::MetadataExt, path::{Path, PathBuf}, process::Stdio};
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, process::{Child, Command}};

    const WORKER_SHA: &str = "2f8e764e6efa1c6b31b303e3b8046c37deee36754105cf34fa451041fe97ab16";
    const ADAPTER_SHA: &str = "f478c8d6df6f44b79bcfba6b1fed59a07dd5f838d81d666098bc0e960b0a7883";
    const MAX_BOOT: usize = 65536;
    const REPORT_MAX: u64 = 4096;
    const START_DEADLINE: Duration = Duration::from_secs(25);
    const STOP_DEADLINE: Duration = Duration::from_secs(25);
    const REAP_DEADLINE: Duration = Duration::from_secs(5);
    type R<T> = Result<T, &'static str>;

    async fn account_mutation<T: Send + 'static>(
        gate: tokio::sync::OwnedMutexGuard<()>,
        operation: impl FnOnce() -> R<T> + Send + 'static,
    ) -> R<T> {
        tokio::task::spawn_blocking(move || {
            let _gate=gate;
            operation()
        }).await.map_err(|_| "account mutation failed")?
    }

    // Retain the verified exclusive DPAPI store lock across execution and
    // native cleanup. Direct Vault writes (including another Core instance)
    // cannot replace a live account snapshot. Only the runtime mutation path
    // can stop the matching account before opening the store for mutation.
    pub(super) struct AccountLease {
        _vault: Vault,
        root: PathBuf,
        account: OpenListAccount,
        service_id: uuid::Uuid,
        policy: AccountPolicy,
    }

    /// Explicit host-provisioned paths and a runtime digest. In this batch
    /// ONLY CI constructs this input, from setup-node and checked-out sources.
    /// The future installer must establish immutable/trusted host locations;
    /// digest checks here alone do not protect against same-user path races.
    struct HostInputs {
        pub(crate) node: PathBuf,
        pub(crate) node_sha256: String,
        pub(crate) broker: PathBuf,
        pub(crate) cloud_root: PathBuf,
    }
    fn file_sha(path: &Path, max: u64) -> R<String> {
        if !path.is_absolute() { return Err("nonabsolute host input"); }
        let meta = fs::symlink_metadata(path).map_err(|_| "host input missing")?;
        if !meta.is_file() || meta.file_attributes() & 0x400 != 0 || meta.len() > max {
            return Err("invalid host input");
        }
        let mut f = File::open(path).map_err(|_| "host input unreadable")?.take(max + 1);
        let mut sha = Sha256::new();
        let mut buf = [0u8; 16384];
        let mut n = 0u64;
        loop {
            let count = f.read(&mut buf).map_err(|_| "host input unreadable")?;
            if count == 0 { break; }
            n += count as u64;
            if n > max { return Err("host input too large"); }
            sha.update(&buf[..count]);
        }
        Ok(hex::encode(sha.finalize()))
    }
    fn check(path: &Path, expected: &str, max: u64) -> R<()> {
        if file_sha(path, max)? != expected { return Err("host input digest mismatch"); }
        Ok(())
    }
    impl HostInputs {
        fn verify(&self) -> R<()> {
            check(&self.node, &self.node_sha256, 128 * 1024 * 1024)?;
            check(&self.broker, &hex::encode(Sha256::digest(include_bytes!("../../../../scripts/plugin-broker.mjs"))), 512 * 1024)?;
            let launcher = self.broker.parent().ok_or("broker directory missing")?.join("plugin-sandbox-launch.ps1");
            check(&launcher, &hex::encode(Sha256::digest(include_bytes!("../../../../scripts/plugin-sandbox-launch.ps1"))), 512 * 1024)?;
            check(&self.cloud_root.join("src/sandbox-worker.mjs"), WORKER_SHA, 512 * 1024)?;
            check(&self.cloud_root.join("src/sandbox-adapter.mjs"), ADAPTER_SHA, 512 * 1024)?;
            Ok(())
        }
    }

    struct PreparedScope {
        inputs: HostInputs,
        manifest: Manifest,
        lease: Arc<installation::Prepared>,
        account_lease: Arc<AccountLease>,
        policy: AccountPolicy,
        auth: OpenListAuthorization,
    }

    struct ScopeFailure {
        kind: production::LocalFailure,
        message: &'static str,
    }

    fn prepare_scope(root: PathBuf, data_root: PathBuf, account: OpenListAccount,
                     service_id: uuid::Uuid, ipc_port: u16) -> Result<PreparedScope, ScopeFailure> {
        use production::LocalFailure::*;
        let err = |kind, message| ScopeFailure { kind, message };
        let prepared = installation::prepare(&root).map_err(|e| err(Installation, e))?;
        let vault = Vault::open(&data_root).map_err(|_| err(CredentialVault, "credential vault unavailable"))?;
        let (policy, auth) = vault.load_scoped(account).map_err(|_| err(AccountAuthorization, "account authorization unavailable"))?;
        if policy.service_id != service_id { return Err(err(ServiceIdentity, "service identity mismatch")); }
        policy.validate_authenticated(account).map_err(|_| err(EndpointPolicy, "authenticated endpoint required"))?;
        vault.check_endpoint_conflicts(account, &policy).map_err(|_| err(MountAuthority, "account mount authority conflict"))?;
        let account_lease = Arc::new(AccountLease { _vault: vault, root: data_root, account, service_id, policy: policy.clone() });
        let lease = Arc::new(prepared);
        let manifest = lease.manifest();
        if manifest.id != "cloud" || policy.port == ipc_port
            || !policy.allowed_hosts.iter().all(|h| manifest.allowed_domains.contains(h))
            || !policy.operations.iter().all(|c| manifest.capabilities.contains(c)) {
            return Err(err(ManifestScope, "scope exceeds installed manifest"));
        }
        let dir = lease.root();
        let inputs = HostInputs {
            node: dir.join("host/node.exe"), node_sha256: installation::NODE_SHA.into(),
            broker: dir.join("host/plugin-broker.mjs"), cloud_root: dir.join("cloud"),
        };
        Ok(PreparedScope { inputs, manifest, lease, account_lease, policy, auth })
    }

    // Keep admission and checking state alive until blocking IO completes,
    // even when the caller drops the async probe future.
    struct Checking(Arc<AtomicBool>);
    impl Drop for Checking {
        fn drop(&mut self) { self.0.store(false, Ordering::Release); }
    }

    async fn probe_io(
        gate: tokio::sync::OwnedMutexGuard<()>, checking: Checking,
        operation: impl FnOnce() -> production::LocalInputs + Send + 'static,
    ) -> Result<(tokio::sync::OwnedMutexGuard<()>, production::LocalInputs), tokio::task::JoinError> {
        tokio::task::spawn_blocking(move || {
            let _checking = checking;
            let evidence = operation();
            (gate, evidence)
        }).await
    }

    impl Runtime {
        pub(crate) async fn probe_production(&self, root: PathBuf, data_root: PathBuf,
            account: OpenListAccount, service_id: uuid::Uuid) -> production::Readiness {
            let gate = self.account_gate.clone().lock_owned().await;
            {
                let state = self.state.lock().await;
                if self.closing.is_cancelled() || state.session.is_some() ||
                    state.last_end == Some(End::Unconfirmed) {
                    return self.readiness_for(&state, production::LocalInputs::Unchecked);
                }
            }
            self.checking.store(true, Ordering::Release);
            let checking = Checking(self.checking.clone());
            let port = self.port;
            // Local verification only. No network, process, grant or cached
            // production permission. Drop the verified locks and secret.
            let result = probe_io(gate, checking, move || {
                match prepare_scope(root, data_root, account, service_id, port) {
                    Ok(prepared) => match prepared.inputs.verify() {
                        Ok(()) => production::LocalInputs::Verified,
                        Err(_) => production::LocalInputs::Rejected(production::LocalFailure::HostIntegrity),
                    },
                    Err(e) => production::LocalInputs::Rejected(e.kind),
                }
            }).await;
            match result {
                Ok((_gate, evidence)) => {
                    let state = self.state.lock().await;
                    self.readiness_for(&state, if self.closing.is_cancelled() {
                        production::LocalInputs::Unchecked
                    } else { evidence })
                }
                Err(_) => self.production_readiness().await,
            }
        }

        /// Begin a bounded supervised session (90s native upper bound in
        /// 03H). No automatic restart and no ordinary-process worker fallback.
        /// The caller must supply an independently approved Manifest and
        /// host-only OpenList config. Never expose this to the webview.
        #[cfg(test)]
        async fn start(&self, inputs: HostInputs, manifest: Manifest, config: Value) -> R<()> {
            let _gate = self.account_gate.lock().await;
            if !config.is_object() { return Err("invalid launch input"); }
            self.start_inner(inputs, manifest, config, None, None, None).await.map(|_| ())
        }

        /// The installed path cannot accept arbitrary executable paths or
        /// caller-supplied digests. A verified lease is retained by the runtime
        /// and its actor until confirmed cleanup (or process shutdown).
        pub(crate) async fn start_installed(&self, root: PathBuf, data_root: PathBuf,
                                            account: OpenListAccount, service_id: uuid::Uuid) -> R<uuid::Uuid> {
            let gate = self.account_gate.clone().lock_owned().await;
            // Observe a finished previous actor before acquiring the store lock.
            {
                let state = self.state.lock().await;
                if self.closing.is_cancelled() { return Err("runtime closed"); }
                if state.session.as_ref().is_some_and(|s| !s.task.is_finished()) { return Err("session active"); }
            }
            if self.stop_inner().await.is_some_and(|e| !e.cleanup_confirmed()) { return Err("previous cleanup unconfirmed"); }
            let port = self.port;
            let (PreparedScope { inputs, manifest, lease, account_lease, policy, auth }, _gate) =
                tokio::task::spawn_blocking(move || -> R<_> {
                    let prepared = prepare_scope(root, data_root, account, service_id, port).map_err(|e| e.message)?;
                    Ok((prepared, gate))
                }).await.map_err(|_| "installation preparation failed")??;
            let lifetime = Duration::from_secs(policy.ttl_seconds);
            self.start_inner(inputs, manifest, policy.wire(account,&auth), Some(lease),
                Some(account_lease), Some(lifetime)).await
        }

        // All internal account changes serialize against launch and shutdown.
        // An unrelated account/service cannot stop this session. A matching
        // update/delete first invalidates the grant and waits for native cleanup;
        // no new credential is committed if cleanup is unconfirmed.
        async fn release_account(&self, root: &Path, account: OpenListAccount, service_id: uuid::Uuid) -> R<()> {
            {
                let state = self.state.lock().await;
                if self.closing.is_cancelled() { return Err("runtime closed"); }
                if let Some(a) = &state.account_lease {
                    if a.root.as_path() != root || a.account != account || a.service_id != service_id {
                        return Err("account or service mismatch");
                    }
                } else if state.session.is_some() { return Err("unrelated session active"); }
            }
            if self.stop_inner().await.is_some_and(|e| !e.cleanup_confirmed()) { return Err("cleanup unconfirmed"); }
            Ok(())
        }
        pub(crate) async fn update_openlist(&self, root: PathBuf, account: OpenListAccount,
                                             policy: AccountPolicy, auth: OpenListAuthorization) -> R<()> {
            // Move an owned admission guard into the blocking mutation. A
            // cancelled caller cannot release it while DPAPI/file IO runs.
            let gate = self.account_gate.clone().lock_owned().await;
            policy.validate_authenticated(account).map_err(|_| "invalid authenticated account policy")?;
            if policy.port == self.port || account.0.is_nil() || !auth.valid_authenticated() { return Err("invalid account policy"); }
            {
                let state=self.state.lock().await;
                if state.account_lease.as_ref().is_some_and(|a| !a.policy.permits_update(&policy)) {
                    return Err("account authority expansion or rebind rejected");
                }
            }
            self.release_account(&root,account,policy.service_id).await?;
            let closing=self.closing.clone();
            account_mutation(gate,move || {
                if closing.is_cancelled(){return Err("runtime closed")}
                let mut vault=Vault::open(&root).map_err(|_| "credential vault unavailable")?;
                // Rebinding an existing account to another service requires
                // explicit deletion and a new account; never silently change it.
                match vault.load_scoped(account) {
                    Ok((old,_)) if !old.permits_update(&policy) => return Err("account authority expansion or rebind rejected"),
                    Ok(_) | Err(credentials::Error::Missing) => (),
                    Err(_) => return Err("existing account unavailable"),
                }
                if closing.is_cancelled(){return Err("runtime closed")}
                vault.save_scoped(account,&policy,&auth).map_err(|_| "account update failed")
            }).await
        }
        pub(crate) async fn revoke_openlist(&self, root: PathBuf, account: OpenListAccount, service_id: uuid::Uuid) -> R<()> {
            let _gate = self.account_gate.lock().await;
            self.release_account(&root,account,service_id).await
        }
        // Delayed host events must identify the session they observed, not
        // accidentally revoke a replacement session for the same account.
        // This identifier is not an IPC token and is not persisted.
        pub(crate) async fn revoke_openlist_generation(&self, root: PathBuf, account: OpenListAccount,
            service_id: uuid::Uuid, generation: uuid::Uuid) -> R<()> {
            let _gate=self.account_gate.lock().await;
            {
                let state=self.state.lock().await;
                if state.session.as_ref().is_none_or(|s| s.generation!=generation) ||
                    state.account_lease.as_ref().is_none_or(|a|
                        a.root!=root || a.account!=account || a.service_id!=service_id) {
                    return Err("stale or unrelated session");
                }
            }
            self.release_account(&root,account,service_id).await
        }
        // Local logout removes the record, not the remote OpenList account.
        pub(crate) async fn logout_openlist(&self, root: PathBuf, account: OpenListAccount, service_id: uuid::Uuid) -> R<()> {
            let gate=self.account_gate.clone().lock_owned().await;
            self.release_account(&root,account,service_id).await?;
            let closing=self.closing.clone();
            account_mutation(gate,move || {
                if closing.is_cancelled(){return Err("runtime closed")}
                let mut vault=Vault::open(&root).map_err(|_| "credential vault unavailable")?;
                match vault.load_scoped(account) {
                    Ok((old,_)) if old.service_id == service_id => (),
                    Err(credentials::Error::Missing) => return Ok(()),
                    _ => return Err("account or service mismatch"),
                }
                if closing.is_cancelled(){return Err("runtime closed")}
                vault.delete_openlist(account).map_err(|_| "account deletion failed")
            }).await
        }

        async fn start_inner<C: Serialize>(&self, inputs: HostInputs, manifest: Manifest, config: C,
                             lease: Option<Arc<installation::Prepared>>, account_lease: Option<Arc<AccountLease>>,
                             lifetime: Option<Duration>) -> R<uuid::Uuid> {
            let mut state = self.state.lock().await;
            if self.closing.is_cancelled() { return Err("runtime closed"); }
            if let Some(old) = state.session.as_mut() {
                if !old.task.is_finished() { return Err("session active"); }
                let end = (&mut old.task).await.unwrap_or(End::Unconfirmed);
                state.session = None;
                state.last_end = Some(end);
                if !end.cleanup_confirmed() { self.close(); return Err("previous cleanup unconfirmed"); }
                state.install_lease = None;
                state.account_lease = None;
            }
            if manifest.id != "cloud" { return Err("invalid launch input"); }
            // Hash files off the async executor. Keep the admission lock so
            // duplicate starts and stops cannot race through verification.
            let inputs = tokio::task::spawn_blocking(move || { inputs.verify()?; Ok::<_, &'static str>(inputs) })
                .await.map_err(|_| "host input verification failed")??;
            if self.closing.is_cancelled() { return Err("runtime closed"); }
            let grant = Grant {
                registry: self.registry.clone(), id: manifest.id.clone(),
                token: self.registry.authorize_bounded(manifest.clone(), true, lifetime).map_err(|_| "grant rejected")?,
            };
            // Serialize directly to a wiping buffer (no intermediate JSON
            // Value containing either token in the installed launch path).
            let mut boot = BootBytes(Vec::new());
            serde_json::to_writer(&mut boot.0, &Bootstrap {
                port: self.port, token: grant.token.wire(), plugin_id: &manifest.id,
                version: &manifest.version, config,
            }).map_err(|_| "bootstrap encoding failed")?;
            if boot.0.len() >= MAX_BOOT { return Err("bootstrap too large"); }
            boot.0.push(b'\n');
            // A fixed broker mode, not a shell command. Clear ambient secrets;
            // the host-only bootstrap goes over stdin, never CLI or a file.
            let mut cmd = Command::new(&inputs.node);
            cmd.arg(&inputs.broker).arg(if account_lease.is_some() { "--scoped-session" } else { "--supervised-session" }).arg(&inputs.cloud_root)
                .current_dir(inputs.broker.parent().ok_or("broker directory missing")?)
                .env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
                .kill_on_drop(true).creation_flags(0x08000000); // CREATE_NO_WINDOW
            for key in ["SystemRoot", "LOCALAPPDATA", "TEMP", "TMP"] {
                if let Some(value) = std::env::var_os(key) { cmd.env(key, value); }
            }
            if self.closing.is_cancelled() { return Err("runtime closed"); }
            let child = cmd.spawn().map_err(|_| "broker spawn failed")?;
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            let closing = self.closing.clone();
            let actor_lease = lease.clone();
            let actor_account = account_lease.clone();
            let session_grant = Some((grant.id.clone(),grant.token.duplicate()));
            let task = tokio::spawn(async move {
                let _lease = actor_lease;
                let _account = actor_account;
                let end = supervise(child, grant, boot, stop, closing.clone()).await;
                if !end.cleanup_confirmed() { closing.cancel(); }
                end
            });
            state.install_lease = lease;
            state.account_lease = account_lease;
            let generation=uuid::Uuid::new_v4();
            state.session = Some(Session { generation,cancel, task, grant:session_grant });
            Ok(generation)
        }
    }

    #[derive(Serialize)]
    struct Bootstrap<'a, C> {
        port: u16, token: &'a str, plugin_id: &'a str, version: &'a str, config: C,
    }
    struct BootBytes(Vec<u8>);
    impl Drop for BootBytes { fn drop(&mut self) { credentials::wipe_wire(&mut self.0); } }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Report {
        kind: String,
        #[serde(rename = "nativeCleanup")]
        native_cleanup: bool,
        forced: bool,
        code: Option<i32>,
        signal: Option<String>,
        #[serde(rename = "protocolFailed")]
        protocol_failed: bool,
        #[serde(rename = "pipeFailed")]
        pipe_failed: bool,
        #[serde(rename = "spawnFailed")]
        spawn_failed: bool,
    }
    async fn supervise(mut child: Child, grant: Grant, boot: BootBytes, stop: CancellationToken, closing: CancellationToken) -> End {
        let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else { return End::Unconfirmed; };
        // The trusted broker emits exactly one bounded redacted closure report.
        let mut reader = tokio::spawn(async move {
            let mut bytes = Vec::new();
            output.take(REPORT_MAX + 1).read_to_end(&mut bytes).await.ok()?;
            if bytes.len() as u64 > REPORT_MAX { return None; }
            serde_json::from_slice::<Report>(&bytes).ok()
        });
        let begun = tokio::time::Instant::now();
        let wrote = tokio::select! {
            biased;
            _ = closing.cancelled() => false,
            _ = stop.cancelled() => false,
            r = tokio::time::timeout(Duration::from_secs(4), input.write_all(&boot.0)) => matches!(r, Ok(Ok(()))),
        };
        drop(boot);
        // The input handle remains open after the newline-framed bootstrap.
        // The host closing this handle is a separate, reliable stop signal.
        let mut requested = !wrote;
        let mut status = None;
        if wrote {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    biased;
                    _ = closing.cancelled() => { requested = true; break; }
                    _ = stop.cancelled() => { requested = true; break; }
                    r = child.wait() => { status = r.ok(); break; }
                    _ = tick.tick() => {
                        let state = grant.status();
                        if state == PluginStatus::Offline || (state == PluginStatus::Starting && begun.elapsed() >= START_DEADLINE) {
                            requested = true; break;
                        }
                    }
                }
            }
        }
        // Revoke before EOF; no new authorized IPC after a stop request.
        grant.revoke();
        drop(input);
        if status.is_none() {
            status = match tokio::time::timeout(STOP_DEADLINE, child.wait()).await {
                Ok(Ok(s)) => Some(s),
                _ => {
                    // Last resort only: killing the broker closes its launcher
                    // pipe, but is NOT evidence that the native Job was reaped.
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(REAP_DEADLINE, child.wait()).await;
                    reader.abort();
                    return End::Unconfirmed;
                }
            };
        }
        let report = match tokio::time::timeout(Duration::from_secs(2), &mut reader).await {
            Ok(Ok(Some(r))) => r,
            _ => { reader.abort(); return End::Unconfirmed; }
        };
        let Some(broker_code) = status.and_then(|s| s.code()) else { return End::Unconfirmed; };
        let expected = if report.code == Some(0) && report.signal.is_none() && !report.protocol_failed && !report.pipe_failed && !report.spawn_failed { 0 } else { 1 };
        if report.kind != "supervised_closed" || !report.native_cleanup || report.spawn_failed || report.signal.is_some() || broker_code != expected {
            return End::Unconfirmed;
        }
        End::Reaped { requested, broker_code, forced: report.forced }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::manager::{Core, CoreOptions};
        use crate::plugin::Capability;

        async fn running(runtime: &Runtime) {
            tokio::time::timeout(Duration::from_secs(28), async {
                loop {
                    if runtime.registry.status("cloud") == PluginStatus::Running { break; }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }).await.expect("worker registration timeout");
        }
        fn paths() -> HostInputs {
            let node = PathBuf::from(std::env::var_os("PRISM_NODE_EXE").expect("PRISM_NODE_EXE"));
            HostInputs {
                node_sha256: file_sha(&node, 128 * 1024 * 1024).unwrap(), node,
                broker: PathBuf::from(std::env::var_os("PRISM_BROKER_SCRIPT").expect("PRISM_BROKER_SCRIPT")),
                cloud_root: PathBuf::from(std::env::var_os("PRISM_CLOUD_ROOT").expect("PRISM_CLOUD_ROOT")),
            }
        }
        fn manifest() -> Manifest {
            Manifest { id: "cloud".into(), name: "Fixture".into(), version: "0.4.0-test".into(),
                upstream_repo: "https://github.com/mengyouinging/prism-cloud-plugins".into(),
                upstream_version_or_commit: "ci-fixture".into(), update_url: "https://github.com/mengyouinging/prism-cloud-plugins/releases".into(),
                checksum: WORKER_SHA.into(), capabilities: vec![Capability::Resolve, Capability::List, Capability::Refresh],
                allowed_domains: vec!["cdn.example.com".into()] }
        }
        fn config(port: u16) -> Value {
            json!({"port":port,"token":"synthetic-openlist-only","mounts":["/fixture"],"allowed_hosts":["cdn.example.com"],"drives":[],"handoffs":[]})
        }
        fn installed_policy(port: u16, service_id: uuid::Uuid, endpoint:&credentials::EndpointTrust) -> AccountPolicy {
            AccountPolicy { service_id, port, drive:credentials::Drive::Baidu, mounts: vec!["/fixture".into()],
                operations:vec![Capability::List,Capability::Resolve,Capability::Refresh],
                allowed_hosts: vec!["pan.baidu.com".into()], ttl_seconds:90, endpoint:Some(endpoint.clone()) }
        }
        #[tokio::test]
        async fn cancelled_readiness_probe_retains_admission() {
            let gate = Arc::new(Mutex::new(()));
            let guard = gate.clone().lock_owned().await;
            let checking = Arc::new(AtomicBool::new(true));
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let probe = tokio::spawn(probe_io(guard, Checking(checking.clone()), move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
                production::LocalInputs::Verified
            }));
            tokio::time::timeout(Duration::from_secs(5), entered_rx).await.unwrap().unwrap();
            probe.abort();
            assert!(matches!(probe.await, Err(ref e) if e.is_cancelled()));
            assert!(checking.load(Ordering::Acquire));
            assert!(gate.try_lock().is_err());
            release_tx.send(()).unwrap();
            let _guard = tokio::time::timeout(Duration::from_secs(5), gate.lock()).await.unwrap();
            assert!(!checking.load(Ordering::Acquire));
        }

        #[tokio::test]
        async fn cancelled_account_mutation_retains_gate() {
            let gate=Arc::new(Mutex::new(()));
            let owned=gate.clone().lock_owned().await;
            let (entered_tx,entered_rx)=tokio::sync::oneshot::channel();
            let (release_tx,release_rx)=std::sync::mpsc::channel();
            let caller=tokio::spawn(account_mutation(owned,move || {
                let _=entered_tx.send(());
                release_rx.recv_timeout(Duration::from_secs(10)).map_err(|_| "fixture timeout")
            }));
            tokio::time::timeout(Duration::from_secs(3),entered_rx).await.unwrap().unwrap();
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            assert!(gate.try_lock().is_err());
            release_tx.send(()).unwrap();
            let _released=tokio::time::timeout(Duration::from_secs(3),gate.lock()).await.unwrap();
            println!("PASS: cancelled account mutation retains admission until blocking IO ends");
        }
        async fn finished(runtime:&Runtime) {
            tokio::time::timeout(Duration::from_secs(40),async {
                loop {
                    if runtime.state.lock().await.session.as_ref().is_some_and(|s|s.task.is_finished()){break}
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }).await.expect("rejected session did not close");
        }
        #[tokio::test]
        #[ignore = "Windows CI; approved candidate and official pinned Node binary"]
        async fn actual_installed_lifecycle() {
            let d = tempfile::tempdir().unwrap();
            let root = d.path().join("store");
            std::fs::create_dir(&root).unwrap();
            let manifest_path = PathBuf::from(std::env::var_os("PRISM_APPROVED_MANIFEST").expect("approved manifest"));
            let payload_path = PathBuf::from(std::env::var_os("PRISM_APPROVED_PAYLOAD").expect("approved payload"));
            let node_path = PathBuf::from(std::env::var_os("PRISM_APPROVED_NODE").expect("approved Node"));
            let bad = d.path().join("bad");
            std::fs::write(&bad,b"unapproved").unwrap();
            assert!(installation::install(&root,&bad,&payload_path,&node_path).is_err());
            assert!(installation::install(&root,&manifest_path,&bad,&node_path).is_err());
            assert!(installation::install(&root,&manifest_path,&payload_path,&bad).is_err());
            assert!(installation::prepare(&root).is_err());
            let a = installation::install(&root,&manifest_path,&payload_path,&node_path).unwrap();
            let b = installation::install(&root,&manifest_path,&payload_path,&node_path).unwrap();
            assert_ne!(a,b);
            let active = root.join(&b);
            assert!(installation::install(&root,&bad,&payload_path,&node_path).is_err());
            assert_eq!(installation::prepare(&root).unwrap().root(),active.as_path());
            // Simulate a real activation failure (Windows denies replacing
            // a file whose reader did not share DELETE). Old selection stays.
            {
                use std::os::windows::fs::OpenOptionsExt;
                let _pointer = std::fs::OpenOptions::new().read(true).share_mode(1)
                    .open(root.join("selection.json")).unwrap();
                assert!(installation::install(&root,&manifest_path,&payload_path,&node_path).is_err());
            }
            assert_eq!(installation::prepare(&root).unwrap().root(),active.as_path());
            // Do not allow unlisted executable dependencies in the host dir.
            let extra = active.join("host/extra.dll");
            std::fs::write(&extra,b"not a DLL").unwrap();
            assert!(installation::prepare(&root).is_err());
            std::fs::remove_file(extra).unwrap();
            let core_dir = d.path().join("core");
            let core = Core::start(CoreOptions { data_dir:core_dir.clone(), ipc:true, clipboard:false }).await.unwrap();
            let runtime = core.0.ipc.lock().as_ref().unwrap().plugin_runtime.clone();
            let listener = tokio::net::TcpListener::bind(("127.0.0.1",0)).await.unwrap();
            let backend_port = listener.local_addr().unwrap().port();
            // Test-only HTTPS front end over the real existing HTTP service;
            // neither listener nor the synthetic certificate keys are installed.
            // Never print synthetic authorization headers.
            use std::sync::atomic::{AtomicUsize,Ordering};
            let old_calls=Arc::new(AtomicUsize::new(0));
            let new_calls=Arc::new(AtomicUsize::new(0));
            let entered=Arc::new(tokio::sync::Notify::new());
            let (old_count,new_count,slow)=(old_calls.clone(),new_calls.clone(),entered.clone());
            let app=axum::Router::new().route("/api/fs/list",axum::routing::post(move |headers:axum::http::HeaderMap,axum::Json(body):axum::Json<Value>| {
                let (old_count,new_count,slow)=(old_count.clone(),new_count.clone(),slow.clone());
                async move {
                    let auth=headers.get("authorization").and_then(|h|h.to_str().ok());
                    match auth {
                        Some("synthetic-openlist-only")=>{old_count.fetch_add(1,Ordering::SeqCst);},
                        Some("synthetic-openlist-replaced") | Some("synthetic-openlist-restored")=>{new_count.fetch_add(1,Ordering::SeqCst);},
                        _=>return (axum::http::StatusCode::UNAUTHORIZED,axum::Json(json!({"code":401}))),
                    }
                    if body.get("path").and_then(Value::as_str)==Some("/fixture/slow") {
                        slow.notify_one();
                        tokio::time::sleep(Duration::from_secs(15)).await;
                    }
                    (axum::http::StatusCode::OK,axum::Json(json!({"code":200,"data":{"total":1,"content":[{"name":"fixture.bin","size":9,"is_dir":false,"token":"synthetic-openlist-only"}]}})))
                }
            }));
            let server=tokio::spawn(async move {let _=axum::serve(listener,app).await;});
            let account=OpenListAccount(uuid::Uuid::new_v4());
            let service_id=uuid::Uuid::new_v4();
            let fixture=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/plugin-sandbox-stage04b03b02-tls-fixture.mjs");
            let mut proxy=Command::new(&node_path).arg(fixture).arg(backend_port.to_string())
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).kill_on_drop(true)
                .spawn().unwrap();
            use tokio::io::{AsyncBufReadExt,BufReader};
            let mut line=String::new();
            let mut reader=BufReader::new(proxy.stdout.take().unwrap());
            tokio::time::timeout(Duration::from_secs(10),reader.read_line(&mut line)).await.unwrap().unwrap();
            let meta:Value=serde_json::from_str(&line).unwrap();
            let port=u16::try_from(meta["port"].as_u64().unwrap()).unwrap();
            let endpoint=credentials::EndpointTrust{account_id:account.0,service_id,drive:credentials::Drive::Baidu,
                mount_roots:vec!["/fixture".into()],ca_pem:meta["ca_pem"].as_str().unwrap().into(),
                leaf_sha256:meta["leaf_sha256"].as_str().unwrap().into()};
            // A local probe can never admit production or issue a grant.
            use crate::plugin::production::{Blocker, LocalFailure, LocalInputs, Phase, StartDenied, StopOutcome};
            let absent = core.cloud_production_probe(root.clone(), account, service_id).await;
            assert_eq!(absent.local_inputs, LocalInputs::Rejected(LocalFailure::AccountAuthorization));
            let missing = core.cloud_production_probe(d.path().join("missing-store"), account, service_id).await;
            assert_eq!(missing.local_inputs, LocalInputs::Rejected(LocalFailure::Installation));
            assert!(!absent.runtime_ready());
            assert_eq!(core.cloud_production_start().await, Err(StartDenied::StageLocked));
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            // Installation alone cannot grant a launch without a stored account.
            assert!(runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.is_err());
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            {
                let mut vault=Vault::open(&core_dir).unwrap();
                let mut legacy=installed_policy(port,service_id,&endpoint);legacy.endpoint=None;
                vault.save_scoped(account,&legacy,&OpenListAuthorization::new("synthetic-openlist-only".into()).unwrap()).unwrap();
            }
            assert!(runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.is_err());
            {
                let mut vault=Vault::open(&core_dir).unwrap();
                vault.delete_openlist(account).unwrap(); // explicit reprovision
                let mut wrong=installed_policy(port,service_id,&endpoint);
                wrong.endpoint.as_mut().unwrap().leaf_sha256="0".repeat(64);
                vault.save_scoped(account,&wrong,&OpenListAuthorization::new("synthetic-openlist-only".into()).unwrap()).unwrap();
            }
            // Local pin configuration is not proof of the live endpoint.
            let local_only = core.cloud_production_probe(root.clone(), account, service_id).await;
            assert_eq!(local_only.local_inputs, LocalInputs::Verified);
            assert!(local_only.blockers.contains(&Blocker::LiveServiceVerificationPending));
            assert!(!local_only.runtime_ready());
            // A reachable service with the wrong pinned leaf never registers,
            // receives no HTTP authorization and still proves native cleanup.
            runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.unwrap();
            finished(&runtime).await;
            assert_eq!(runtime.registry.status("cloud"),PluginStatus::Offline);
            assert!(matches!(core.cloud_production_stop().await, StopOutcome::Reaped(_)));
            assert_eq!(old_calls.load(Ordering::SeqCst),0);
            runtime.logout_openlist(core_dir.clone(),account,service_id).await.unwrap();
            {
                let mut vault=Vault::open(&core_dir).unwrap();
                vault.save_scoped(account,&installed_policy(port,service_id,&endpoint),&OpenListAuthorization::new("synthetic-openlist-only".into()).unwrap()).unwrap();
            }
            assert!(runtime.start_installed(root.clone(),core_dir.clone(),account,uuid::Uuid::new_v4()).await.is_err());
            let rejected = core.cloud_production_probe(root.clone(), account, uuid::Uuid::new_v4()).await;
            assert_eq!(rejected.local_inputs, LocalInputs::Rejected(LocalFailure::ServiceIdentity));
            let verified = core.cloud_production_probe(root.clone(), account, service_id).await;
            assert_eq!(verified.local_inputs, LocalInputs::Verified);
            assert!(!verified.runtime_ready());
            assert_eq!(core.cloud_production_start().await, Err(StartDenied::StageLocked));
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            println!("PASS: production local probe, missing and mismatched accounts, locked Core start");
            let first_generation=runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.unwrap();
            running(&runtime).await;
            assert_eq!(core.cloud_production_readiness().await.phase, Phase::Running);
            assert_eq!(core.cloud_production_probe(root.clone(), account, service_id).await.local_inputs, LocalInputs::Unchecked);
            assert!(Vault::open(&core_dir).is_err());
            assert!(runtime.revoke_openlist(core_dir.clone(),OpenListAccount(uuid::Uuid::new_v4()),service_id).await.is_err());
            assert!(runtime.revoke_openlist(core_dir.clone(),account,uuid::Uuid::new_v4()).await.is_err());
            assert_eq!(runtime.registry.status("cloud"),PluginStatus::Running);
            let mut rebind=installed_policy(port,service_id,&endpoint);
            rebind.endpoint.as_mut().unwrap().leaf_sha256="f".repeat(64);
            assert!(runtime.update_openlist(core_dir.clone(),account,rebind,
                OpenListAuthorization::new("synthetic-should-not-update".into()).unwrap()).await.is_err());
            assert_eq!(runtime.registry.status("cloud"),PluginStatus::Running);
            use crate::plugin::{Operation,Reply,ErrorCode,CallError};
            let denied=runtime.registry.call("cloud",Operation::List{path:"/other".into()}).await.unwrap().1;
            assert!(matches!(denied,Reply::Error{code:ErrorCode::Forbidden}));
            assert_eq!(old_calls.load(Ordering::SeqCst),0);
            let reply=runtime.registry.call("cloud",Operation::List{path:"/fixture".into()}).await.unwrap().1;
            let wire=serde_json::to_vec(&reply).unwrap();
            assert!(!wire.windows(b"synthetic-openlist-only".len()).any(|w|w==b"synthetic-openlist-only"));
            assert!(matches!(reply,Reply::Listed{files} if files.len()==1 && files[0].filename=="fixture.bin"));
            assert_eq!(old_calls.load(Ordering::SeqCst),1);
            assert!(installation::rollback(&root).is_err());
            assert!(installation::install(&root,&manifest_path,&payload_path,&node_path).is_err());
            let worker = active.join("cloud/src/sandbox-worker.mjs");
            assert!(std::fs::OpenOptions::new().write(true).open(&worker).is_err());
            assert!(std::fs::rename(&worker,active.join("cloud/src/moved.mjs")).is_err());
            assert!(std::fs::rename(&active,root.join("moved-generation")).is_err());
            let registry=runtime.registry.clone();
            let pending=tokio::spawn(async move {registry.call("cloud",Operation::List{path:"/fixture/slow".into()}).await});
            tokio::time::timeout(Duration::from_secs(10),entered.notified()).await.expect("upstream not entered");
            runtime.update_openlist(core_dir.clone(),account,installed_policy(port,service_id,&endpoint),
                OpenListAuthorization::new("synthetic-openlist-replaced".into()).unwrap()).await.unwrap();
            assert!(matches!(pending.await.unwrap(),Err(CallError::Offline)));
            assert_eq!(old_calls.load(Ordering::SeqCst),2);
            assert!(matches!(runtime.registry.call("cloud",Operation::List{path:"/fixture".into()}).await,Err(CallError::Offline)));
            assert_eq!(runtime.registry.status("cloud"),PluginStatus::Offline);
            assert!(matches!(runtime.state.lock().await.last_end,Some(End::Reaped { .. })));
            // Corrupt the active generation after release; startup fails;
            // rollback must validate the previous generation independently.
            std::fs::write(&worker,b"tampered").unwrap();
            assert!(runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.is_err());
            assert_eq!(installation::rollback(&root).unwrap(),a);
            let second_generation=runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.unwrap();
            running(&runtime).await;
            assert_ne!(first_generation,second_generation);
            assert!(runtime.revoke_openlist_generation(core_dir.clone(),account,service_id,first_generation).await.is_err());
            assert_eq!(runtime.registry.status("cloud"),PluginStatus::Running);
            assert!(matches!(runtime.registry.call("cloud",Operation::List{path:"/fixture".into()}).await.unwrap().1,Reply::Listed{..}));
            assert_eq!(old_calls.load(Ordering::SeqCst),2);
            assert_eq!(new_calls.load(Ordering::SeqCst),1);
            runtime.logout_openlist(core_dir.clone(),account,service_id).await.unwrap();
            assert_eq!(runtime.registry.status("cloud"),PluginStatus::Offline);
            assert!(runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.is_err());
            let mut expiring=installed_policy(port,service_id,&endpoint);expiring.ttl_seconds=45;
            runtime.update_openlist(core_dir.clone(),account,expiring,
                OpenListAuthorization::new("synthetic-openlist-restored".into()).unwrap()).await.unwrap();
            runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.unwrap();
            running(&runtime).await;
            // Heartbeats cannot keep this installed grant alive past its hard deadline.
            tokio::time::timeout(Duration::from_secs(80),async {
                loop {
                    if runtime.state.lock().await.session.as_ref().is_some_and(|s|s.task.is_finished()){break;}
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }).await.expect("hard-expired session did not close");
            assert_eq!(runtime.registry.status("cloud"),PluginStatus::Offline);
            assert!(runtime.stop().await.is_some_and(End::cleanup_confirmed));
            assert!(runtime.update_openlist(core_dir.clone(),account,installed_policy(port,service_id,&endpoint),
                OpenListAuthorization::new("synthetic-openlist-restored".into()).unwrap()).await.is_err());
            // Raising a narrowed TTL requires explicit host reprovisioning.
            runtime.logout_openlist(core_dir.clone(),account,service_id).await.unwrap();
            runtime.update_openlist(core_dir.clone(),account,installed_policy(port,service_id,&endpoint),
                OpenListAuthorization::new("synthetic-openlist-restored".into()).unwrap()).await.unwrap();
            let generation=runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.unwrap();
            running(&runtime).await;
            runtime.revoke_openlist_generation(core_dir.clone(),account,service_id,generation).await.unwrap();
            assert_eq!(runtime.registry.status("cloud"),PluginStatus::Offline);
            assert!(matches!(runtime.state.lock().await.last_end,Some(End::Reaped { .. })));
            runtime.start_installed(root.clone(),core_dir.clone(),account,service_id).await.unwrap();
            running(&runtime).await;
            core.shutdown_for_restart().await;
            drop(proxy.stdin.take());
            assert!(tokio::time::timeout(Duration::from_secs(10),proxy.wait()).await.unwrap().unwrap().success());
            server.abort();
            assert_eq!(runtime.registry.status("cloud"),PluginStatus::Offline);
            assert!(matches!(runtime.state.lock().await.last_end,Some(End::Reaped { requested:true, .. })));
            assert_eq!(installation::prepare(&root).unwrap().root(),root.join(a).as_path());
            // The account store is independent of the installed version and
            // is never written into the worker's installation directory.
            let mut vault=Vault::open(&core_dir).unwrap();
            vault.delete_openlist(account).unwrap();
            println!("PASS: pinned installation, leased files, rollback and installed AppContainer lifecycle");
            println!("PASS: installed lifecycle requires a DPAPI-backed account");
            println!("PASS: bound account/service, locked vault, update/logout and installed session cleanup");
            println!("PASS: scoped real HTTP, in-flight revocation, new account snapshot and hard expiry");
            println!("PASS: installed authenticated HTTPS, pin refusal, stale generation and non-expanding update");
        }

        #[tokio::test]
        #[ignore = "Windows CI; pinned cloud sources and explicitly provisioned Node"]
        async fn actual_core_supervised_lifecycle() {
            let d = tempfile::tempdir().unwrap();
            let core = Core::start(CoreOptions { data_dir:d.path().into(), ipc:true, clipboard:false }).await.unwrap();
            let runtime = core.0.ipc.lock().as_ref().unwrap().plugin_runtime.clone();
            let listener = tokio::net::TcpListener::bind(("127.0.0.1",0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            // No real credentials or service calls; keep a separate port bound.
            let mut bad = paths(); bad.node_sha256 = "0".repeat(64);
            assert!(runtime.start(bad,manifest(),config(port)).await.is_err());
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            runtime.start(paths(),manifest(),config(port)).await.unwrap();
            assert!(runtime.start(paths(),manifest(),config(port)).await.is_err());
            running(&runtime).await;
            let end = runtime.stop().await.expect("session missing");
            assert!(matches!(end, End::Reaped { requested:true, .. }), "broker cleanup: {end:?}");
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            // Restart with a fresh grant only after native closure confirmation.
            runtime.start(paths(),manifest(),config(port)).await.unwrap();
            running(&runtime).await;
            runtime.registry.revoke("cloud");
            tokio::time::timeout(Duration::from_secs(35), async {
                loop {
                    if runtime.state.lock().await.session.as_ref().is_some_and(|s|s.task.is_finished()) { break; }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }).await.expect("revoked session did not stop");
            let end = runtime.stop().await.expect("revoked session missing");
            assert!(end.cleanup_confirmed(), "revocation cleanup: {end:?}");
            runtime.start(paths(),manifest(),config(port)).await.unwrap();
            running(&runtime).await;
            // Tauri already calls this Core path on app update/restart.
            core.shutdown_for_restart().await;
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            assert!(core.ipc_port().is_none());
            assert!(runtime.closing.is_cancelled());
            {
                let state = runtime.state.lock().await;
                assert!(state.session.is_none());
                assert!(matches!(state.last_end, Some(End::Reaped { requested:true, .. })), "shutdown cleanup: {:?}",state.last_end);
            }
            assert!(runtime.start(paths(),manifest(),config(port)).await.is_err());
            println!("PASS: actual Core IPC, exclusive grant, digest refusal, AppContainer stop/restart and Core shutdown");
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::{Capability, PluginError};
    fn manifest() -> Manifest {
        Manifest { id:"cloud".into(),name:"fixture".into(),version:"1".into(),
            upstream_repo:"https://example.com/repo".into(),upstream_version_or_commit:"fixture".into(),
            update_url:"https://example.com/releases".into(),checksum:"a".repeat(64),
            capabilities:vec![Capability::Resolve],allowed_domains:vec!["example.com".into()] }
    }
    #[test]
    fn exclusive_and_generation_safe_grants() {
        let registry = Arc::new(PluginRegistry::default());
        let first = registry.authorize_exclusive(manifest()).unwrap();
        assert!(matches!(registry.authorize_exclusive(manifest()),Err(PluginError::SessionActive)));
        let old = Grant { registry:registry.clone(),id:"cloud".into(),token:first };
        assert_eq!(old.status(),PluginStatus::Starting);
        let next = registry.authorize_inner(manifest(), false).unwrap();
        assert_eq!(old.status(),PluginStatus::Offline);
        drop(old);
        assert_eq!(registry.status_grant("cloud", next.wire()),PluginStatus::Starting);
        drop(Grant { registry:registry.clone(),id:"cloud".into(),token:next });
        assert_eq!(registry.status("cloud"),PluginStatus::Offline);
    }
    #[test]
    fn absolute_grant_expiry_cannot_be_renewed() {
        let registry=PluginRegistry::default();
        let token=registry.authorize_bounded(manifest(),true,Some(Duration::from_secs(10))).unwrap();
        registry.register(token.wire(),super::super::Registration { plugin_id:"cloud".into(),version:"1".into(),
            protocol:1,capabilities:vec![Capability::Resolve] }).unwrap();
        let hard=registry.sessions.lock().get("cloud").unwrap().lease.deadlines().1.unwrap();
        registry.heartbeat(token.wire(),"cloud").unwrap();
        assert_eq!(registry.sessions.lock().get("cloud").unwrap().lease.deadlines().0,hard);
        registry.sessions.lock().get_mut("cloud").unwrap().lease.expire_absolute_for_test(std::time::Instant::now());
        assert_eq!(registry.status_grant("cloud",token.wire()),PluginStatus::Offline);
        assert!(registry.heartbeat(token.wire(),"cloud").is_err());
        let next=registry.authorize_bounded(manifest(),true,Some(Duration::from_secs(60))).unwrap();
        assert_eq!(registry.status_grant("cloud",next.wire()),PluginStatus::Starting);
        registry.revoke_grant("cloud",token.wire());
        assert_eq!(registry.status_grant("cloud",next.wire()),PluginStatus::Starting);
    }
    #[tokio::test]
    async fn cancelled_stop_does_not_release_slot() {
        let runtime = Runtime::new(1234,Arc::new(PluginRegistry::default()));
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let (tx,rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            stop.cancelled().await;
            let _ = rx.await;
            End::Unconfirmed
        });
        runtime.state.lock().await.session = Some(Session { generation:uuid::Uuid::new_v4(), cancel, task, grant:None });
        assert!(tokio::time::timeout(Duration::from_millis(25),runtime.stop()).await.is_err());
        assert!(runtime.state.lock().await.session.is_some());
        tx.send(()).unwrap();
        assert_eq!(runtime.stop().await,Some(End::Unconfirmed));
        assert!(runtime.closing.is_cancelled());
        assert!(runtime.state.lock().await.session.is_none());
        assert_eq!(runtime.production_readiness().await.phase, production::Phase::RecoveryRequired);
        assert_eq!(runtime.production_stop().await, production::StopOutcome::Unconfirmed);
    }

    #[tokio::test]
    async fn supervision_survives_expired_grant_without_renewing_it() {
        let registry = Arc::new(PluginRegistry::default());
        let runtime = Runtime::new(1234, registry.clone());
        let registration = || super::super::Registration {
            plugin_id:"cloud".into(), version:"1".into(), protocol:1,
            capabilities:vec![Capability::Resolve],
        };
        let mut retired: Option<SessionToken> = None;
        let mut generations = Vec::new();
        // Simulated native actor results; real native cleanup is covered by
        // actual_installed_lifecycle. No wall-clock sleep or production grant.
        for _ in 0..2 {
            let token = registry.authorize_bounded(manifest(), true, Some(Duration::from_secs(90))).unwrap();
            let generation = uuid::Uuid::new_v4();
            generations.push(generation);
            let cancel = CancellationToken::new();
            let actor_cancel = cancel.clone();
            let task = tokio::spawn(async move {
                actor_cancel.cancelled().await;
                End::Reaped { requested:true, broker_code:0, forced:false }
            });
            runtime.state.lock().await.session = Some(Session {
                generation, cancel, task, grant:Some(("cloud".into(), token.duplicate())),
            });
            assert_eq!(runtime.production_readiness().await.phase, production::Phase::Starting);
            registry.register(token.wire(), registration()).unwrap();
            assert_eq!(runtime.production_readiness().await.phase, production::Phase::Running);
            if let Some(old) = retired.as_ref() {
                assert!(registry.register(old.wire(), registration()).is_err());
                assert!(registry.heartbeat(old.wire(), "cloud").is_err());
                registry.revoke_grant("cloud", old.wire());
                assert_eq!(registry.status_grant("cloud", token.wire()), PluginStatus::Running);
            }
            registry.sessions.lock().get_mut("cloud").unwrap().lease.expire_absolute_for_test(std::time::Instant::now());
            assert!(registry.heartbeat(token.wire(), "cloud").is_err());
            assert_eq!(runtime.production_readiness().await.phase, production::Phase::Stopping);
            assert!(matches!(runtime.production_stop().await, production::StopOutcome::Reaped(_)));
            assert_eq!(runtime.production_readiness().await.phase, production::Phase::Stopped);
            assert!(!runtime.closing.is_cancelled());
            assert_eq!(registry.status("cloud"), PluginStatus::Offline);
            retired = Some(token);
        }
        assert_ne!(generations[0], generations[1]);
    }

    #[tokio::test]
    async fn core_production_interfaces_without_ipc_fail_closed() {
        use crate::manager::{Core, CoreOptions};
        let d = tempfile::tempdir().unwrap();
        let core = Core::start(CoreOptions { data_dir:d.path().into(), ipc:false, clipboard:false }).await.unwrap();
        let r = core.cloud_production_readiness().await;
        assert_eq!(r.phase, production::Phase::Unavailable);
        assert!(!r.runtime_ready());
        assert_eq!(core.cloud_production_start().await, Err(production::StartDenied::StageLocked));
        assert_eq!(core.cloud_production_stop().await, production::StopOutcome::Unavailable);
        core.shutdown().await;
    }
}
