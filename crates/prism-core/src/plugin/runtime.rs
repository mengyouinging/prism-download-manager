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
    #[cfg(windows)]
    long: Option<windows::LongRun>,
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
    #[cfg(windows)]
    long_cancel: CancellationToken,
    #[cfg(windows)]
    long_task: Mutex<Option<JoinHandle<()>>>,
}

impl Runtime {
    pub(crate) fn new(port: u16, registry: Arc<PluginRegistry>) -> Self {
        Self { port, registry, closing: CancellationToken::new(), state: Mutex::new(State::default()),
            #[cfg(windows)] account_gate: Arc::new(Mutex::new(())),
            #[cfg(windows)] checking: Arc::new(AtomicBool::new(false)),
            #[cfg(windows)] long_cancel: CancellationToken::new(),
            #[cfg(windows)] long_task: Mutex::new(None) }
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
        production::StopOutcome::from_end(self.stop_for_user(true).await)
    }

    /// Await the actor instead of abandoning a child's wait future. Keep the
    /// task in the slot until observed, even if this caller is cancelled.
    pub(crate) async fn stop(&self) -> Option<End> {
        self.stop_for_user(false).await
    }

    async fn stop_for_user(&self, retain_last: bool) -> Option<End> {
        let result = {
            #[cfg(windows)]
            let _gate = self.account_gate.lock().await;
            #[cfg(windows)]
            self.block_long().await;
            let result = self.stop_inner().await;
            // If the long actor already observed the native report, retain
            // the unconfirmed outcome for Core shutdown (not a fresh proof).
            let state = self.state.lock().await;
            #[cfg(windows)]
            let retain_last = retain_last || (state.long.is_some() && state.last_end == Some(End::Unconfirmed));
            result.or(if retain_last { state.last_end } else { None })
        };
        #[cfg(windows)]
        self.join_long().await;
        result
    }

    // Called under account_gate; stop/revoke invalidates all unused approvals.
    #[cfg(windows)]
    async fn block_long(&self) {
        let mut state = self.state.lock().await;
        if let Some(run) = state.long.as_mut() {
            run.budget.block();
            // Linearize terminal revocation before any subsequent await. A
            // cancelled stop/mutation caller cannot leave a live grant while
            // the long monitor is being stopped.
            if let Some(session) = state.session.as_ref() {
                if let Some((id, token)) = &session.grant {
                    self.registry.revoke_grant(id, token.wire());
                }
                session.cancel.cancel();
            }
            self.long_cancel.cancel();
        }
    }

    #[cfg(windows)]
    async fn join_long(&self) {
        if !self.long_cancel.is_cancelled() && !self.closing.is_cancelled() { return; }
        let mut task = self.long_task.lock().await;
        if let Some(join) = task.as_mut() {
            // Do not take the handle before await: cancelled stop retains it.
            if (&mut *join).await.is_err() { self.close(); }
            *task = None;
        }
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
        #[cfg(windows)]
        if let Some(run) = state.long.as_mut() {
            run.budget.retired(result, run.observed_running, std::time::Instant::now());
            run.observed_running = false;
        }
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
pub(crate) use windows::LongSnapshot;

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::plugin::long_supervision::Budget;
    use std::time::Instant;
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
    struct VerifiedInputs(HostInputs);
    impl HostInputs {
        fn into_verified(self) -> R<VerifiedInputs> {
            self.verify()?;
            Ok(VerifiedInputs(self))
        }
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

    #[derive(Clone)]
    struct LongScope {
        root: PathBuf,
        data_root: PathBuf,
        account: OpenListAccount,
        service_id: uuid::Uuid,
    }
    pub(super) struct LongRun {
        id: uuid::Uuid,
        scope: LongScope,
        pub(super) budget: Budget,
        ticks: u64,
        pub(super) observed_running: bool,
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct LongSnapshot {
        pub(crate) id: uuid::Uuid,
        pub(crate) elapsed: Duration,
        pub(crate) ticks: u64,
        pub(crate) attempts: u32,
        pub(crate) failures: u32,
        pub(crate) reaped: u32,
        pub(crate) next_epoch: Option<u32>,
        pub(crate) blocked: bool,
    }

    // A panic/abort of the supervisory task is not a reason to leave a grant
    // alive. Normal exits have an explicit stop or Core close signal.
    struct MonitorGuard { closing: CancellationToken, stopped: CancellationToken }
    impl Drop for MonitorGuard {
        fn drop(&mut self) {
            if !self.stopped.is_cancelled() { self.closing.cancel(); }
        }
    }

    async fn monitor_long(runtime: std::sync::Weak<Runtime>, closing: CancellationToken,
                          stopped: CancellationToken, _guard: MonitorGuard) {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = stopped.cancelled() => {
                    // The explicit stop has revoked the grant already. Reap
                    // even if its initiating future was cancelled. If it
                    // completed, this is an idempotent observation.
                    if let Some(runtime) = runtime.upgrade() {
                        let _gate = runtime.account_gate.lock().await;
                        runtime.stop_inner().await;
                    }
                    break;
                }
                _ = closing.cancelled() => {
                    if let Some(runtime) = runtime.upgrade() {
                        let _gate = runtime.account_gate.lock().await;
                        runtime.stop_inner().await;
                    }
                    break;
                }
                _ = tick.tick() => (),
            }
            let Some(runtime) = runtime.upgrade() else { break; };
            // Preparation, stop, and account mutations retain admission. Never
            // start/replace a worker here, and never wait behind a blocking IO
            // gate while holding another lock.
            let Ok(_gate) = runtime.account_gate.try_lock() else { continue; };
            let (reap, terminal) = {
                let mut state = runtime.state.lock().await;
                let idle = state.session.is_none();
                let finished = state.session.as_ref().is_some_and(|s| s.task.is_finished());
                let running = state.session.as_ref().and_then(|s| s.grant.as_ref())
                    .is_some_and(|(id, token)| runtime.registry.status_grant(id, token.wire()) == PluginStatus::Running);
                let Some(run) = state.long.as_mut() else { break; };
                let now = Instant::now();
                run.ticks = run.ticks.saturating_add(1);
                run.observed_running |= running;
                if idle { run.budget.abandon_pending(now); }
                let horizon = run.budget.expired(now);
                if horizon { run.budget.block(); }
                (finished || (horizon && !idle), horizon || (idle && run.budget.blocked))
            };
            if reap { runtime.stop_inner().await; }
            if terminal { stopped.cancel(); break; }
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

        /// Internal opt-in supervisor only. Opening it does not issue a grant,
        /// read a secret, spawn a worker, or unlock the production start API.
        /// One lifetime per Runtime; terminal stop/revoke cannot be rearmed.
        pub(crate) async fn open_long_supervision(self: &Arc<Self>, root: PathBuf, data_root: PathBuf,
            account: OpenListAccount, service_id: uuid::Uuid) -> R<uuid::Uuid> {
            let _gate = self.account_gate.try_lock().map_err(|_| "supervision admission busy")?;
            // Never wait for the monitor's join lock while holding admission:
            // a stopping monitor may itself need admission to finish reaping.
            let mut task = self.long_task.try_lock().map_err(|_| "supervision joining")?;
            let mut state = self.state.lock().await;
            if self.closing.is_cancelled() || self.long_cancel.is_cancelled() ||
                state.session.is_some() || state.long.is_some() || task.is_some() ||
                state.last_end == Some(End::Unconfirmed) {
                return Err("supervision unavailable");
            }
            if account.0.is_nil() || service_id.is_nil() { return Err("invalid supervision scope"); }
            let id = uuid::Uuid::new_v4();
            state.long = Some(LongRun { id, scope: LongScope { root, data_root, account, service_id },
                budget: Budget::new(Instant::now()), ticks: 0, observed_running: false });
            let closing = self.closing.clone();
            let stopped = self.long_cancel.clone();
            let guard = MonitorGuard { closing: closing.clone(), stopped: stopped.clone() };
            *task = Some(tokio::spawn(monitor_long(Arc::downgrade(self), closing, stopped, guard)));
            Ok(id)
        }

        pub(crate) async fn long_snapshot(&self) -> Option<LongSnapshot> {
            let state = self.state.lock().await;
            let run = state.long.as_ref()?;
            let now = Instant::now();
            let blocked = self.closing.is_cancelled() || self.long_cancel.is_cancelled() ||
                run.budget.blocked || run.budget.expired(now);
            Some(LongSnapshot { id: run.id, elapsed: run.budget.elapsed(now), ticks: run.ticks,
                attempts: run.budget.attempts, failures: run.budget.failures, reaped: run.budget.reaped,
                next_epoch: if blocked || state.session.is_some() { None } else { run.budget.next(now) }, blocked })
        }

        /// A new explicit trusted-host decision for this supervisor and exact
        /// ordinal. No cached credential, queued approval, automatic retry or
        /// worker-originated grant. Re-read the approved install and DPAPI
        /// account on every accepted attempt. An abandoned attempt is consumed.
        pub(crate) async fn approve_long_epoch(&self, supervisor: uuid::Uuid, ordinal: u32) -> R<uuid::Uuid> {
            // Busy approvals are refused rather than queued for a later
            // epoch. The caller must make a fresh explicit host decision.
            let gate = self.account_gate.clone().try_lock_owned().map_err(|_| "supervision admission busy")?;
            if self.long_task.try_lock().map_err(|_| "supervision joining")?
                .as_ref().is_none_or(|task| task.is_finished()) {
                return Err("supervision actor unavailable");
            }
            let scope = {
                let mut state = self.state.lock().await;
                if self.closing.is_cancelled() || self.long_cancel.is_cancelled() ||
                    state.session.is_some() || state.last_end == Some(End::Unconfirmed) {
                    return Err("supervision admission denied");
                }
                let run = state.long.as_mut().ok_or("supervision unavailable")?;
                if run.id != supervisor || !run.budget.admit(ordinal, Instant::now()) {
                    return Err("stale approval or admission budget exhausted");
                }
                run.scope.clone()
            };
            self.launch_installed(gate, scope.root, scope.data_root, scope.account, scope.service_id).await
        }

        /// Begin a bounded supervised session (90s native upper bound in
        /// 03H). No automatic restart and no ordinary-process worker fallback.
        /// The caller must supply an independently approved Manifest and
        /// host-only OpenList config. Never expose this to the webview.
        #[cfg(test)]
        async fn start(&self, inputs: HostInputs, manifest: Manifest, config: Value) -> R<()> {
            let gate = self.account_gate.clone().lock_owned().await;
            if self.state.lock().await.long.is_some() { return Err("supervision owns admission"); }
            if !config.is_object() { return Err("invalid launch input"); }
            let (inputs, _gate) = tokio::task::spawn_blocking(move || -> R<_> {
                Ok((inputs.into_verified()?, gate))
            }).await.map_err(|_| "host input verification failed")??;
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
                if state.long.is_some() { return Err("supervision owns admission"); }
                if state.session.as_ref().is_some_and(|s| !s.task.is_finished()) { return Err("session active"); }
            }
            if self.stop_inner().await.is_some_and(|e| !e.cleanup_confirmed()) { return Err("previous cleanup unconfirmed"); }
            self.launch_installed(gate, root, data_root, account, service_id).await
        }

        async fn launch_installed(&self, gate: tokio::sync::OwnedMutexGuard<()>, root: PathBuf,
            data_root: PathBuf, account: OpenListAccount, service_id: uuid::Uuid) -> R<uuid::Uuid> {
            let port = self.port;
            let ((inputs, manifest, lease, account_lease, policy, auth), _gate) =
                tokio::task::spawn_blocking(move || -> R<_> {
                    let PreparedScope { inputs, manifest, lease, account_lease, policy, auth } =
                        prepare_scope(root, data_root, account, service_id, port).map_err(|e| e.message)?;
                    // Both verified filesystem/vault leases and admission are
                    // retained across all digest IO. No detached verification
                    // may admit a second launch or mutation.
                    let inputs = inputs.into_verified()?;
                    Ok(((inputs, manifest, lease, account_lease, policy, auth), gate))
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
                if state.long.as_ref().is_some_and(|run|
                    run.scope.data_root.as_path() != root || run.scope.account != account ||
                    run.scope.service_id != service_id) {
                    return Err("account or service mismatch");
                }
                if let Some(a) = &state.account_lease {
                    if a.root.as_path() != root || a.account != account || a.service_id != service_id {
                        return Err("account or service mismatch");
                    }
                } else if state.session.is_some() { return Err("unrelated session active"); }
            }
            // Matching account mutation or revoke terminates this supervisor's
            // admission, including the idle window between grants.
            self.block_long().await;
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

        async fn start_inner<C: Serialize>(&self, inputs: VerifiedInputs, manifest: Manifest, config: C,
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
            // The caller verified inputs under the owned admission guard;
            // installed inputs still have their exclusive resource leases.
            let VerifiedInputs(inputs) = inputs;
            if self.closing.is_cancelled() { return Err("runtime closed"); }
            if state.long.as_ref().is_some_and(|run| !run.budget.can_spawn(Instant::now()) ||
                lifetime.is_none() || account_lease.is_none() || lease.is_none()) {
                return Err("supervision admission expired or unscoped");
            }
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
            if state.long.as_ref().is_some_and(|run| !run.budget.can_spawn(Instant::now())) {
                return Err("supervision admission expired");
            }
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
            if let Some(run) = state.long.as_mut() {
                run.observed_running = false;
                run.budget.launched();
            }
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
        async fn actual_long_admission_failure_budget() {
            let d = tempfile::tempdir().unwrap();
            let runtime = Arc::new(Runtime::new(1234, Arc::new(PluginRegistry::default())));
            let account = OpenListAccount(uuid::Uuid::new_v4());
            let service = uuid::Uuid::new_v4();
            let id = runtime.open_long_supervision(d.path().join("missing"), d.path().join("vault"), account, service).await.unwrap();
            let attempted = Instant::now();
            assert!(runtime.approve_long_epoch(id, 1).await.is_err());
            // Monitor consumes the abandoned approval even if preparation
            // returned an error; it may not issue a grant or retry on its own.
            let ready = tokio::time::timeout(Duration::from_secs(8), async {
                loop {
                    let s = runtime.long_snapshot().await.unwrap();
                    assert_eq!(s.attempts, 1);
                    assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
                    if s.next_epoch == Some(2) { break s; }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }).await.unwrap();
            // A real 2s backoff begins when the monitor observes failed IO.
            assert!(attempted.elapsed() >= Duration::from_secs(2));
            assert_eq!(ready.failures, 1);
            assert!(runtime.approve_long_epoch(id, 1).await.is_err());
            assert!(runtime.approve_long_epoch(id, 2).await.is_err());
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let s = runtime.long_snapshot().await.unwrap();
                    if s.blocked {
                        assert_eq!(s.attempts, 2); assert_eq!(s.failures, 2);
                        assert_eq!(s.reaped, 0); assert_eq!(s.next_epoch, None);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }).await.unwrap();
            assert!(runtime.approve_long_epoch(id, 3).await.is_err());
            assert_eq!(runtime.stop().await, None);
            assert!(runtime.long_task.lock().await.is_none());
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
        }

        // Executed inside actual_installed_lifecycle using the same real
        // HTTPS fixture and approved AppContainer resources, but a fresh Core.
        // No simulated actor, injected clock, or early deadline mutation.
        async fn actual_long_supervision(root: PathBuf, core_dir: PathBuf, account: OpenListAccount,
            service_id: uuid::Uuid, endpoint: &credentials::EndpointTrust, port: u16,
            entered: Arc<tokio::sync::Notify>) {
            use crate::plugin::{CallError, Operation, Reply};
            let core = Core::start(CoreOptions { data_dir:core_dir.clone(), ipc:true, clipboard:false }).await.unwrap();
            let runtime = core.0.ipc.lock().as_ref().unwrap().plugin_runtime.clone();
            runtime.update_openlist(core_dir.clone(), account, installed_policy(port, service_id, endpoint),
                OpenListAuthorization::new("synthetic-openlist-restored".into()).unwrap()).await.unwrap();
            let begun = Instant::now();
            let supervisor = runtime.open_long_supervision(root.clone(), core_dir.clone(), account, service_id).await.unwrap();
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            assert!(runtime.open_long_supervision(root.clone(), core_dir.clone(), account, service_id).await.is_err());
            assert!(runtime.start_installed(root.clone(), core_dir.clone(), account, service_id).await.is_err());
            assert!(runtime.approve_long_epoch(uuid::Uuid::new_v4(), 1).await.is_err());
            assert!(runtime.approve_long_epoch(supervisor, 2).await.is_err());
            let first = runtime.approve_long_epoch(supervisor, 1).await.unwrap();
            running(&runtime).await;
            let first_token = runtime.state.lock().await.session.as_ref().unwrap().grant.as_ref().unwrap().1.duplicate();
            let hard = runtime.registry.sessions.lock().get("cloud").unwrap().lease.deadlines().1.unwrap();
            assert!(hard.saturating_duration_since(begun) >= Duration::from_secs(90));
            assert!(runtime.approve_long_epoch(supervisor, 2).await.is_err());
            assert!(Vault::open(&core_dir).is_err());
            assert!(installation::prepare(&root).is_err());
            assert!(matches!(runtime.registry.call("cloud", Operation::List { path:"/fixture".into() }).await.unwrap().1,
                Reply::Listed { .. }));
            let ticks = runtime.long_snapshot().await.unwrap().ticks;
            // Keep the real heartbeat path active almost to the hard boundary.
            // Upstream fixture delays /fixture/slow by 15s; broker request
            // timeout is 8s. Begin within 4s of the actual host deadline so
            // native expiry, not the ordinary request timeout, cancels it.
            tokio::time::sleep_until(tokio::time::Instant::from_std(hard - Duration::from_secs(4))).await;
            assert_eq!(runtime.registry.status_grant("cloud", first_token.wire()), PluginStatus::Running);
            assert_eq!(runtime.registry.sessions.lock().get("cloud").unwrap().lease.deadlines().1, Some(hard));
            let registry = runtime.registry.clone();
            let pending = tokio::spawn(async move { registry.call("cloud", Operation::List { path:"/fixture/slow".into() }).await });
            tokio::time::timeout(Duration::from_secs(3), entered.notified()).await.expect("slow upstream not entered before expiry");
            let old_job = runtime.registry.pending_job_id("cloud").expect("in-flight job missing");
            assert!(Instant::now() < hard);
            tokio::time::sleep_until(tokio::time::Instant::from_std(hard + Duration::from_millis(100))).await;
            assert_eq!(runtime.registry.status_grant("cloud", first_token.wire()), PluginStatus::Offline);
            assert!(runtime.registry.heartbeat(first_token.wire(), "cloud").is_err());
            assert!(matches!(tokio::time::timeout(Duration::from_secs(35), pending).await.unwrap().unwrap(), Err(CallError::Offline)));
            let idle = tokio::time::timeout(Duration::from_secs(40), async {
                loop {
                    let s = runtime.long_snapshot().await.unwrap();
                    if s.reaped == 1 && s.next_epoch == Some(2) { break s; }
                    assert!(!s.blocked, "supervision blocked: {s:?}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }).await.expect("native expiry cleanup or bounded backoff did not complete");
            assert!(idle.elapsed > Duration::from_secs(90) && begun.elapsed() > Duration::from_secs(90));
            assert_eq!(idle.id, supervisor);
            assert!(idle.ticks > ticks);
            assert_eq!(idle.attempts, 1);
            assert!(!runtime.long_task.lock().await.as_ref().unwrap().is_finished());
            {
                let state = runtime.state.lock().await;
                assert!(state.session.is_none());
                assert!(state.last_end.is_some_and(End::cleanup_confirmed));
                assert!(state.account_lease.is_none() && state.install_lease.is_none());
            }
            assert!(Vault::open(&core_dir).is_ok());
            assert!(installation::prepare(&root).is_ok());
            // An idle supervisor never issues a replacement by itself.
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(runtime.long_snapshot().await.unwrap().attempts, 1);
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            assert!(runtime.approve_long_epoch(supervisor, 1).await.is_err());
            println!("long_supervisor_elapsed_ms={} ticks={} attempts={} reaped={}",
                idle.elapsed.as_millis(), idle.ticks, idle.attempts, idle.reaped);
            println!("PASS: actual long supervisor exceeded 90s with expired grant reaped and no automatic issuance");

            let second = runtime.approve_long_epoch(supervisor, 2).await.unwrap();
            running(&runtime).await;
            let second_token = runtime.state.lock().await.session.as_ref().unwrap().grant.as_ref().unwrap().1.duplicate();
            assert_ne!(first, second);
            assert!(!second_token.matches(first_token.wire()));
            assert!(runtime.revoke_openlist_generation(core_dir.clone(), account, service_id, first).await.is_err());
            let http = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build().unwrap();
            let url = format!("http://127.0.0.1:{}/v1/plugins/complete", runtime.port);
            let stale = json!({"plugin_id":"cloud","id":old_job,"reply":{"kind":"listed","files":[]}});
            assert_eq!(http.post(&url).bearer_auth(first_token.wire()).json(&stale).send().await.unwrap().status(), 401);
            assert_eq!(http.post(&url).bearer_auth(second_token.wire()).json(&stale).send().await.unwrap().status(), 404);
            assert_eq!(runtime.registry.status_grant("cloud", second_token.wire()), PluginStatus::Running);
            assert!(matches!(runtime.registry.call("cloud", Operation::List { path:"/fixture".into() }).await.unwrap().1,
                Reply::Listed { .. }));
            // Matching revoke is terminal for this supervisor. A fresh epoch
            // request cannot re-arm it, and no legacy start bypass is allowed.
            runtime.revoke_openlist_generation(core_dir.clone(), account, service_id, second).await.unwrap();
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            assert!(runtime.long_snapshot().await.unwrap().blocked);
            assert!(runtime.approve_long_epoch(supervisor, 3).await.is_err());
            assert!(runtime.start_installed(root.clone(), core_dir.clone(), account, service_id).await.is_err());
            assert!(runtime.open_long_supervision(root.clone(), core_dir.clone(), account, service_id).await.is_err());
            assert!(Vault::open(&core_dir).is_ok());
            assert!(installation::prepare(&root).is_ok());
            assert!(!core.cloud_production_readiness().await.runtime_ready());
            core.shutdown_for_restart().await;
            assert!(runtime.long_task.lock().await.is_none());
            assert!(runtime.state.lock().await.last_end.is_some_and(End::cleanup_confirmed));
            assert_eq!(runtime.registry.status("cloud"), PluginStatus::Offline);
            println!("PASS: fresh approved generation, late IPC refusal and terminal revoke");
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
            actual_long_supervision(root.clone(), d.path().join("long-core"), account, service_id,
                &endpoint, port, entered.clone()).await;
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
