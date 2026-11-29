//! Host-only production admission and supervision status; no production start yet.
use super::{PluginStatus, runtime::End};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Unavailable, Stopped, CheckingReadiness, Starting, Running, Stopping,
    Failed, RecoveryRequired, Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalInputs { Unchecked, Verified, Rejected(LocalFailure) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalFailure {
    Installation, CredentialVault, AccountAuthorization, ServiceIdentity,
    EndpointPolicy, MountAuthority, ManifestScope, HostIntegrity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Blocker {
    StageLocked, UnsupportedPlatform, IpcUnavailable, SupervisorBusy,
    CleanupUnconfirmed, SupervisorClosed, LocalInputsUnchecked, LocalInputsRejected,
    ProductionResourcesPending, LiveServiceVerificationPending, ProductionIsolationAcceptancePending,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Readiness {
    pub(crate) phase: Phase,
    pub(crate) local_inputs: LocalInputs,
    pub(crate) blockers: Vec<Blocker>,
}

impl Readiness {
    pub(crate) fn assess(platform: bool, ipc: bool, phase: Phase, local_inputs: LocalInputs) -> Self {
        let mut blockers = vec![Blocker::StageLocked, Blocker::ProductionResourcesPending,
            Blocker::LiveServiceVerificationPending, Blocker::ProductionIsolationAcceptancePending];
        if !platform { blockers.push(Blocker::UnsupportedPlatform); }
        if !ipc { blockers.push(Blocker::IpcUnavailable); }
        match phase {
            Phase::CheckingReadiness | Phase::Starting | Phase::Running | Phase::Stopping =>
                blockers.push(Blocker::SupervisorBusy),
            Phase::RecoveryRequired => blockers.push(Blocker::CleanupUnconfirmed),
            Phase::Closed => blockers.push(Blocker::SupervisorClosed),
            _ => (),
        }
        match local_inputs {
            LocalInputs::Unchecked => blockers.push(Blocker::LocalInputsUnchecked),
            LocalInputs::Rejected(_) => blockers.push(Blocker::LocalInputsRejected),
            LocalInputs::Verified => (),
        }
        Self { phase, local_inputs, blockers }
    }

    // Even verified local inputs cannot lift the build-time production lock.
    pub(crate) const fn runtime_ready(&self) -> bool { false }

    pub(crate) fn unavailable() -> Self {
        Self::assess(cfg!(windows), false, Phase::Unavailable, LocalInputs::Unchecked)
    }

    pub(crate) fn admit_start(&self) -> Result<(), StartDenied> {
        Err(StartDenied::StageLocked)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartDenied { StageLocked }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopOutcome { Unavailable, NoSession, Reaped(End), Unconfirmed }

impl StopOutcome {
    pub(super) fn from_end(end: Option<End>) -> Self {
        match end {
            None => Self::NoSession,
            Some(End::Unconfirmed) => Self::Unconfirmed,
            Some(e @ End::Reaped { .. }) => Self::Reaped(e),
        }
    }
}

pub(super) struct Observation {
    pub(super) active: Option<Active>,
    pub(super) closing: bool,
    pub(super) checking: bool,
    pub(super) last_end: Option<End>,
}
pub(super) struct Active {
    pub(super) cancelled: bool,
    pub(super) finished: bool,
    pub(super) grant: PluginStatus,
}

// Derive transitions from the real slot, exact grant and native closure report.
// A finished task alone is not proof of cleanup.
pub(super) fn phase(observed: Observation) -> Phase {
    if let Some(active) = observed.active {
        if active.cancelled || active.finished || observed.closing || active.grant == PluginStatus::Offline {
            return Phase::Stopping;
        }
        return match active.grant {
            PluginStatus::Starting => Phase::Starting,
            PluginStatus::Running => Phase::Running,
            PluginStatus::Offline => Phase::Stopping,
        };
    }
    if observed.last_end == Some(End::Unconfirmed) { return Phase::RecoveryRequired; }
    if observed.closing { return Phase::Closed; }
    if observed.checking { return Phase::CheckingReadiness; }
    match observed.last_end {
        Some(End::Reaped { requested, broker_code, forced }) if !requested || broker_code != 0 || forced => Phase::Failed,
        _ => Phase::Stopped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_local_inputs_never_admit_production() {
        for platform in [false, true] {
            for ipc in [false, true] {
                for evidence in [LocalInputs::Unchecked, LocalInputs::Rejected(LocalFailure::Installation), LocalInputs::Verified] {
                    let r = Readiness::assess(platform, ipc, Phase::Stopped, evidence);
                    assert!(!r.runtime_ready());
                    assert_eq!(r.admit_start(), Err(StartDenied::StageLocked));
                    assert!(r.blockers.contains(&Blocker::StageLocked));
                    assert_eq!(r.blockers.contains(&Blocker::IpcUnavailable), !ipc);
                    assert_eq!(r.blockers.contains(&Blocker::UnsupportedPlatform), !platform);
                    assert_eq!(r.blockers.contains(&Blocker::LocalInputsRejected), matches!(evidence, LocalInputs::Rejected(_)));
                }
            }
        }
    }

    #[test]
    fn supervision_transitions_require_real_grant_and_cleanup() {
        let observe = |active, closing, checking, last_end| phase(Observation { active, closing, checking, last_end });
        let active = |grant, cancelled, finished| Some(Active { grant, cancelled, finished });
        assert_eq!(observe(None, false, false, None), Phase::Stopped);
        assert_eq!(observe(None, false, true, None), Phase::CheckingReadiness);
        assert_eq!(observe(active(PluginStatus::Starting, false, false), false, false, None), Phase::Starting);
        assert_eq!(observe(active(PluginStatus::Running, false, false), false, false, None), Phase::Running);
        assert_eq!(observe(active(PluginStatus::Offline, false, false), false, false, None), Phase::Stopping);
        assert_eq!(observe(active(PluginStatus::Running, true, false), false, false, None), Phase::Stopping);
        assert_eq!(observe(active(PluginStatus::Running, false, true), false, false, None), Phase::Stopping);
        assert_eq!(observe(active(PluginStatus::Running, false, false), true, false, None), Phase::Stopping);
        let normal = End::Reaped { requested:true, broker_code:0, forced:false };
        let abnormal = End::Reaped { requested:false, broker_code:1, forced:false };
        assert_eq!(observe(None, false, false, Some(normal)), Phase::Stopped);
        assert_eq!(observe(None, false, false, Some(abnormal)), Phase::Failed);
        assert_eq!(observe(None, true, false, Some(normal)), Phase::Closed);
        assert_eq!(observe(None, true, false, Some(End::Unconfirmed)), Phase::RecoveryRequired);
        assert_eq!(StopOutcome::from_end(Some(End::Unconfirmed)), StopOutcome::Unconfirmed);
        assert_eq!(StopOutcome::from_end(Some(normal)), StopOutcome::Reaped(normal));
        assert_eq!(StopOutcome::from_end(None), StopOutcome::NoSession);
    }
}
