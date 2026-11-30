//! Policy for one internal supervisor lifetime, not a lease extension.
//! A host approval is consumed once; the actor never generates approvals.
use super::runtime::End;
use std::time::{Duration, Instant};

pub(super) const MAX_EPOCHS: u32 = 3;
const MAX_FAILURES: u32 = 2; // first failure permits one freshly approved recovery
const BACKOFF: Duration = Duration::from_secs(2);
const HORIZON: Duration = Duration::from_secs(600);

pub(super) struct Budget {
    begun: Instant,
    not_before: Instant,
    pub(super) attempts: u32,
    pub(super) failures: u32,
    pub(super) reaped: u32,
    pub(super) pending: bool,
    pub(super) blocked: bool,
}

impl Budget {
    pub(super) fn new(now: Instant) -> Self {
        Self { begun: now, not_before: now, attempts: 0, failures: 0,
            reaped: 0, pending: false, blocked: false }
    }
    pub(super) fn elapsed(&self, now: Instant) -> Duration { now.saturating_duration_since(self.begun) }
    pub(super) fn expired(&self, now: Instant) -> bool { self.elapsed(now) >= HORIZON }
    pub(super) fn block(&mut self) { self.blocked = true; }
    // The expected ordinal is an anti-replay admission fence, not a bearer
    // or a permission to issue a grant from an untrusted caller.
    pub(super) fn next(&self, now: Instant) -> Option<u32> {
        (!self.blocked && !self.pending && !self.expired(now) &&
            self.attempts < MAX_EPOCHS && now >= self.not_before).then_some(self.attempts + 1)
    }
    pub(super) fn admit(&mut self, ordinal: u32, now: Instant) -> bool {
        if self.next(now) != Some(ordinal) { return false; }
        self.attempts += 1;
        self.pending = true;
        true
    }
    pub(super) fn can_spawn(&self, now: Instant) -> bool {
        self.pending && !self.blocked && !self.expired(now)
    }
    pub(super) fn launched(&mut self) { self.pending = false; }
    fn failure(&mut self, now: Instant) {
        self.failures += 1;
        self.not_before = now + BACKOFF;
        if self.failures >= MAX_FAILURES { self.block(); }
    }
    // Only called when admission is no longer held and no session exists.
    // A cancelled/failed preparation consumes the attempt; it is not retried.
    pub(super) fn abandon_pending(&mut self, now: Instant) {
        if self.pending {
            self.pending = false; self.failure(now);
            if self.attempts >= MAX_EPOCHS { self.block(); }
        }
    }
    pub(super) fn retired(&mut self, end: End, observed_running: bool, now: Instant) {
        self.pending = false;
        self.not_before = now + BACKOFF;
        if !end.cleanup_confirmed() { self.block(); return; }
        self.reaped += 1;
        // Even a clean native shutdown is a failed start if registration
        // was never observed. A terminal explicit stop is never rearmed.
        if !observed_running || !matches!(end, End::Reaped { requested: true, broker_code: 0, forced: false }) {
            self.failure(now);
        }
        if self.attempts >= MAX_EPOCHS { self.block(); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const CLEAN: End = End::Reaped { requested: true, broker_code: 0, forced: false };
    const FAILED: End = End::Reaped { requested: false, broker_code: 1, forced: false };

    #[test]
    fn fresh_approval_budget_backoff_and_horizon() {
        let t = Instant::now();
        let mut b = Budget::new(t);
        assert!(!b.admit(2, t));
        assert!(b.admit(1, t));
        assert!(!b.admit(1, t));
        assert!(b.can_spawn(t));
        b.launched();
        b.retired(CLEAN, true, t);
        assert_eq!(b.next(t + BACKOFF - Duration::from_millis(1)), None);
        assert!(!b.admit(1, t + BACKOFF));
        assert!(b.admit(2, t + BACKOFF));
        b.launched(); b.retired(CLEAN, true, t + BACKOFF);
        assert!(b.admit(3, t + 2 * BACKOFF));
        b.launched(); b.retired(CLEAN, true, t + 2 * BACKOFF);
        assert_eq!(b.reaped, MAX_EPOCHS);
        assert_eq!(b.next(t + 3 * BACKOFF), None);
        let mut c = Budget::new(t);
        assert!(c.admit(1, t));
        assert!(!c.can_spawn(t + HORIZON));
        assert!(!c.admit(2, t + HORIZON));
    }

    #[test]
    fn failed_preparation_and_native_uncertainty_fail_closed() {
        let t = Instant::now();
        let mut b = Budget::new(t);
        assert!(b.admit(1, t));
        b.abandon_pending(t); b.abandon_pending(t);
        assert_eq!(b.failures, 1);
        assert!(b.admit(2, t + BACKOFF));
        b.launched(); b.retired(FAILED, true, t + BACKOFF);
        assert!(b.blocked);
        assert_eq!(b.next(t + 2 * BACKOFF), None);
        let mut c = Budget::new(t);
        assert!(c.admit(1, t)); c.launched();
        c.retired(End::Unconfirmed, false, t);
        assert!(c.blocked); assert_eq!(c.reaped, 0);
        let mut d = Budget::new(t);
        assert!(d.admit(1, t)); d.launched(); d.retired(CLEAN, false, t);
        assert_eq!(d.failures, 1); // no registration, despite a clean report
        d.block(); assert!(!d.admit(2, t + BACKOFF));
    }
}
