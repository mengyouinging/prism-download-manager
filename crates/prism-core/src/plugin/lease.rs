//! Host-side grant clocks. A heartbeat may refresh liveness but never authority.
//! The legacy fixture path remains heartbeat-only; installed grants are bounded.
use std::time::{Duration, Instant};

const HEARTBEAT_WINDOW: Duration = Duration::from_secs(30);
pub(super) const MAX_SCOPED_LIFETIME: Duration = Duration::from_secs(90);

pub(super) struct SessionLease {
    deadline: Instant,
    hard_deadline: Option<Instant>,
}

impl SessionLease {
    pub(super) fn issue(now: Instant, lifetime: Option<Duration>) -> Option<Self> {
        let hard_deadline = match lifetime {
            Some(ttl) if !ttl.is_zero() && ttl <= MAX_SCOPED_LIFETIME => Some(now.checked_add(ttl)?),
            Some(_) => return None,
            None => None,
        };
        let soft = now.checked_add(HEARTBEAT_WINDOW)?;
        Some(Self { deadline: hard_deadline.map_or(soft, |hard| hard.min(soft)), hard_deadline })
    }

    pub(super) fn is_bounded(&self) -> bool { self.hard_deadline.is_some() }

    pub(super) fn live_at(&self, now: Instant) -> bool {
        now < self.deadline && self.hard_deadline.is_none_or(|hard| now < hard)
    }

    // No resurrection at the exact boundary; never mutate the hard deadline.
    pub(super) fn refresh(&mut self, now: Instant) -> bool {
        if !self.live_at(now) { return false; }
        let Some(soft) = now.checked_add(HEARTBEAT_WINDOW) else { return false; };
        self.deadline = self.hard_deadline.map_or(soft, |hard| hard.min(soft));
        true
    }

    #[cfg(test)]
    pub(super) fn deadlines(&self) -> (Instant, Option<Instant>) {
        (self.deadline, self.hard_deadline)
    }

    #[cfg(test)]
    pub(super) fn expire_for_test(&mut self, now: Instant) { self.deadline = now; }

    #[cfg(test)]
    pub(super) fn expire_absolute_for_test(&mut self, now: Instant) {
        assert!(self.is_bounded());
        self.deadline = now;
        self.hard_deadline = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_and_liveness_clocks_are_independent() {
        let t = Instant::now();
        let mut lease = SessionLease::issue(t, Some(Duration::from_secs(90))).unwrap();
        let hard = t + Duration::from_secs(90);
        for seconds in [20, 40, 60, 80, 89] {
            assert!(lease.refresh(t + Duration::from_secs(seconds)));
            assert_eq!(lease.deadlines().1, Some(hard));
        }
        assert_eq!(lease.deadlines().0, hard);
        assert!(!lease.live_at(hard));
        assert!(!lease.refresh(hard));
        assert!(!lease.refresh(hard + Duration::from_secs(1)));
        // New issuance is a distinct grant, never a mutation of the old grant.
        let next = SessionLease::issue(hard, Some(Duration::from_secs(90))).unwrap();
        assert!(next.live_at(hard + Duration::from_secs(1)));
        assert!(!lease.live_at(hard + Duration::from_secs(1)));
    }

    #[test]
    fn missed_heartbeat_and_invalid_lifetimes_fail_closed() {
        let t = Instant::now();
        let mut lease = SessionLease::issue(t, Some(MAX_SCOPED_LIFETIME)).unwrap();
        assert!(!lease.refresh(t + HEARTBEAT_WINDOW));
        assert!(SessionLease::issue(t, Some(Duration::ZERO)).is_none());
        assert!(SessionLease::issue(t, Some(MAX_SCOPED_LIFETIME + Duration::from_nanos(1))).is_none());
        let mut fixture = SessionLease::issue(t, None).unwrap();
        assert!(!fixture.is_bounded());
        assert!(fixture.refresh(t + Duration::from_secs(20)));
        assert!(fixture.live_at(t + Duration::from_secs(49)));
        assert!(!fixture.live_at(t + Duration::from_secs(50)));
    }
}
