//! In-memory sessions and the global login throttle. Time always comes from a [`Clock`] so tests
//! can move it without sleeping.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use aws_lc_rs::rand;
use burrow_server::BoxError;

use crate::credentials::to_hex;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub const ABSOLUTE_TIMEOUT: Duration = Duration::from_secs(8 * 60 * 60);
const MAX_FAILURES: u32 = 5;
/// Consecutive wrong re-authentications that end a session.
pub const MAX_REAUTH_FAILURES: u32 = 3;
const LOCK_TIME: Duration = Duration::from_secs(5 * 60);
const FAILURE_DELAY: Duration = Duration::from_secs(1);
/// 1 s, 2 s, 4 s, 8 s: the delay stops doubling after three doublings.
const MAX_DELAY_DOUBLINGS: u32 = 3;

/// Source of the current time.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A clock that only moves when told to; for tests (unit and integration).
pub struct ManualClock {
    start: Instant,
    offset: Mutex<Duration>,
}

impl ManualClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        }
    }

    pub fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.start + *self.offset.lock().unwrap()
    }
}

/// What a handler learns about the caller: the session id and its CSRF token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub csrf: String,
}

struct Entry {
    csrf: String,
    created: Instant,
    last_seen: Instant,
    reauth_failures: u32,
}

#[derive(Default)]
pub struct Sessions {
    entries: Mutex<HashMap<String, Entry>>,
}

fn random_token() -> Result<String, BoxError> {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes).map_err(|_| "the system random generator failed")?;
    Ok(to_hex(&bytes))
}

impl Sessions {
    /// A new session: 256-bit id and 256-bit CSRF token, both as 64 hex characters.
    pub fn create(&self, now: Instant) -> Result<Session, BoxError> {
        let session = Session {
            id: random_token()?,
            csrf: random_token()?,
        };
        let mut entries = self.entries.lock().unwrap();
        entries.retain(|_, entry| !expired(entry, now));
        entries.insert(
            session.id.clone(),
            Entry {
                csrf: session.csrf.clone(),
                created: now,
                last_seen: now,
                reauth_failures: 0,
            },
        );
        Ok(session)
    }

    /// The live session for this id; an expired one is removed and not returned.
    pub fn get(&self, id: &str, now: Instant) -> Option<Session> {
        let mut entries = self.entries.lock().unwrap();
        let entry = entries.get(id)?;
        if expired(entry, now) {
            entries.remove(id);
            return None;
        }
        Some(Session {
            id: id.to_owned(),
            csrf: entry.csrf.clone(),
        })
    }

    /// Restart the idle timer (the absolute limit does not move).
    pub fn touch(&self, id: &str, now: Instant) {
        if let Some(entry) = self.entries.lock().unwrap().get_mut(id) {
            entry.last_seen = now;
        }
    }

    /// Register a re-authentication attempt before the password is checked, so parallel requests
    /// of one session cannot all slip in before the first failure is recorded. Returns the
    /// consecutive attempts of this session since the last success, or `None` when it is gone.
    pub fn reauth_attempt(&self, id: &str) -> Option<u32> {
        let mut entries = self.entries.lock().unwrap();
        let entry = entries.get_mut(id)?;
        entry.reauth_failures += 1;
        Some(entry.reauth_failures)
    }

    pub fn reauth_ok(&self, id: &str) {
        if let Some(entry) = self.entries.lock().unwrap().get_mut(id) {
            entry.reauth_failures = 0;
        }
    }

    pub fn remove(&self, id: &str) {
        self.entries.lock().unwrap().remove(id);
    }

    /// Drop every session (after a password change).
    pub fn clear(&self) {
        self.entries.lock().unwrap().clear();
    }
}

fn expired(entry: &Entry, now: Instant) -> bool {
    now.saturating_duration_since(entry.last_seen) >= IDLE_TIMEOUT
        || now.saturating_duration_since(entry.created) >= ABSOLUTE_TIMEOUT
}

/// Logins are locked for the whole tool (there is one account). Re-authentication of a logged-in
/// admin does not use this: it has its own per-session counter, so a host failing logins on the
/// local network cannot lock the admin out.
#[derive(Debug, PartialEq, Eq)]
pub struct Locked;

pub struct Throttle {
    attempts: u32,
    failures: u32,
    locked_until: Option<Instant>,
    /// Pause after the first failed login (doubled for each further one, up to eight times this);
    /// tests set it to zero.
    pub delay: Duration,
}

impl Default for Throttle {
    fn default() -> Self {
        Self {
            attempts: 0,
            failures: 0,
            locked_until: None,
            delay: FAILURE_DELAY,
        }
    }
}

impl Throttle {
    /// Register a login attempt before the password is checked, so parallel requests cannot all
    /// slip in before the first failure is recorded. `success` gives the attempts back.
    pub fn check(&mut self, now: Instant) -> Result<(), Locked> {
        if let Some(until) = self.locked_until {
            if now < until {
                return Err(Locked);
            }
            self.locked_until = None;
            self.attempts = 0;
            self.failures = 0;
        }
        if self.attempts >= MAX_FAILURES {
            self.locked_until = Some(now + LOCK_TIME);
            return Err(Locked);
        }
        self.attempts += 1;
        Ok(())
    }

    /// Record a wrong password; returns how long to pause before answering: `delay`, then twice
    /// that, and so on up to `8 * delay`.
    pub fn failure(&mut self, now: Instant) -> Duration {
        if self.attempts >= MAX_FAILURES && self.locked_until.is_none() {
            self.locked_until = Some(now + LOCK_TIME);
        }
        self.failures += 1;
        self.delay * (1 << (self.failures - 1).min(MAX_DELAY_DOUBLINGS))
    }

    pub fn success(&mut self) {
        self.attempts = 0;
        self.failures = 0;
        self.locked_until = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_are_64_hex_and_distinct() {
        let sessions = Sessions::default();
        let now = Instant::now();
        let a = sessions.create(now).unwrap();
        let b = sessions.create(now).unwrap();
        for token in [&a.id, &a.csrf, &b.id] {
            assert_eq!(token.len(), 64);
            assert!(token.bytes().all(|c| c.is_ascii_hexdigit()));
        }
        assert_ne!(a.id, b.id);
        assert_ne!(a.id, a.csrf);
        assert_eq!(sessions.get(&a.id, now), Some(a));
        assert_eq!(sessions.get("nope", now), None);
    }

    #[test]
    fn idle_and_absolute_expiry() {
        let clock = ManualClock::new();
        let sessions = Sessions::default();
        let s = sessions.create(clock.now()).unwrap();

        clock.advance(Duration::from_secs(14 * 60));
        assert!(sessions.get(&s.id, clock.now()).is_some());
        sessions.touch(&s.id, clock.now());
        clock.advance(Duration::from_secs(14 * 60));
        assert!(
            sessions.get(&s.id, clock.now()).is_some(),
            "touch resets idle"
        );
        clock.advance(Duration::from_secs(60));
        assert!(
            sessions.get(&s.id, clock.now()).is_none(),
            "15 minutes idle"
        );

        let s = sessions.create(clock.now()).unwrap();
        for _ in 0..17 {
            clock.advance(Duration::from_secs(30 * 60));
            if sessions.get(&s.id, clock.now()).is_none() {
                break;
            }
            sessions.touch(&s.id, clock.now());
        }
        assert!(
            sessions.get(&s.id, clock.now()).is_none(),
            "8 hours absolute"
        );
    }

    #[test]
    fn remove_clear_and_purge() {
        let clock = ManualClock::new();
        let sessions = Sessions::default();
        let a = sessions.create(clock.now()).unwrap();
        let b = sessions.create(clock.now()).unwrap();
        sessions.remove(&a.id);
        assert!(sessions.get(&a.id, clock.now()).is_none());
        sessions.clear();
        assert!(sessions.get(&b.id, clock.now()).is_none());

        sessions.create(clock.now()).unwrap();
        clock.advance(IDLE_TIMEOUT);
        sessions.create(clock.now()).unwrap();
        assert_eq!(sessions.entries.lock().unwrap().len(), 1);
    }

    #[test]
    fn throttle_locks_after_five_failures_for_five_minutes() {
        let clock = ManualClock::new();
        let mut throttle = Throttle::default();
        assert_eq!(throttle.delay, Duration::from_secs(1));
        for _ in 0..5 {
            throttle.check(clock.now()).unwrap();
            throttle.failure(clock.now());
        }
        assert_eq!(throttle.check(clock.now()), Err(Locked));
        clock.advance(Duration::from_secs(4 * 60 + 59));
        assert_eq!(throttle.check(clock.now()), Err(Locked));
        clock.advance(Duration::from_secs(1));
        throttle.check(clock.now()).unwrap();
    }

    #[test]
    fn success_resets_and_parallel_attempts_are_counted_up_front() {
        let now = Instant::now();
        let mut throttle = Throttle::default();
        for _ in 0..4 {
            throttle.check(now).unwrap();
            throttle.failure(now);
        }
        throttle.check(now).unwrap();
        throttle.success();
        for _ in 0..5 {
            throttle.check(now).unwrap();
        }
        // Five attempts are in flight and none has answered yet: the sixth is refused.
        assert_eq!(throttle.check(now), Err(Locked));
    }

    #[test]
    fn the_delay_doubles_to_eight_seconds_and_success_resets_it() {
        let now = Instant::now();
        let mut throttle = Throttle::default();
        let mut delays = Vec::new();
        for _ in 0..5 {
            throttle.check(now).unwrap();
            delays.push(throttle.failure(now).as_secs());
        }
        assert_eq!(delays, [1, 2, 4, 8, 8]);
        throttle.success();
        throttle.check(now).unwrap();
        assert_eq!(throttle.failure(now), Duration::from_secs(1));

        // The zero-delay test knob stays zero whatever the failure count.
        throttle.success();
        throttle.delay = Duration::ZERO;
        for _ in 0..5 {
            throttle.check(now).unwrap();
            assert_eq!(throttle.failure(now), Duration::ZERO);
        }
    }

    #[test]
    fn reauth_attempts_are_counted_per_session_and_reset_by_success() {
        let sessions = Sessions::default();
        let now = Instant::now();
        let (a, b) = (sessions.create(now).unwrap(), sessions.create(now).unwrap());
        assert_eq!(sessions.reauth_attempt(&a.id), Some(1));
        assert_eq!(sessions.reauth_attempt(&a.id), Some(2));
        assert_eq!(sessions.reauth_attempt(&b.id), Some(1));
        sessions.reauth_ok(&a.id);
        assert_eq!(sessions.reauth_attempt(&a.id), Some(1));
        assert_eq!(sessions.reauth_attempt("nope"), None);
    }

    #[test]
    fn the_system_clock_moves_forward() {
        let clock = SystemClock;
        assert!(clock.now() <= clock.now());
    }
}
