//! Device identity: MAC address bits, keyed hashes of identifying values, and the registry of
//! devices and interfaces with its files.
//!
//! There are no collectors, no scoring and no page yet: later rows tick the registry and show it.
#![cfg_attr(not(test), allow(dead_code))]

pub mod keyed;
pub mod mac;
pub mod registry;
pub mod store;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use registry::Registry;
use store::{Cleared, LoadOutcome, SaveThrottle};

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The registry in memory with its directory, shared by the console and (later) the collectors.
#[derive(Clone)]
pub struct IdentityState(Arc<Inner>);

struct Inner {
    dir: PathBuf,
    registry: Mutex<Registry>,
    throttle: Mutex<SaveThrottle>,
    outcome: LoadOutcome,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl IdentityState {
    pub fn new(dir: PathBuf, registry: Registry, outcome: LoadOutcome) -> IdentityState {
        IdentityState(Arc::new(Inner {
            dir,
            registry: Mutex::new(registry),
            throttle: Mutex::new(SaveThrottle::default()),
            outcome,
        }))
    }

    /// Start-up: loads the registry from `dir`; on a first start seeds it from the current
    /// leases and neighbour table and saves once; applies retention. Never fails: what cannot
    /// be read is logged (fixed text, no addresses) and the registry starts empty.
    pub fn open(
        dir: PathBuf,
        leases_file: &Path,
        keep_days: u32,
        history_days: u32,
        now: u64,
    ) -> IdentityState {
        let key = match store::load_or_create_key(&dir) {
            Ok(k) => Some(k),
            Err(e) => {
                eprintln!("{e}");
                None
            }
        };
        let (loaded, outcome) = store::load(&dir);
        let fresh = outcome == LoadOutcome::Fresh;
        let mut reg = match loaded {
            Some(r) => r,
            None if fresh => {
                let leases = crate::devices::read_small(leases_file)
                    .map(|t| crate::devices::parse_leases_keyed(&t, key.as_ref()))
                    .unwrap_or_default();
                let arp = crate::devices::read_arp()
                    .map(|t| crate::devices::parse_arp(&t))
                    .unwrap_or_default();
                Registry::seed(&leases, &arp, now)
            }
            None => Registry::new(),
        };
        reg.retain(now, keep_days, history_days);
        let state = IdentityState::new(dir, reg, outcome);
        if fresh {
            if let Err(e) = state.save_if_due(now) {
                eprintln!("{e}");
            }
        }
        let (devices, interfaces) = state.with_registry(|r| (r.devices.len(), r.interfaces.len()));
        eprintln!(
            "pfarm: identity registry {}; {devices} devices, {interfaces} interfaces",
            outcome.as_str()
        );
        state
    }

    pub fn outcome(&self) -> LoadOutcome {
        self.0.outcome
    }

    pub fn dir(&self) -> &Path {
        &self.0.dir
    }

    pub fn with_registry<R>(&self, f: impl FnOnce(&mut Registry) -> R) -> R {
        f(&mut lock(&self.0.registry))
    }

    /// Writes the registry when a write is due (at most once a minute); a failed write is
    /// returned and tried again at the next call.
    pub fn save_if_due(&self, now: u64) -> Result<bool, String> {
        let reg = lock(&self.0.registry);
        lock(&self.0.throttle).save_if_due(&self.0.dir, &reg, now)
    }

    /// Reset data: deletes the identity files (not the key) and empties the registry in memory.
    pub fn reset(&self) -> Cleared {
        let mut reg = lock(&self.0.registry);
        let cleared = store::clear(&self.0.dir);
        *reg = Registry::new();
        *lock(&self.0.throttle) = SaveThrottle::default();
        cleared
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_start_seeds_from_the_leases_and_saves_once_then_loads() {
        let t = tempfile::tempdir().unwrap();
        let leases = t.path().join("dhcp.leases");
        std::fs::write(
            &leases,
            "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a *\n\
             4102444800 00:00:5e:00:53:02 192.0.2.11 host-b *\n",
        )
        .unwrap();
        let dir = t.path().join("state/identity");
        let s = IdentityState::open(dir.clone(), &leases, 90, 30, 5000);
        assert_eq!(s.outcome(), LoadOutcome::Fresh);
        assert_eq!(s.dir(), dir.as_path());
        // At least the two leased devices (a neighbour table of the machine may add more).
        let n = s.with_registry(|r| r.devices.len());
        assert!(n >= 2);
        assert!(dir.join(store::REGISTRY).exists());
        assert!(dir.join(store::KEY).exists());
        // The second start loads and does not seed again.
        std::fs::write(&leases, "").unwrap();
        let s2 = IdentityState::open(dir.clone(), &leases, 90, 30, 5001);
        assert_eq!(s2.outcome(), LoadOutcome::Loaded);
        assert_eq!(s2.with_registry(|r| r.devices.len()), n);
    }

    #[test]
    fn reset_empties_memory_and_files_and_keeps_the_key() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("identity");
        let leases = t.path().join("none");
        let s = IdentityState::open(dir.clone(), &leases, 90, 30, 5000);
        s.with_registry(|r| {
            r.observe(mac::Mac([0, 0, 0x5e, 0, 0x53, 7]), None, 5000);
        });
        assert_eq!(s.save_if_due(5100), Ok(true));
        assert_eq!(s.save_if_due(5101), Ok(false));
        let c = s.reset();
        assert!(c.files >= 1 && c.failed == 0);
        assert_eq!(s.with_registry(|r| r.devices.len()), 0);
        assert!(!dir.join(store::REGISTRY).exists());
        assert!(dir.join(store::KEY).exists());
        assert_eq!(s.save_if_due(5102), Ok(true), "the throttle starts over");
    }

    #[test]
    fn retention_applies_at_start() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("identity");
        let leases = t.path().join("none");
        let s = IdentityState::open(dir.clone(), &leases, 90, 30, 5000);
        s.with_registry(|r| {
            r.observe(mac::Mac([0, 0, 0x5e, 0, 0x53, 7]), None, 5000);
        });
        s.save_if_due(5100).unwrap();
        let later = 5000 + 100 * 86_400;
        let s2 = IdentityState::open(dir, &leases, 90, 30, later);
        assert_eq!(s2.with_registry(|r| r.devices.len()), 0);
    }
}
