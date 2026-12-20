//! Per-device connection cap: one stolen or buggy device cannot hold every slot.
//!
//! Counted by certificate fingerprint once the handshake has identified the device.
//! A slot is an RAII guard, so it is released however the connection task ends,
//! panics included.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

#[derive(Default)]
pub(crate) struct DeviceSlots {
    counts: Mutex<HashMap<String, usize>>,
}

/// One live connection of one device; frees its place on drop.
pub(crate) struct DeviceSlot {
    slots: Arc<DeviceSlots>,
    fingerprint: String,
}

impl DeviceSlots {
    /// Take a slot for `fingerprint`, or `None` when it already holds `max`.
    pub(crate) fn admit(self: &Arc<Self>, fingerprint: &str, max: usize) -> Option<DeviceSlot> {
        let mut counts = self.lock();
        let held = counts.entry(fingerprint.to_owned()).or_insert(0);
        if *held >= max {
            return None;
        }
        *held += 1;
        Some(DeviceSlot {
            slots: Arc::clone(self),
            fingerprint: fingerprint.to_owned(),
        })
    }

    /// A poisoned lock still holds a consistent map (every update is a single step).
    fn lock(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    fn tracked_devices(&self) -> usize {
        self.lock().len()
    }
}

impl Drop for DeviceSlot {
    fn drop(&mut self) {
        let mut counts = self.slots.lock();
        if let Some(held) = counts.get_mut(&self.fingerprint) {
            *held -= 1;
            if *held == 0 {
                counts.remove(&self.fingerprint);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_cannot_exceed_its_cap_while_another_device_still_fits() {
        let slots = Arc::new(DeviceSlots::default());
        let a1 = slots.admit("aa", 2).expect("first");
        let _a2 = slots.admit("aa", 2).expect("second");
        assert!(slots.admit("aa", 2).is_none(), "third must be refused");
        assert!(
            slots.admit("bb", 2).is_some(),
            "another device is unaffected"
        );
        drop(a1);
        assert!(slots.admit("aa", 2).is_some(), "a freed slot is reusable");
    }

    #[test]
    fn released_slots_leave_no_trace() {
        let slots = Arc::new(DeviceSlots::default());
        drop(slots.admit("aa", 1).unwrap());
        assert_eq!(slots.tracked_devices(), 0);
    }

    #[tokio::test]
    async fn a_panicking_connection_releases_its_slot() {
        let slots = Arc::new(DeviceSlots::default());
        let held = slots.admit("aa", 1).unwrap();
        let task = tokio::spawn(async move {
            let _held = held;
            panic!("connection task blew up");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert!(slots.admit("aa", 1).is_some());
    }

    #[test]
    fn a_poisoned_lock_does_not_disable_the_cap() {
        let slots = Arc::new(DeviceSlots::default());
        let poisoner = slots.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.counts.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        let slot = slots.admit("aa", 1).expect("still admits");
        assert!(slots.admit("aa", 1).is_none(), "and still caps");
        drop(slot);
        assert!(slots.admit("aa", 1).is_some());
    }
}
