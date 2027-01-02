use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Shared ownership keeps an in-flight transfer charged after it leaves the map.
pub(super) struct ByteBudget {
    limit: usize,
    used: AtomicUsize,
}

impl ByteBudget {
    pub(super) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
        })
    }

    /// An empty reservation for a result whose size is not known yet, refused when the
    /// budget is used up. [`ByteReservation::charge`] adds the size later.
    pub(super) fn open(self: &Arc<Self>) -> Option<ByteReservation> {
        (self.used.load(Ordering::Relaxed) < self.limit).then(|| ByteReservation {
            budget: Arc::clone(self),
            bytes: 0,
        })
    }

    pub(super) fn reserve(self: &Arc<Self>, bytes: usize) -> Option<ByteReservation> {
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|total| *total <= self.limit)
            })
            .ok()?;
        Some(ByteReservation {
            budget: Arc::clone(self),
            bytes,
        })
    }
}

pub(super) struct ByteReservation {
    budget: Arc<ByteBudget>,
    pub(super) bytes: usize,
}

impl ByteReservation {
    /// Charge `bytes` more, even past the limit: the result already exists and may be
    /// the only copy.
    pub(super) fn charge(&mut self, bytes: usize) {
        self.budget.used.fetch_add(bytes, Ordering::Relaxed);
        self.bytes += bytes;
    }

    /// Charge up to `bytes` in total, or change nothing when the budget is used up.
    pub(super) fn grow(&mut self, bytes: usize) -> bool {
        let Some(mut extra) = self.budget.reserve(bytes.saturating_sub(self.bytes)) else {
            return false;
        };
        self.bytes += std::mem::take(&mut extra.bytes);
        true
    }
}

impl Drop for ByteReservation {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::ByteBudget;
    use std::sync::{Arc, Barrier};

    #[test]
    fn a_result_is_charged_past_the_limit_and_released_when_dropped() {
        let budget = ByteBudget::new(10);
        let mut result = budget.open().unwrap();
        result.charge(12);
        assert!(budget.open().is_none());
        assert!(budget.reserve(0).is_none());
        drop(result);
        let first = budget.reserve(8).unwrap();
        assert!(budget.reserve(3).is_none());
        drop(first);
        assert!(budget.reserve(10).is_some());
    }

    #[test]
    fn concurrent_admission_cannot_overcommit() {
        let budget = ByteBudget::new(7);
        let barrier = Arc::new(Barrier::new(16));
        let attempts: Vec<_> = (0..16)
            .map(|_| {
                let budget = Arc::clone(&budget);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let reservation = budget.reserve(1);
                    barrier.wait();
                    reservation
                })
            })
            .collect();
        let reservations: Vec<_> = attempts
            .into_iter()
            .filter_map(|attempt| attempt.join().unwrap())
            .collect();
        assert_eq!(reservations.len(), 7);
        assert!(budget.reserve(1).is_none());
        drop(reservations);
        assert!(budget.reserve(7).is_some());
    }

    #[test]
    fn addition_overflow_is_refused_without_losing_the_reservation() {
        let budget = ByteBudget::new(usize::MAX);
        let reservation = budget.reserve(usize::MAX).unwrap();
        assert!(budget.reserve(1).is_none());
        drop(reservation);
        assert!(budget.reserve(usize::MAX).is_some());
    }
}
