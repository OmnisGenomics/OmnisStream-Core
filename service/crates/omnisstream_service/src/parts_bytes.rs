use crate::lifecycle::Lifecycle;

pub(crate) struct PartsBytesReservation<'a> {
    lifecycle: &'a Lifecycle,
    reserved: u64,
}

impl<'a> PartsBytesReservation<'a> {
    pub(crate) fn new(lifecycle: &'a Lifecycle) -> Self {
        Self {
            lifecycle,
            reserved: 0,
        }
    }

    pub(crate) fn reserve(&mut self, delta: u64, hard_limit: Option<u64>) -> bool {
        if delta == 0 {
            return true;
        }
        if self.lifecycle.try_reserve_parts_bytes(delta, hard_limit) {
            self.reserved = self.reserved.saturating_add(delta);
            true
        } else {
            false
        }
    }

    pub(crate) fn reserved(&self) -> u64 {
        self.reserved
    }

    pub(crate) fn commit_to_current(&mut self) -> u64 {
        let delta = self.reserved;
        self.reserved = 0;
        self.lifecycle.commit_reserved_to_current(delta)
    }
}

impl Drop for PartsBytesReservation<'_> {
    fn drop(&mut self) {
        self.lifecycle.release_reserved_parts_bytes(self.reserved);
    }
}
