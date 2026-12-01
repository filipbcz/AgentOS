//! CPU virtual access to owned conventional RAM, not MMIO or user VAs.
//! Four-level layout: low RAM stays identity mapped; upper slots 320..511
//! are the direct window for physical 4 GiB..96 TiB. Remaining representable
//! physical RAM above that window keeps its lower-half identity mapping.
//! Slot 1 is always private user VA, slot 256 guarded stacks, slots
//! 288..319 PCI device windows. CR3/PTE/DMA always contain physical values.
#![allow(non_snake_case)]
use core::sync::atomic::{AtomicBool, Ordering};

pub const HIGH_START: usize = 1 << 32;
pub const HIGH_END: usize = 96usize << 40;
pub const HIGH_BASE: usize = 0xffff_a000_0000_0000;
pub const USER_START: usize = 1 << 39;
pub const USER_STOP: usize = 2 << 39;
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn mappedAddress(aPhysical: usize) -> usize {
    if (HIGH_START..HIGH_END).contains(&aPhysical) { HIGH_BASE + aPhysical }
    else { aPhysical }
}

/// Used only for allocator-owned physical RAM. During firmware handoff its
/// original identity mapping remains live; after CR3 switch all CPU accesses
/// use the permanent supervisor mapping. Publish before any AP starts.
#[inline]
pub fn ramAddress(aPhysical: usize) -> usize {
    if ACTIVE.load(Ordering::Acquire) { mappedAddress(aPhysical) } else { aPhysical }
}

/// Inverse for an owned RAM pointer (never a kernel stack or MMIO pointer).
#[inline]
pub fn physicalAddress(aVirtual: usize) -> usize {
    if ACTIVE.load(Ordering::Acquire) && aVirtual >= HIGH_BASE + HIGH_START {
        aVirtual - HIGH_BASE
    } else { aVirtual }
}

pub(super) fn activate() {
    assert!(!ACTIVE.swap(true, Ordering::Release), "RAM mapping already active");
}

/// Last exclusive physical byte in a CPU-contiguous mapping segment.
pub fn spanEnd(aPhysical: usize) -> usize {
    if aPhysical < HIGH_START { HIGH_START }
    else if aPhysical < HIGH_END { HIGH_END }
    else { usize::MAX }
}

pub fn identityAllowed(aStart: usize, aEnd: usize) -> bool {
    aEnd <= USER_START || aStart >= USER_STOP
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn highRamWindowAvoidsEveryReservedSlotAndPreservesOffsets() {
        for p in [HIGH_START, HIGH_START+4095, USER_START-4096, USER_START,
                  USER_STOP-4096, USER_STOP, HIGH_END-4096, HIGH_END-1] {
            let v=mappedAddress(p);
            assert_eq!(v-HIGH_BASE,p);
            assert!(((v>>39)&511)>=320);
        }
        assert_eq!(mappedAddress(HIGH_START-1),HIGH_START-1);
        assert_eq!(mappedAddress(HIGH_END),HIGH_END);
        assert_eq!(spanEnd(HIGH_START-1),HIGH_START);
        assert_eq!(spanEnd(USER_START),HIGH_END);
        assert!(!identityAllowed(USER_START-4096,USER_START+4096));
        assert!(!identityAllowed(USER_START,USER_STOP));
        assert!(identityAllowed(4096,USER_START));
        assert!(identityAllowed(USER_STOP,1<<47));
    }
}
