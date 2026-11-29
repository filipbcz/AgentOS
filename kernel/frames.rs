//! Conventional RAM is initialized on the BSP, then shared by all CPUs.
use core::{arch::{asm, x86_64::__cpuid}, cell::UnsafeCell, hint::spin_loop, mem::size_of, ptr, slice,
           sync::atomic::{AtomicBool, Ordering}};

const PAGE: usize = 4096;
// The existing four-level, lower-canonical-half identity mapping limit.
// Check admitted RAM against it before writing allocator metadata, not
// only when paging::install later builds the replacement page tables.
pub(super) const IDENTITY_LIMIT: usize = 1 << 47;
const WORD_BITS: usize = usize::BITS as usize;

// Ownership of an allocated frame can be moved, but not copied.
pub struct Frame(usize);

impl Frame {
    // Reclaim a frame whose ownership was transferred into a private PTE.
    pub unsafe fn from_owned_address(address: usize) -> Self { Self(address) }
    pub fn address(&self) -> usize { self.0 }
    // Transfer permanent ownership to a boot-CPU table or emergency stack.
    pub fn into_address(self) -> usize { self.0 }
}

/// Exclusive ownership of one allocator reference for each page of a
/// physically contiguous interval. Dropping this token without releasing it
/// deliberately keeps the pages allocated (e.g. uncertain DMA ownership).
#[must_use]
pub struct FrameRange { first: usize, pages: usize }

impl FrameRange {
    pub fn address(&self) -> usize { self.first }
    pub fn page_count(&self) -> usize { self.pages }
    pub fn byte_len(&self) -> usize { self.pages * PAGE }
}

pub struct Frames<'a> {
    free: &'a mut [usize],
    // One reference for every allocated page, including page tables. Forked
    // user PTEs can retain a page without transferring its original owner.
    refs: &'a mut [u16],
    next_word: usize,
    available: usize,
    // Shared kernel PML4 with a permanently prepared guarded-stack subtree.
    kernel_root: usize,
}

pub struct SharedFrames {
    locked: AtomicBool,
    frames: UnsafeCell<Frames<'static>>,
}

// The bitmap and its cursor are accessed only inside with(), with local IRQs
// disabled so a timer cannot switch away from a task holding the lock.
unsafe impl Sync for SharedFrames {}

impl SharedFrames {
    pub fn new(frames: Frames<'static>) -> Self {
        Self { locked: AtomicBool::new(false), frames: UnsafeCell::new(frames) }
    }

    pub fn with<R>(&self, operation: impl FnOnce(&mut Frames<'static>) -> R) -> R {
        let flags: usize;
        unsafe { asm!("pushfq", "pop {}", "cli", out(reg) flags); }
        let result = self.with_locked(operation);
        if flags & (1 << 9) != 0 { unsafe { asm!("sti", options(nostack)); } }
        result
    }

    // Serialization is independent of the architecture's local IRQ state.
    // Kernel callers always enter through with(), which prevents preemption
    // while waiting for or holding the same allocator lock.
    #[inline]
    fn with_locked<R>(&self, operation: impl FnOnce(&mut Frames<'static>) -> R) -> R {
        while self.locked.swap(true, Ordering::Acquire) {
            while self.locked.load(Ordering::Relaxed) { spin_loop(); }
        }
        let result = operation(unsafe { &mut *self.frames.get() });
        self.locked.store(false, Ordering::Release);
        result
    }
}

fn field(desc: &[u8], offset: usize) -> usize {
    u64::from_le_bytes(desc[offset..offset + 8].try_into().unwrap()) as usize
}

// UEFI 2.11 section 7.2.3, descriptor version 1 on x64. Decode the
// physical geometry independently of the type and allocation policy.
// A half-open interval in page numbers also represents the final legal
// UINT64 page without overflowing an exclusive byte address.
fn physical_pages(desc: &[u8]) -> Option<(usize, usize)> {
    if desc.len() < 40 { return None; }
    let start = field(desc, 8);
    let count = field(desc, 24);
    if start % PAGE != 0 || count == 0 { return None; }
    let first = start / PAGE;
    let end = first.checked_add(count)?;
    (end <= usize::MAX / PAGE + 1).then_some((first, end))
}

fn conventional_pages(desc: &[u8], (first, end): (usize, usize)) -> Option<(usize, usize)> {
    if desc[..4] != 7u32.to_le_bytes() || field(desc, 32) >> 63 != 0 ||
       end > isize::MAX as usize / PAGE { return None; }
    // Keep low memory available for legacy firmware structures and future AP startup.
    let first = first.max(0x100000 / PAGE);
    (first < end).then_some((first, end))
}

pub(super) fn ram(desc: &[u8]) -> Option<(usize, usize)> {
    conventional_pages(desc, physical_pages(desc)?)
}

// This is the page footprint of the visible mode handed off by GOP, not
// a new device mapping or a claim about bytes outside that mode. Include
// both partial boundary pages and all stride padding used by paging::install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct GopPages {
    first: usize,
    end: usize,
}

impl GopPages {
    pub(super) fn new(base: usize, width: u32, height: u32, stride: u32,
                      format: u32) -> Option<Self> {
        // Keep the existing gop-select.h / BootInfo v3 mode requirements.
        if base < PAGE || base % 4 != 0 || width < 200 || height < 64 ||
           stride < width || format > 1 { return None; }
        let bytes = (stride as usize).checked_mul(height as usize)?.checked_mul(4)?;
        let end = base.checked_add(bytes)?;
        if end > IDENTITY_LIMIT { return None; }
        Some(Self { first: base / PAGE, end: end.div_ceil(PAGE) })
    }

    fn overlaps(self, first: usize, end: usize) -> bool {
        self.first < end && first < self.end
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MapError {
    Invalid,
    GopAddress,
    GopRamOverlap,
}

impl MapError {
    pub(super) fn diagnostic(self) -> &'static [u8] {
        match self {
            Self::Invalid => b"FRAME MAP INVALID",
            Self::GopAddress => b"GOP FRAMEBUFFER OUTSIDE CPU ADDRESS WIDTH",
            Self::GopRamOverlap => b"GOP FRAMEBUFFER OVERLAPS ALLOCATABLE RAM",
        }
    }
}

// Validate the final immutable map once, before any RAM is acquired.
// Reserved, runtime, unknown and low-memory descriptors participate in
// the same disjointness check, even though ram() would not allocate them.
// No sorting, copying, physical memory access or allocator is needed.
fn validate_uefi_map(map: &[u8], stride: usize, address_size: Option<u32>,
                     gop: Option<GopPages>) -> Result<(), MapError> {
    // CPUID.80000008H:EAX[7:0] (Intel SDM vol. 3A, AMD APM vol. 3)
    // reports the CPU's physical address width, independently of the
    // active virtual address layout. Require the same explicit enumeration
    // as map_device_window; never assume a legacy or maximum width.
    let bits = address_size.ok_or(MapError::Invalid)? & 0xff;
    if !(32..=52).contains(&bits) { return Err(MapError::Invalid); }
    let physical_end = (1usize << bits) / PAGE;
    if gop.is_some_and(|g| g.end > physical_end) { return Err(MapError::GopAddress); }
    if map.is_empty() || stride < 40 || map.len() % stride != 0 { return Err(MapError::Invalid); }
    let mut previous_end = 0;
    let mut ordered_disjoint = true;
    for desc in map.chunks_exact(stride) {
        let range = physical_pages(desc).ok_or(MapError::Invalid)?;
        if let Some((first, end)) = conventional_pages(desc, range) {
            // Check exactly the pages used by both Frames and paging::install.
            // GOP supplies the framebuffer independently of the memory map;
            // a hole or a non-allocatable descriptor is not itself a conflict.
            if end > physical_end || end > IDENTITY_LIMIT / PAGE { return Err(MapError::Invalid); }
            if gop.is_some_and(|g| g.overlaps(first, end)) {
                return Err(MapError::GopRamOverlap);
            }
        }
        if range.0 < previous_end { ordered_disjoint = false; }
        previous_end = range.1;
    }
    // Ascending disjoint ranges need only the linear pass above. UEFI
    // does not require that order here; verify all pairs in other maps.
    if !ordered_disjoint {
        for (i, desc) in map.chunks_exact(stride).enumerate() {
            let (first, end) = physical_pages(desc).ok_or(MapError::Invalid)?;
            for other in map.chunks_exact(stride).take(i) {
                let (other_first, other_end) = physical_pages(other).ok_or(MapError::Invalid)?;
                if first < other_end && other_first < end { return Err(MapError::Invalid); }
            }
        }
    }
    Ok(())
}

// A proof of preflight for these exact borrowed map bytes, including the
// mandatory boot GOP. BootLog may start after this succeeds; the allocator
// cannot consume an unchecked map. No second map, allocation or scan needed.
pub(super) struct ValidatedUefiMap<'a> {
    map: &'a [u8],
    stride: usize,
}

impl<'a> ValidatedUefiMap<'a> {
    pub(super) fn new(map: &'a [u8], stride: usize, gop: GopPages) -> Result<Self, MapError> {
        let address_size = unsafe {
            if __cpuid(0x80000000).eax >= 0x80000008 {
                Some(__cpuid(0x80000008).eax)
            } else { None }
        };
        validate_uefi_map(map, stride, address_size, Some(gop))?;
        Ok(Self { map, stride })
    }

    // The immutable map has already passed the geometry, disjointness, CPU
    // width, identity and GOP preflight. Only extend through admitted RAM
    // with identical UEFI attributes; never infer compatibility from bits
    // that happen to agree or change the allocator's memory-type policy.
    fn metadata_start(&self, pages: usize) -> Option<usize> {
        let start = self.metadata_start_from(pages, 0)?;
        // paging::install must allocate one complete page below 4 GiB:
        // the AP trampoline loads CR3 from EAX before entering long mode.
        // The early Frames::probe returns its temporary pages before then.
        let low_limit = u32::MAX as usize / PAGE + 1;
        if start >= low_limit { return Some(start); }
        let mut lowest = low_limit;
        let mut low_end = 0;
        for (first, end) in self.map.chunks_exact(self.stride).filter_map(ram) {
            let end = end.min(low_limit);
            if first < end {
                lowest = lowest.min(first);
                low_end = low_end.max(end);
            }
        }
        // Keep the previous placement unless it consumes ALL admitted low
        // pages. In that case its start is the lowest admitted page, and
        // any other successful placement must start strictly after it.
        if start != lowest || start + pages < low_end { return Some(start); }
        // A different placement, including a shifted start in the same
        // compatible chain, leaves the first low page in the free bitmap.
        // If none exists, keep the existing failure path at allocation.
        self.metadata_start_from(pages, lowest + 1).or(Some(start))
    }

    fn metadata_start_from(&self, pages: usize, minimum: usize) -> Option<usize> {
        if pages == 0 { return None; }
        let regions = || self.map.chunks_exact(self.stride).filter_map(|desc| {
            let (first, end) = ram(desc)?;
            let first = first.max(minimum);
            (first < end).then_some((first, end, field(desc, 32)))
        });
        // Preserve the original fast path and descriptor-order preference.
        if let Some((first, _, _)) = regions().find(|(first, end, _)| end - first >= pages) {
            return Some(first);
        }
        // Start each maximal compatible chain only once, regardless of map
        // order. Each successor strictly increases end; disjoint intervals
        // have at most one such predecessor/successor. At most quadratic
        // scans over the original descriptors, with constant extra space.
        for (first, mut end, attributes) in regions() {
            if regions().any(|(_, last, attr)| last == first && attr == attributes) {
                continue;
            }
            while end - first < pages {
                let Some((_, next_end, _)) = regions().find(|(next, _, attr)|
                    *next == end && *attr == attributes) else { break; };
                end = next_end;
            }
            if end - first >= pages { return Some(first); }
        }
        None
    }
}

impl Frames<'_> {
    pub fn available(&self) -> usize { self.available }
    pub fn kernel_root(&self) -> Option<usize> {
        (self.kernel_root != 0).then_some(self.kernel_root)
    }
    pub(super) fn install_kernel_root(&mut self, root: usize) {
        assert!(self.kernel_root == 0 && root != 0 && root % PAGE == 0);
        self.kernel_root = root;
    }

    // Allocate all snapshot pages before copying so their own bits are included.
    pub fn snapshot(&mut self) -> Option<BitmapSnapshot> {
        let mut snapshot = BitmapSnapshot { first: 0, count: 0 };
        for _ in 0..self.free.len().div_ceil(SNAPSHOT_WORDS) {
            let Some(frame) = self.alloc() else { snapshot.release(self); return None; };
            let page = frame.into_address();
            unsafe { (page as *mut usize).write(snapshot.first); }
            snapshot.first = page;
        }
        let mut page = snapshot.first as *mut usize;
        for chunk in self.free.chunks(SNAPSHOT_WORDS) {
            unsafe {
                ptr::copy_nonoverlapping(chunk.as_ptr(), page.add(1), chunk.len());
                page = page.read() as *mut usize;
            }
        }
        snapshot.count = self.available;
        Some(snapshot)
    }
    /// The caller owns the final version-1 firmware map after ExitBootServices
    /// and guarantees that its conventional RAM is writable and identity
    /// mapped. Preflight already checked geometry, address width and GOP
    /// disjointness before any BootLog or allocator writes.
    /// Call exactly once on the BSP, before any CPU consumes conventional pages.
    pub(super) unsafe fn from_uefi(validated: ValidatedUefiMap<'_>) -> Option<Self> {
        let (map, stride) = (validated.map, validated.stride);
        let regions = || map.chunks_exact(stride).filter_map(ram);
        let highest = regions().map(|(_, end)| end).max()?;
        let words = highest.div_ceil(WORD_BITS);
        let metadata_bytes = words.checked_mul(size_of::<usize>())?
            .checked_add(highest.checked_mul(size_of::<u16>())?)?;
        let metadata_pages = metadata_bytes.div_ceil(PAGE);
        let metadata = validated.metadata_start(metadata_pages)?;
        let bitmap = (metadata * PAGE) as *mut usize;
        let refs = bitmap.add(words) as *mut u16;
        for i in 0..words { ptr::write_volatile(bitmap.add(i), 0); }
        for i in 0..highest { ptr::write(refs.add(i), 0); }
        let mut frames = Self {
            free: slice::from_raw_parts_mut(bitmap, words),
            refs: slice::from_raw_parts_mut(refs, highest),
            next_word: 0, available: 0, kernel_root: 0,
        };
        for (first, end) in regions() {
            for i in first..end {
                if i >= metadata && i - metadata < metadata_pages { continue; }
                frames.free[i / WORD_BITS] |= 1 << (i % WORD_BITS);
                frames.available += 1;
            }
        }
        Some(frames)
    }

    pub fn alloc(&mut self) -> Option<Frame> {
        if self.available == 0 { return None; }
        while self.free[self.next_word] == 0 { self.next_word += 1; }
        let bits = &mut self.free[self.next_word];
        let bit = bits.trailing_zeros() as usize;
        *bits &= *bits - 1;
        self.available -= 1;
        let index = self.next_word * WORD_BITS + bit;
        assert_eq!(self.refs[index], 0, "allocated frame retained by another owner");
        self.refs[index] = 1;
        Some(Frame(index * PAGE))
    }

    /// Allocate a page whose *last byte* is no higher than max_address.
    /// The unrestricted path retains its constant-time bitmap cursor.
    pub fn alloc_below(&mut self, max_address: u64) -> Option<Frame> {
        if max_address == u64::MAX { return self.alloc(); }
        let range = self.alloc_contiguous(1, PAGE, 0, max_address)?;
        Some(Frame(range.first))
    }

    /// Reserve all pages atomically under the existing allocator lock.
    /// Addresses are physical; min_address and max_address are inclusive.
    /// Alignment is in bytes, a power of two and at least PAGE. Only fully
    /// contained pages count; partial pages, holes and retained pages do not.
    /// A failed search never changes bitmap, refcounts, cursor or availability.
    pub fn alloc_contiguous(&mut self, pages: usize, alignment: usize,
                            min_address: u64, max_address: u64) -> Option<FrameRange> {
        if pages == 0 || pages > self.available || alignment < PAGE ||
           !alignment.is_power_of_two() || min_address > max_address {
            return None;
        }
        // Divide before adding to avoid overflow for an inclusive u64::MAX.
        let limit = self.refs.len().min(
            (max_address / PAGE as u64 +
             u64::from(max_address % PAGE as u64 == PAGE as u64 - 1)) as usize);
        let last = limit.checked_sub(pages)?;
        let align_pages = alignment / PAGE;
        let align_up = |index: usize| {
            index.checked_add(align_pages - 1).map(|v| v & !(align_pages - 1))
        };
        let first = (min_address / PAGE as u64 +
                     u64::from(min_address % PAGE as u64 != 0)) as usize;
        let mut candidate = align_up(first.max(self.next_word * WORD_BITS))?;
        while candidate <= last {
            let end = candidate + pages; // bounded by limit
            let mut index = candidate;
            // Scan words rather than individual unavailable pages. A blocked
            // bit rules out every later start through that bit, as the whole
            // original window would still overlap it. Advance monotonically.
            while index < end {
                let bit = index % WORD_BITS;
                let count = (WORD_BITS - bit).min(end - index);
                let mask = (usize::MAX >> (WORD_BITS - count)) << bit;
                let blocked = !self.free[index / WORD_BITS] & mask;
                if blocked != 0 {
                    let last_blocked = index / WORD_BITS * WORD_BITS +
                        WORD_BITS - 1 - blocked.leading_zeros() as usize;
                    candidate = align_up(last_blocked + 1)?;
                    break;
                }
                index += count;
            }
            if index != end { continue; }

            // First establish the complete interval and all ownership
            // invariants, then commit. No allocation or fallible step follows.
            assert!(self.refs[candidate..end].iter().all(|&count| count == 0),
                    "free range retained by another owner");
            for i in candidate..end {
                self.free[i / WORD_BITS] &= !(1usize << (i % WORD_BITS));
                self.refs[i] = 1;
            }
            self.available -= pages;
            // Do not advance past earlier free pages excluded by min/alignment.
            // alloc() already advances its cursor over fully occupied words.
            return Some(FrameRange { first: candidate * PAGE, pages });
        }
        None
    }

    fn zero_range(address: usize, pages: usize) {
        // Allocated conventional RAM is identity mapped by the kernel.
        // Clear only owned pages before returning the allocation to a caller.
        unsafe { ptr::write_bytes(address as *mut u8, 0, pages * PAGE); }
    }

    pub fn alloc_zeroed(&mut self) -> Option<Frame> {
        let frame = self.alloc()?;
        Self::zero_range(frame.0, 1);
        Some(frame)
    }

    pub fn alloc_zeroed_below(&mut self, max_address: u64) -> Option<Frame> {
        let frame = self.alloc_below(max_address)?;
        Self::zero_range(frame.0, 1);
        Some(frame)
    }

    pub fn alloc_zeroed_contiguous(&mut self, pages: usize, alignment: usize,
                                   min_address: u64, max_address: u64) -> Option<FrameRange> {
        let range = self.alloc_contiguous(pages, alignment, min_address, max_address)?;
        Self::zero_range(range.first, range.pages);
        Some(range)
    }

    /// Relinquish this owner's references, not necessarily all references.
    /// Pages still pinned by a device or shared by another mapping stay owned.
    pub fn release_range(&mut self, range: FrameRange) {
        for i in 0..range.pages {
            self.release(Frame(range.first + i * PAGE));
        }
    }

    /// A page is free only when its final mapping/owner releases it. Caller
    /// must hold the SharedFrames lock and own a real reference.
    pub fn release(&mut self, frame: Frame) {
        let i = frame.0 / PAGE;
        assert!(frame.0 % PAGE == 0 && i < self.refs.len() &&
                self.refs[i] != 0, "release of unowned physical page");
        self.refs[i] -= 1;
        if self.refs[i] == 0 {
            assert_eq!(self.free[i / WORD_BITS] & (1 << (i % WORD_BITS)), 0,
                       "frame double free");
            self.free[i / WORD_BITS] |= 1 << (i % WORD_BITS);
            self.next_word = self.next_word.min(i / WORD_BITS);
            self.available += 1;
        }
    }

    /// Retain a *currently allocated* page before installing a second PTE.
    /// The u16 count is bounded and never silently wraps on many forks.
    pub fn retain(&mut self, address: usize) -> Option<()> {
        if address % PAGE != 0 { return None; }
        let i = address / PAGE;
        let count = self.refs.get_mut(i)?;
        if *count == 0 || *count == u16::MAX { return None; }
        *count += 1;
        Some(())
    }

    pub fn references(&self, address: usize) -> Option<u16> {
        if address % PAGE != 0 { return None; }
        let i = address / PAGE;
        self.refs.get(i).copied().filter(|&count| count != 0)
    }

    pub fn probe(&mut self) -> bool {
        let initial = self.available;
        let Some(first) = self.alloc() else { return false; };
        let Some(second) = self.alloc() else { self.release(first); return false; };
        let address = first.0;
        let a = address as *mut u64;
        let b = second.0 as *mut u64;
        let distinct = unsafe {
            ptr::write_volatile(a, 0x1234);
            ptr::write_volatile(b, 0x5678);
            ptr::read_volatile(a) == 0x1234 && ptr::read_volatile(b) == 0x5678
        };
        self.release(first);
        let Some(reused) = self.alloc() else { return false; };
        let same = address == reused.0;
        self.release(reused);
        self.release(second);
        distinct && same && initial == self.available
    }
}

const SNAPSHOT_WORDS: usize = PAGE / size_of::<usize>() - 1;
pub struct BitmapSnapshot { first: usize, pub count: usize }

impl BitmapSnapshot {
    /// Extend an earlier snapshot by one frame proven reachable from the
    /// retained process. It must have been free at snapshot time and now have
    /// exactly one owner. Duplicate, old, free or shared frames are rejected.
    /// The caller establishes process ownership by walking its actual PTEs;
    /// matches() still checks every other bit and the exact free-frame count.
    #[allow(non_snake_case)]
    pub fn includeAllocatedFrame(&mut self, aFrames: &Frames<'_>, aAddress: usize) -> bool {
        if aFrames.references(aAddress) != Some(1) { return false; }
        let pIndex = aAddress / PAGE;
        let pWord = pIndex / WORD_BITS;
        let pMask = 1usize << (pIndex % WORD_BITS);
        if aFrames.free[pWord] & pMask != 0 { return false; }
        let Some(pCount) = self.count.checked_sub(1) else { return false; };
        let mut pPage = self.first as *mut usize;
        for _ in 0..pWord / SNAPSHOT_WORDS {
            if pPage.is_null() { return false; }
            pPage = unsafe { pPage.read() as *mut usize };
        }
        if pPage.is_null() { return false; }
        let pSaved = unsafe { pPage.add(1+pWord % SNAPSHOT_WORDS) };
        if unsafe { pSaved.read() } & pMask == 0 { return false; }
        unsafe { pSaved.write(pSaved.read() & !pMask); }
        self.count = pCount;
        true
    }

    pub fn matches(&self, frames: &Frames<'_>) -> bool {
        let mut page = self.first as *const usize;
        for chunk in frames.free.chunks(SNAPSHOT_WORDS) {
            for (i, word) in chunk.iter().enumerate() {
                if *word != unsafe { page.add(i+1).read() } { return false; }
            }
            page = unsafe { page.read() as *const usize };
        }
        frames.available == self.count
    }

    pub fn release(self, frames: &mut Frames<'_>) {
        let mut page = self.first;
        while page != 0 {
            let next = unsafe { (page as *const usize).read() };
            frames.release(Frame(page));
            page = next;
        }
    }
}


// Host-only tests live outside the production implementation.
#[cfg(test)]
#[allow(non_snake_case)]
#[path = "../scripts/tests/frame-allocator-cases.rs"]
mod allocatorTests;
