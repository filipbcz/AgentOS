use super::*;

// The former boot scratch-page exercise belongs solely to host regression.
// It still uses the production allocator and actual owned writable memory.
fn probeFrames(frames: &mut Frames<'_>) -> bool {
    let initial = frames.available;
    let Some(first) = frames.alloc() else { return false; };
    let Some(second) = frames.alloc() else { frames.release(first); return false; };
    let address = first.0;
    let a = address as *mut u64;
    let b = second.0 as *mut u64;
    let distinct = unsafe {
        ptr::write_volatile(a, 0x1234);
        ptr::write_volatile(b, 0x5678);
        ptr::read_volatile(a) == 0x1234 && ptr::read_volatile(b) == 0x5678
    };
    frames.release(first);
    let Some(reused) = frames.alloc() else { frames.release(second); return false; };
    let same = address == reused.0;
    frames.release(reused);
    frames.release(second);
    distinct && same && initial == frames.available
}

// Test-only snapshot of the actual allocator; never linked into the OS.
impl Frames<'_> {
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
        let Some(pIndex) = aFrames.page_index(aAddress / PAGE) else { return false; };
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



#[repr(align(4096))]
struct SnapshotPage([usize; PAGE / size_of::<usize>()]);

// Use real bitmap/refcount and snapshot code with synthetic physical frame
// numbers. Only the snapshot's storage is host memory; no privileged I/O or
// allocation of a fictitious physical address is performed by these tests.
fn withSnapshot(aInitial: &[usize], aRun: impl FnOnce(&mut Frames<'_>, &mut BitmapSnapshot)) {
    let mut pFree = aInitial.to_vec();
    let mut pRefs = vec![0; pFree.len()*WORD_BITS];
    let pCount = pFree.iter().map(|pWord| pWord.count_ones() as usize).sum();
    let mut pPages: Vec<Box<SnapshotPage>> = (0..pFree.len().div_ceil(SNAPSHOT_WORDS))
        .map(|_| Box::new(SnapshotPage([0; PAGE / size_of::<usize>()]))).collect();
    for pIndex in 0..pPages.len() {
        let pNext = if pIndex+1 < pPages.len() {
            pPages[pIndex+1].0.as_ptr() as usize
        } else { 0 };
        pPages[pIndex].0[0] = pNext;
    }
    for (pPage,pWords) in pPages.iter_mut().zip(pFree.chunks(SNAPSHOT_WORDS)) {
        pPage.0[1..1+pWords.len()].copy_from_slice(pWords);
    }
    let mut pSnapshot = BitmapSnapshot { first: pPages[0].0.as_ptr() as usize, count: pCount };
    let mut pRegions = [0, pRefs.len(), 0];
    let mut pFrames = Frames { free: &mut pFree, refs: &mut pRefs, regions: &mut pRegions, next_word: 0,
                              available: pCount, kernel_root: 0 };
    aRun(&mut pFrames,&mut pSnapshot);
}

fn allocateNumber(aFrames: &mut Frames<'_>, aIndex: usize, aReferences: u16) {
    let pMask = 1usize << (aIndex % WORD_BITS);
    assert_ne!(aFrames.free[aIndex / WORD_BITS] & pMask,0);
    aFrames.free[aIndex / WORD_BITS] &= !pMask;
    aFrames.refs[aIndex] = aReferences;
    aFrames.available -= 1;
}

#[test]
fn includesOnlyNewUniquelyOwnedFramesAndRejectsDuplicate() {
    withSnapshot(&[(1<<4)|(1<<5)],|pFrames,pSnapshot| {
        assert!(pSnapshot.matches(pFrames));
        allocateNumber(pFrames,4,1);
        assert!(!pSnapshot.matches(pFrames));
        assert!(pSnapshot.includeAllocatedFrame(pFrames,4*PAGE));
        assert_eq!(pSnapshot.count,1);
        assert!(pSnapshot.matches(pFrames));
        assert!(!pSnapshot.includeAllocatedFrame(pFrames,4*PAGE));
        assert!(pSnapshot.matches(pFrames));
    });
}

#[test]
fn rejectsOldFreeSharedUnalignedAndOutOfRangeFramesWithoutMutation() {
    withSnapshot(&[(1<<4)|(1<<5)],|pFrames,pSnapshot| {
        pFrames.refs[2]=1; // already owned before this snapshot
        allocateNumber(pFrames,4,2); // new, but still shared with a child
        let pSaved=unsafe { (pSnapshot.first as *const usize).add(1).read() };
        for pAddress in [2*PAGE,4*PAGE,5*PAGE,6*PAGE,4*PAGE+1,WORD_BITS*PAGE,usize::MAX] {
            assert!(!pSnapshot.includeAllocatedFrame(pFrames,pAddress));
            assert_eq!(pSnapshot.count,2);
            assert_eq!(unsafe { (pSnapshot.first as *const usize).add(1).read() },pSaved);
        }
        pFrames.refs[4]=1;
        assert!(pSnapshot.includeAllocatedFrame(pFrames,4*PAGE));
        assert!(pSnapshot.matches(pFrames));
    });
}

#[test]
fn omittedLeakedFrameStillFailsExactBitmapAndCount() {
    withSnapshot(&[(1<<4)|(1<<5)],|pFrames,pSnapshot| {
        allocateNumber(pFrames,4,1); // reachable user page
        allocateNumber(pFrames,5,1); // unrelated leaked frame
        assert!(pSnapshot.includeAllocatedFrame(pFrames,4*PAGE));
        assert!(!pSnapshot.matches(pFrames));
        assert_eq!(pSnapshot.count,1);
        assert_eq!(pFrames.available(),0);
    });
}

#[test]
fn unexpectedFreeCannotHideBehindEqualAvailableCount() {
    withSnapshot(&[(1<<4)|(1<<5)],|pFrames,pSnapshot| {
        pFrames.refs[2]=1;
        allocateNumber(pFrames,4,1);
        pFrames.release(unsafe {Frame::from_owned_address(2*PAGE)});
        assert_eq!(pFrames.available(),pSnapshot.count);
        assert!(!pSnapshot.matches(pFrames));
        assert!(pSnapshot.includeAllocatedFrame(pFrames,4*PAGE));
        assert!(!pSnapshot.matches(pFrames));
    });
}

#[test]
fn followsSnapshotChainAcrossBitmapPageBoundary() {
    let mut pInitial=vec![0;SNAPSHOT_WORDS+1];
    pInitial[0]=1<<4;
    pInitial[SNAPSHOT_WORDS]=1<<5;
    withSnapshot(&pInitial,|pFrames,pSnapshot| {
        let pDistant=SNAPSHOT_WORDS*WORD_BITS+5;
        allocateNumber(pFrames,4,1);
        allocateNumber(pFrames,pDistant,1);
        assert!(pSnapshot.includeAllocatedFrame(pFrames,pDistant*PAGE));
        assert!(!pSnapshot.matches(pFrames));
        assert!(pSnapshot.includeAllocatedFrame(pFrames,4*PAGE));
        assert!(pSnapshot.matches(pFrames));
        assert_eq!(pSnapshot.count,0);
    });
}


// Physical numbers in these tests are deliberately independent of virtual
// host pointers. The real allocator uses exactly these free/refcount slices.
fn withFree(aFree: &[usize], aRun: impl FnOnce(&mut Frames<'_>)) {
    let highest = aFree.iter().copied().max().unwrap_or(0) + 1;
    let mut free = vec![0usize; highest.div_ceil(WORD_BITS)];
    let mut refs = vec![0u16; highest];
    for &i in aFree { free[i / WORD_BITS] |= 1 << (i % WORD_BITS); }
    let available = free.iter().map(|w| w.count_ones() as usize).sum();
    let mut regions = [0, highest, 0];
    let mut frames = Frames {
        free: &mut free, refs: &mut refs, regions: &mut regions, next_word: 0, available, kernel_root: 0
    };
    aRun(&mut frames);
}

#[test]
fn fullPageMustFitDmaMaskIncludingFinalByte() {
    let boundary = (1usize << 32) / PAGE;
    withFree(&[boundary-2, boundary-1, boundary, boundary+1], |f| {
        let low = f.alloc_below((boundary*PAGE-2) as u64).unwrap();
        assert_eq!(low.address(), (boundary-2)*PAGE);
        let before = (f.free.to_vec(), f.refs.to_vec(), f.next_word, f.available());
        assert!(f.alloc_below((boundary*PAGE-2) as u64).is_none());
        assert_eq!((f.free.to_vec(), f.refs.to_vec(), f.next_word, f.available()), before);
        let edge = f.alloc_below(u32::MAX as u64).unwrap();
        assert_eq!(edge.address(), (1usize<<32)-PAGE);
        assert!(crate::dma::BusAddress::of(&edge, u32::MAX as u64).is_some());
        assert!(f.alloc_below(u32::MAX as u64).is_none());
        let high = f.alloc().unwrap();
        assert_eq!(high.address(), 1usize<<32);
        assert!(crate::dma::BusAddress::of(&high, u32::MAX as u64).is_none());
        assert!(crate::dma::BusAddress::of(&high, u64::MAX).is_some());
        for frame in [high, edge, low] { f.release(frame); }
        assert_eq!(f.available(),4);
        let restored = f.alloc_below(u32::MAX as u64).unwrap();
        assert_eq!(restored.address(), (boundary-2)*PAGE);
        f.release(restored);
    });
}

#[test]
fn contiguousAlignedRangeCrossesBitmapWordsAndRespectsHoles() {
    // 64-bit bitmap words; 62..=67 straddles one word, and a hole at
    // 69 prevents selecting the otherwise aligned 68..=71 interval.
    let free: Vec<_> = (60..=95).filter(|&i| i != 69 && i != 73).collect();
    withFree(&free, |f| {
        let n = f.available();
        let range = f.alloc_contiguous(6, 2*PAGE, 61*PAGE as u64, 68*PAGE as u64-1).unwrap();
        assert_eq!((range.address(),range.page_count(),range.byte_len()),(62*PAGE,6,6*PAGE));
        for i in 62..68 { assert_eq!(f.references(i*PAGE),Some(1)); }
        let higher = f.alloc_contiguous(4, 4*PAGE, 68*PAGE as u64, 96*PAGE as u64-1).unwrap();
        assert_eq!(higher.address(),76*PAGE);
        let ordinary = f.alloc().unwrap();
        assert_eq!(ordinary.address(),60*PAGE); // range search did not skip lower free RAM
        assert_eq!(f.available(),n-11);
        f.retain(64*PAGE).unwrap();
        f.release_range(range);
        assert_eq!(f.references(64*PAGE),Some(1));
        assert_eq!(f.references(63*PAGE),None);
        f.release_range(higher);
        f.release(ordinary);
        assert_eq!(f.available(),n-1);
        f.release(unsafe { Frame::from_owned_address(64*PAGE) });
        assert_eq!(f.available(),n);
        let all = f.alloc_contiguous(22, PAGE, 74*PAGE as u64, 96*PAGE as u64-1).unwrap();
        assert_eq!(all.address(),74*PAGE);
        f.release_range(all);
        assert_eq!(f.available(),n);
    });
}

#[test]
fn failedRangesAreTransactionalAndDoNotOverflow() {
    withFree(&[1,2,4,5,7,8,9,65],|f|{
        let before = (f.free.to_vec(),f.refs.to_vec(),f.next_word,f.available());
        for (pages,alignment,min,max) in [
            (0,PAGE,0,u64::MAX),
            (1,1,0,u64::MAX),
            (1,3*PAGE,0,u64::MAX),
            (1,PAGE,10,9),
            (usize::MAX,PAGE,0,u64::MAX),
            (1,PAGE,0,4094),
            (1,PAGE,u64::MAX,u64::MAX),
            (1,PAGE,65*PAGE as u64+1,66*PAGE as u64-1),
            (3,PAGE,0,7*PAGE as u64-1),
            (1,1usize<<63,1,u64::MAX),
            (1,PAGE,66*PAGE as u64,u64::MAX)
        ] {
            assert!(f.alloc_contiguous(pages,alignment,min,max).is_none(),
                    "accepted invalid range: {pages} {alignment} {min} {max}");
            assert_eq!((f.free.to_vec(),f.refs.to_vec(),f.next_word,f.available()),before);
        }
        // A failed zeroed allocation may not touch fictitious RAM either.
        assert!(f.alloc_zeroed_contiguous(3,PAGE,0,7*PAGE as u64-1).is_none());
        assert!(f.alloc_zeroed_below(4094).is_none());
        assert_eq!((f.free.to_vec(),f.refs.to_vec(),f.next_word,f.available()),before);
    });
}

#[test]
fn constrainedAllocatorMatchesReferenceSearch() {
    // Deterministic mixed allocate/free workloads across holes, alignment,
    // inclusive partial boundaries and cursor changes. No external crate.
    let capacity = 3*WORD_BITS+7;
    let free: Vec<_> = (1..capacity).filter(|i| i%11!=0 && i%17!=0).collect();
    withFree(&free, |f| {
        let mut model=vec![false;capacity];
        for &i in &free { model[i]=true; }
        let mut held:Vec<FrameRange>=Vec::new();
        let mut state=0x7834_bef2u64;
        let mut random=||{state=state.wrapping_mul(6364136223846793005).wrapping_add(1);(state>>32) as usize};
        for _ in 0..1500 {
            if !held.is_empty() && random()%4==0 {
                let token=held.swap_remove(random()%held.len());
                let start=token.address()/PAGE;
                for bit in &mut model[start..start+token.page_count()] {*bit=true;}
                f.release_range(token);
            } else {
                let pages=random()%13+1;
                let alignment=1usize<<(random()%5);
                let min=random()%(capacity*PAGE);
                let max=random()%(capacity*PAGE);
                let expected=(0..capacity).find(|&i|{
                    i%alignment==0 && i*PAGE>=min && i+pages<=capacity &&
                    (i+pages)*PAGE-1<=max && model[i..i+pages].iter().all(|&bit|bit)
                });
                let actual=f.alloc_contiguous(pages,alignment*PAGE,min as u64,max as u64);
                assert_eq!(actual.as_ref().map(|v|v.address()/PAGE),expected);
                if let Some(range)=actual {
                    let start=range.address()/PAGE;
                    for bit in &mut model[start..start+pages] {*bit=false;}
                    held.push(range);
                }
            }
            assert_eq!(f.available(),model.iter().filter(|&&bit|bit).count());
            for (i,&bit) in model.iter().enumerate(){
                assert_eq!(f.free[i/WORD_BITS]&(1usize<<(i%WORD_BITS))!=0,bit);
            }
        }
        for token in held { f.release_range(token); }
        assert_eq!(f.available(),free.len());
    });
}

#[test]
fn dmaMappingKeepsConstrainedPagesUntilReclaimed() {
    withFree(&[16,17,18],|f|{
        let mask=(18*PAGE-1) as u64;
        let frames=[f.alloc_below(mask).unwrap(),f.alloc_below(mask).unwrap()];
        let mapping=crate::dma::Mapping::pin(f,&frames,mask).unwrap();
        for frame in frames { f.release(frame); }
        let active=mapping.submit();
        assert!(f.alloc_below(mask).is_none());
        let mapping=unsafe { active.reclaim() };
        assert_eq!(mapping.addresses()[0].value(),16*PAGE as u64);
        assert_eq!(mapping.addresses()[1].value(),17*PAGE as u64);
        mapping.unmap(f);
        assert_eq!(f.available(),3);
    });
}

// The production zeroing path dereferences physical addresses. Use real,
// mapped low virtual pages as their physical aliases on Linux x86-64.
#[cfg(all(target_os="linux", target_arch="x86_64"))]
#[test]
fn zeroedRangeClearsOnlyItsOwnedPagesAndClearsReusedContents() {
    use core::ffi::c_void;
    extern "C" {
        fn mmap(addr:*mut c_void,len:usize,prot:i32,flags:i32,fd:i32,offset:i64)->*mut c_void;
        fn munmap(addr:*mut c_void,len:usize)->i32;
    }
    struct Region(*mut c_void);
    impl Drop for Region { fn drop(&mut self){unsafe{munmap(self.0,6*PAGE);}} }
    let memory=unsafe{mmap(core::ptr::null_mut(),6*PAGE,3,0x22|0x40,-1,0)};
    assert_ne!(memory as usize,usize::MAX,"mmap MAP_32BIT");
    let region=Region(memory);
    let base=region.0 as usize;
    let first=base/PAGE;
    assert!(base+6*PAGE-1<=u32::MAX as usize);
    unsafe{core::ptr::write_bytes(memory as *mut u8,0xa5,6*PAGE);}
    withFree(&[first+1,first+2,first+3,first+4],|f|{
        let min=(base+PAGE) as u64;
        let max=(base+5*PAGE-1) as u64;
        let range=f.alloc_zeroed_contiguous(3,PAGE,min,max).unwrap();
        assert_eq!(range.address(),base+PAGE);
        let bytes=unsafe{core::slice::from_raw_parts(memory as *const u8,6*PAGE)};
        assert!(bytes[..PAGE].iter().all(|&v|v==0xa5));
        assert!(bytes[PAGE..4*PAGE].iter().all(|&v|v==0));
        assert!(bytes[4*PAGE..].iter().all(|&v|v==0xa5));
        unsafe{core::ptr::write_bytes((base+PAGE) as *mut u8,0x37,3*PAGE);}
        f.release_range(range);
        let page=f.alloc_zeroed_below(max).unwrap();
        assert_eq!(page.address(),base+PAGE);
        let bytes=unsafe{core::slice::from_raw_parts(memory as *const u8,6*PAGE)};
        assert!(bytes[PAGE..2*PAGE].iter().all(|&v|v==0));
        assert!(bytes[2*PAGE..4*PAGE].iter().all(|&v|v==0x37));
        assert!(bytes[4*PAGE..].iter().all(|&v|v==0xa5));
        f.release(page);
        assert_eq!(f.available(),4);
    });
}

// Exhaustion uses real mapped backing RAM, the production UEFI allocator,
// snapshot, alloc/release/probe and the exact SharedFrames spinlock core.
// The independent workers are host threads, NOT guest CPUs; CLI/STI and
// guest MMU behavior are deliberately outside this host regression.
#[cfg(all(target_os="linux", target_arch="x86_64"))]
fn exerciseSharedPhysicalExhaustion(aWorkers: usize) {
    use core::ffi::c_void;
    use std::{collections::HashSet, sync::Barrier, thread};
    extern "C" {
        fn mmap(addr:*mut c_void,len:usize,prot:i32,flags:i32,fd:i32,offset:i64)->*mut c_void;
        fn munmap(addr:*mut c_void,len:usize)->i32;
    }
    const PAGES: usize = 1024;
    struct Region(*mut c_void);
    impl Drop for Region {
        fn drop(&mut self) { unsafe { munmap(self.0,PAGES*PAGE); } }
    }
    let pMemory=unsafe { mmap(core::ptr::null_mut(),PAGES*PAGE,3,0x22|0x40,-1,0) };
    assert_ne!(pMemory as usize,usize::MAX,"mmap MAP_32BIT");
    let pRegion=Region(pMemory);
    let pBase=pRegion.0 as usize;
    assert!(pBase>=0x100000 && pBase%PAGE==0 && pBase+PAGES*PAGE<=1usize<<31);

    // Two conventional regions separated by a hole; real allocator metadata
    // must live in the first region and not be offered as free frames.
    let mut pMap=[0u8;80];
    for (pDesc,pFirst,pPages) in [(0usize,0usize,512usize),(40,513,511)] {
        pMap[pDesc..pDesc+4].copy_from_slice(&7u32.to_le_bytes());
        pMap[pDesc+8..pDesc+16].copy_from_slice(&((pBase+pFirst*PAGE) as u64).to_le_bytes());
        pMap[pDesc+24..pDesc+32].copy_from_slice(&(pPages as u64).to_le_bytes());
    }
    // The modeled GOP is outside this MAP_32BIT host RAM; never dereference it.
    let pGop = GopPages::new(0xe0000000, 640, 480, 640, 1).unwrap();
    let pValidated = ValidatedUefiMap::new(&pMap,40,pGop).unwrap();
    let pFrames: Frames<'static>=unsafe { Frames::from_uefi(pValidated) }.unwrap();
    let pShared=SharedFrames::new(pFrames);
    let (pInitialBitmap,pInitialRefs,pInitialCount,pBaseline,pBitmap,pRefs,pExpected)=
        pShared.with_locked(|pFrames| {
            let pInitialBitmap=pFrames.free.to_vec();
            let pInitialRefs=pFrames.refs.to_vec();
            let pInitialCount=pFrames.available();
            let pBaseline=pFrames.snapshot().expect("real bitmap snapshot");
            let pBitmap=pFrames.free.to_vec();
            let pRefs=pFrames.refs.to_vec();
            // Derive physical identities from the independent fixture map,
            // not from a second traversal of the same packed address decoder.
            let pExpected=(0..PAGES).filter(|&pOffset| pOffset!=512)
                .filter_map(|pOffset| {
                    let pNumber=if pOffset<512 { pOffset } else { pOffset-1 };
                    let pMask=1usize<<(pNumber%WORD_BITS);
                    (pBitmap[pNumber/WORD_BITS]&pMask!=0).then_some(pBase+pOffset*PAGE)
                }).collect::<HashSet<_>>();
            assert!(pExpected.len()>256 && pExpected.len()==pBaseline.count);
            assert!(!pExpected.contains(&(pBase+512*PAGE)));
            (pInitialBitmap,pInitialRefs,pInitialCount,pBaseline,pBitmap,pRefs,pExpected)
        });

    let mut pHeld=pShared.with_locked(|pFrames| {
        let mut pHeld=Vec::with_capacity(pExpected.len());
        let mut pObserved=HashSet::new();
        while let Some(pFrame)=pFrames.alloc() {
            assert!(pExpected.contains(&pFrame.address()));
            assert!(pObserved.insert(pFrame.address()),"duplicate allocated frame");
            assert_eq!(pFrames.references(pFrame.address()),Some(1));
            pHeld.push(pFrame);
        }
        assert_eq!(pObserved,pExpected);
        assert_eq!(pFrames.available(),0);
        assert!(pFrames.free.iter().all(|&pWord|pWord==0));
        pHeld
    });

    let pBarrier=Barrier::new(aWorkers);
    let pRejections=thread::scope(|pScope| {
        let pHandles:Vec<_>=(0..aWorkers).map(|_|pScope.spawn(|| {
            pBarrier.wait();
            let pResult=pShared.with_locked(|pFrames| {
                let pBefore=pFrames.available();
                let pPlain=pFrames.alloc();
                let pZeroed=pFrames.alloc_zeroed();
                let pRejected=pPlain.is_none() && pZeroed.is_none();
                for pFrame in [pPlain,pZeroed].into_iter().flatten() {
                    pFrames.release(pFrame);
                }
                (pBefore,pRejected,pFrames.available())
            });
            (thread::current().id(),pResult)
        })).collect();
        pHandles.into_iter().map(|pHandle|pHandle.join().unwrap()).collect::<Vec<_>>()
    });
    assert_eq!(pRejections.len(),aWorkers);
    assert_eq!(pRejections.iter().map(|(pId,_)|*pId).collect::<HashSet<_>>().len(),aWorkers);
    assert!(pRejections.iter().all(|(_,pResult)|*pResult==(0,true,0)));

    pShared.with_locked(|pFrames| {
        assert_eq!(pFrames.available(),0);
        assert!(pFrames.free.iter().all(|&pWord|pWord==0));
        // Preserve the old recovery's single-page partial-allocation rollback
        // and actual byte-level zeroing of a poisoned, reissued physical page.
        let pSpare=pHeld.pop().unwrap();
        let pAddress=pSpare.address();
        unsafe { ptr::write_bytes(pAddress as *mut u8,0xa5,PAGE); }
        pFrames.release(pSpare);
        assert!(!probeFrames(pFrames));
        assert_eq!(pFrames.available(),1);
        let pReused=pFrames.alloc_zeroed().expect("one restored frame");
        assert_eq!(pReused.address(),pAddress);
        assert_eq!(pFrames.available(),0);
        assert!(unsafe { slice::from_raw_parts(pAddress as *const u8,PAGE) }
            .iter().all(|&pByte|pByte==0));
        pFrames.release(pReused);
        for pFrame in pHeld { pFrames.release(pFrame); }
        assert!(pBaseline.matches(pFrames));
        assert_eq!(&*pFrames.free,pBitmap.as_slice());
        assert_eq!(&*pFrames.refs,pRefs.as_slice());
        assert!(probeFrames(pFrames));
        assert!(pBaseline.matches(pFrames));
        assert_eq!(&*pFrames.refs,pRefs.as_slice());
        pBaseline.release(pFrames);
        assert_eq!(&*pFrames.free,pInitialBitmap.as_slice());
        assert_eq!(&*pFrames.refs,pInitialRefs.as_slice());
        assert_eq!(pFrames.available(),pInitialCount);
    });
    // All worker threads have joined and the allocator is no longer used
    // before the host mapping is unmapped.
    drop(pShared);
    drop(pRegion);
}

#[cfg(all(target_os="linux", target_arch="x86_64"))]
#[test]
fn physicalExhaustionRecoveryOneHostWorker() { exerciseSharedPhysicalExhaustion(1); }

#[cfg(all(target_os="linux", target_arch="x86_64"))]
#[test]
fn physicalExhaustionRecoveryTwoHostWorkers() { exerciseSharedPhysicalExhaustion(2); }

#[cfg(all(target_os="linux", target_arch="x86_64"))]
#[test]
fn physicalExhaustionRecoveryFourHostWorkers() { exerciseSharedPhysicalExhaustion(4); }

#[cfg(all(target_os="linux", target_arch="x86_64"))]
#[test]
fn physicalExhaustionRecoveryEightHostWorkers() { exerciseSharedPhysicalExhaustion(8); }

// Independent positive overlap proof. These are host threads sharing the
// production spinlock core, not guest CPUs or evidence of IRQ preemption.
#[cfg(all(target_os="linux", target_arch="x86_64"))]
#[test]
fn concurrentLiveFrameOwnershipAndRecovery() {
    use core::ffi::c_void;
    use std::{collections::HashSet, io::Write, panic::{catch_unwind, AssertUnwindSafe},
              sync::atomic::{AtomicBool, AtomicUsize, Ordering}, thread,
              time::{Duration, Instant}};
    extern "C" {
        fn mmap(addr:*mut c_void,len:usize,prot:i32,flags:i32,fd:i32,offset:i64)->*mut c_void;
        fn munmap(addr:*mut c_void,len:usize)->i32;
    }
    const PAGES: usize = 1024;
    const BATCH: usize = 8;
    const BATCHES: usize = 512;
    const INTERVAL: usize = 32;
    const PHASES: usize = BATCHES / INTERVAL;

    struct Region(*mut c_void);
    impl Drop for Region {
        fn drop(&mut self) { unsafe { munmap(self.0,PAGES*PAGE); } }
    }

    // with_locked deliberately has no unwind guard in the kernel. Catch
    // unexpected test/allocator panics INSIDE its operation, so an error can
    // leave the real lock normally and cancel the other workers' rendezvous.
    fn guarded<R>(aShared: &SharedFrames, aRun: impl FnOnce(&mut Frames<'static>) -> R)
        -> Result<R,&'static str>
    {
        aShared.with_locked(|pFrames| catch_unwind(AssertUnwindSafe(|| aRun(pFrames))))
            .map_err(|_| "allocator operation panicked")
    }

    // Each phase has its own two one-use barriers. A missing/failed worker
    // cannot strand its peers: cancellation and an independent host deadline
    // are checked on every wait. Never called inside the allocator lock.
    fn rendezvous(aArrived: &AtomicUsize, aWorkers: usize, aCancelled: &AtomicBool)
        -> Result<(),&'static str>
    {
        if aCancelled.load(Ordering::Acquire) { return Err("worker cancelled"); }
        if aArrived.fetch_add(1,Ordering::AcqRel)>=aWorkers {
            aCancelled.store(true,Ordering::Release);
            return Err("duplicate barrier arrival");
        }
        let pDeadline=Instant::now()+Duration::from_secs(30);
        loop {
            if aCancelled.load(Ordering::Acquire) { return Err("worker cancelled"); }
            if aArrived.load(Ordering::Acquire)==aWorkers { return Ok(()); }
            if Instant::now()>=pDeadline {
                aCancelled.store(true,Ordering::Release);
                return Err("live-frame barrier deadline");
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn tagMatches(aAddress: usize, aTag: usize) -> bool {
        let pPage=aAddress as *const usize;
        unsafe { pPage.read_volatile()==aTag &&
                 pPage.add(PAGE/size_of::<usize>()-1).read_volatile()==!aTag }
    }

    fn exercise(aWorkers: usize) {
        let pMemory=unsafe { mmap(ptr::null_mut(),PAGES*PAGE,3,0x22|0x40,-1,0) };
        assert_ne!(pMemory as usize,usize::MAX,"mmap MAP_32BIT");
        let pRegion=Region(pMemory);
        let pBase=pRegion.0 as usize;
        assert!(pBase>=0x100000 && pBase%PAGE==0 && pBase+PAGES*PAGE<=1usize<<31);

        // Real UEFI allocator metadata and a conventional RAM hole, using
        // mapped host pages as the addresses dereferenced by Frames.
        let mut pMap=[0u8;80];
        for (pDesc,pFirst,pPages) in [(0usize,0usize,512usize),(40,513,511)] {
            pMap[pDesc..pDesc+4].copy_from_slice(&7u32.to_le_bytes());
            pMap[pDesc+8..pDesc+16].copy_from_slice(&((pBase+pFirst*PAGE) as u64).to_le_bytes());
            pMap[pDesc+24..pDesc+32].copy_from_slice(&(pPages as u64).to_le_bytes());
        }
        // The modeled GOP is outside this MAP_32BIT host RAM; never dereference it.
        let pGop = GopPages::new(0xe0000000, 640, 480, 640, 1).unwrap();
        let pValidated = ValidatedUefiMap::new(&pMap,40,pGop).unwrap();
        let pFrames: Frames<'static>=unsafe { Frames::from_uefi(pValidated) }.unwrap();
        let pShared=SharedFrames::new(pFrames);
        let (pInitialBitmap,pInitialRefs,pInitialCount,pBaseline,pBitmap,pRefs)=
            guarded(&pShared,|pFrames| {
                let pInitialBitmap=pFrames.free.to_vec();
                let pInitialRefs=pFrames.refs.to_vec();
                let pInitialCount=pFrames.available();
                let pBaseline=pFrames.snapshot().expect("real bitmap snapshot");
                (pInitialBitmap,pInitialRefs,pInitialCount,pBaseline,
                 pFrames.free.to_vec(),pFrames.refs.to_vec())
            }).unwrap();
        let pBaselineCount=pBaseline.count;
        assert!(pBaselineCount>aWorkers*BATCH);

        // A nonzero entry is the unique live owner/tag of that mapped page.
        // Publish/clear under the real allocator lock, without an extra
        // mutex that could serialize the allocation operations being tested.
        // Reject a duplicate BEFORE dereferencing it or attempting release.
        let pOwners:Vec<_>=(0..PAGES).map(|_|AtomicUsize::new(0)).collect();
        let pAllocated:[AtomicUsize;PHASES]=core::array::from_fn(|_|AtomicUsize::new(0));
        let pChecked:[AtomicUsize;PHASES]=core::array::from_fn(|_|AtomicUsize::new(0));
        let pObserved:[AtomicUsize;PHASES]=core::array::from_fn(|_|AtomicUsize::new(0));
        let pCancelled=AtomicBool::new(false);
        let pResults=thread::scope(|pScope| {
            let mut pHandles=Vec::with_capacity(aWorkers);
            for pWorker in 0..aWorkers {
                let (pShared,pOwners,pBitmap,pAllocated,pChecked,pObserved,pCancelled)=
                    (&pShared,&pOwners,&pBitmap,&pAllocated,&pChecked,&pObserved,&pCancelled);
                match thread::Builder::new().spawn_scoped(pScope,move || {
                    let pResult=catch_unwind(AssertUnwindSafe(|| -> Result<_,&'static str> {
                        let mut pReleased=0;
                        for pBatch in 0..BATCHES {
                            if pCancelled.load(Ordering::Acquire) { return Err("worker cancelled"); }
                            let mut pOwned=Vec::with_capacity(BATCH);
                            for pSlot in 0..BATCH {
                                let pTag=1+(pWorker*BATCHES+pBatch)*BATCH+pSlot;
                                let (pFrame,pIndex)=guarded(pShared,|pFrames| {
                                    let pFrame=pFrames.alloc().ok_or("unexpected allocation failure")?;
                                    let pAddress=pFrame.address();
                                    let pOffset=pAddress.checked_sub(pBase).ok_or("frame below mapped RAM")?;
                                    if pOffset%PAGE!=0 || pOffset/PAGE>=PAGES {
                                        return Err("frame outside mapped RAM");
                                    }
                                    let pIndex=pOffset/PAGE;
                                    if pIndex==512 { return Err("frame in physical hole"); }
                                    // Check the packed index against the known fixture hole.
                                    let pNumber=if pIndex<512 { pIndex } else { pIndex-1 };
                                    let pMask=1usize<<(pNumber%WORD_BITS);
                                    if pBitmap.get(pNumber/WORD_BITS).map_or(true,|pWord| *pWord&pMask==0) ||
                                       pFrames.references(pAddress)!=Some(1) ||
                                       pFrames.free.get(pNumber/WORD_BITS).map_or(true,|pWord| *pWord&pMask!=0) {
                                        return Err("allocated frame not exclusively owned from baseline");
                                    }
                                    if pOwners[pIndex].compare_exchange(0,pTag,Ordering::AcqRel,Ordering::Acquire).is_err() {
                                        return Err("duplicate live physical frame");
                                    }
                                    Ok((pFrame,pIndex))
                                })??;
                                let pPage=pFrame.address() as *mut usize;
                                unsafe { pPage.write_volatile(pTag);
                                         pPage.add(PAGE/size_of::<usize>()-1).write_volatile(!pTag); }
                                pOwned.push((pFrame,pIndex,pTag));
                            }

                            let pPhase=pBatch/INTERVAL;
                            let pSynchronized=pBatch%INTERVAL==0;
                            if pSynchronized {
                                rendezvous(&pAllocated[pPhase],aWorkers,pCancelled)?;
                                // All owners have finished writing and none may
                                // release until the second barrier. Verify the
                                // complete live union, not merely arrival counts.
                                if pWorker==0 {
                                    let pLive:Vec<_>=pOwners.iter().enumerate().filter_map(|(pIndex,pOwner)| {
                                        let pTag=pOwner.load(Ordering::Acquire);
                                        (pTag!=0).then_some((pBase+pIndex*PAGE,pTag))
                                    }).collect();
                                    let mut pTags=pLive.iter().map(|&(_,pTag)|pTag).collect::<Vec<_>>();
                                    pTags.sort_unstable();
                                    let pExpected=(0..aWorkers).flat_map(|pId|
                                        (0..BATCH).map(move |pSlot|1+(pId*BATCHES+pBatch)*BATCH+pSlot))
                                        .collect::<Vec<_>>();
                                    if pTags!=pExpected ||
                                       pLive.iter().map(|&(pAddress,_)|pAddress).collect::<HashSet<_>>().len()!=aWorkers*BATCH {
                                        return Err("incomplete or duplicated simultaneous live set");
                                    }
                                    if !guarded(pShared,|pFrames| {
                                        pFrames.available().checked_add(pLive.len())==Some(pBaselineCount) &&
                                        pLive.iter().all(|&(pAddress,_)|pFrames.references(pAddress)==Some(1))
                                    })? || !pLive.iter().all(|&(pAddress,pTag)|tagMatches(pAddress,pTag)) {
                                        return Err("live-set reference, count or tag mismatch");
                                    }
                                    pObserved[pPhase].store(pLive.len(),Ordering::Release);
                                }
                            }
                            if !pOwned.iter().all(|(pFrame,_,pTag)|tagMatches(pFrame.address(),*pTag)) {
                                return Err("worker first/last word tag corrupted");
                            }
                            if pSynchronized { rendezvous(&pChecked[pPhase],aWorkers,pCancelled)?; }

                            for (pFrame,pIndex,pTag) in pOwned.into_iter().rev() {
                                guarded(pShared,|pFrames| {
                                    if pFrames.references(pFrame.address())!=Some(1) ||
                                       pOwners[pIndex].compare_exchange(pTag,0,Ordering::AcqRel,Ordering::Acquire).is_err() {
                                        return Err("release without exclusive ownership");
                                    }
                                    pFrames.release(pFrame);
                                    Ok(())
                                })??;
                                pReleased+=1;
                            }
                        }
                        Ok((thread::current().id(),pReleased))
                    }));
                    let pResult=pResult.unwrap_or(Err("host worker panicked"));
                    if pResult.is_err() {
                        // A failed fixture is never treated as restored. Do
                        // not try to free a suspect duplicate; discard the
                        // mapping only AFTER every worker has joined.
                        pCancelled.store(true,Ordering::Release);
                    }
                    pResult
                }) {
                    Ok(pHandle)=>pHandles.push(pHandle),
                    Err(_)=>{pCancelled.store(true,Ordering::Release);break;}
                }
            }
            pHandles.into_iter().map(|pHandle|pHandle.join().unwrap_or(Err("host worker join failed")))
                .collect::<Vec<_>>()
        });

        assert_eq!(pResults.len(),aWorkers,"failed to start the full host roster");
        let pResults=pResults.into_iter().collect::<Result<Vec<_>,_>>().expect("live-frame workers failed");
        assert!(!pCancelled.load(Ordering::Acquire));
        assert_eq!(pResults.iter().map(|(pId,_)|*pId).collect::<HashSet<_>>().len(),aWorkers);
        assert!(pResults.iter().all(|&(_,pReleased)|pReleased==BATCH*BATCHES));
        assert!(pOwners.iter().all(|pOwner|pOwner.load(Ordering::Acquire)==0));
        let pSizes=pObserved.iter().map(|pCount|pCount.load(Ordering::Acquire)).collect::<Vec<_>>();
        assert_eq!(pSizes,vec![aWorkers*BATCH;PHASES]);
        assert!(pAllocated.iter().chain(pChecked.iter()).all(|pCount|pCount.load(Ordering::Acquire)==aWorkers));

        // Full restoration after all joins, a genuine retained-frame
        // negative case, then full restoration including the snapshot itself.
        let (pBefore,pAfter,pRestored,pRejected,pRecovered,pFinal)=guarded(&pShared,|pFrames| {
            let pRestored=pBaseline.matches(pFrames) && &*pFrames.free==pBitmap.as_slice() &&
                          &*pFrames.refs==pRefs.as_slice() && pFrames.available()==pBaselineCount;
            let pBefore=pFrames.available();
            let pHeld=pFrames.alloc().expect("one real retained frame");
            let pAfter=pFrames.available();
            let pRejected=!pBaseline.matches(pFrames) && pBefore.checked_sub(1)==Some(pAfter) &&
                          pFrames.references(pHeld.address())==Some(1) &&
                          &*pFrames.free!=pBitmap.as_slice() && &*pFrames.refs!=pRefs.as_slice();
            pFrames.release(pHeld);
            let pRecovered=pBaseline.matches(pFrames) && &*pFrames.free==pBitmap.as_slice() &&
                           &*pFrames.refs==pRefs.as_slice() && pFrames.available()==pBaselineCount;
            pBaseline.release(pFrames);
            let pFinal=&*pFrames.free==pInitialBitmap.as_slice() && &*pFrames.refs==pInitialRefs.as_slice() &&
                       pFrames.available()==pInitialCount;
            (pBefore,pAfter,pRestored,pRejected,pRecovered,pFinal)
        }).unwrap();
        assert!(pRestored && pRejected && pRecovered && pFinal,"bitmap/refcount/count restoration or retained-frame rejection failed");
        // Direct stdout preserves the actual per-profile evidence even when
        // the unchanged Rust test harness captures successful test output.
        writeln!(std::io::stdout().lock(),
                 "FRAME LIVE HOST workers={} phases={} distinct_min={} distinct_max={} released_min={} released_total={} retained_free={}->{} rejection={} restored={} snapshot_released={}",
                 pResults.len(),pSizes.len(),pSizes.iter().min().unwrap(),pSizes.iter().max().unwrap(),
                 pResults.iter().map(|&(_,pReleased)|pReleased).min().unwrap(),
                 pResults.iter().map(|&(_,pReleased)|pReleased).sum::<usize>(),pBefore,pAfter,
                 pRejected,pRestored && pRecovered,pFinal).unwrap();
        drop(pShared);
        drop(pRegion);
    }

    for pWorkers in [2,4,8,16] { exercise(pWorkers); }
}


// Synthetic descriptor bytes only. These cases exercise the production
// preflight and classifier, never dereferencing the described addresses.
fn uefiGeometry(stride: usize, entries: &[(u32, u64, u64, u64)]) -> Vec<u8> {
    assert!(stride >= 40);
    let mut map = vec![0; stride * entries.len()];
    for (desc, &(kind, start, pages, attributes)) in map.chunks_exact_mut(stride).zip(entries) {
        desc[..4].copy_from_slice(&kind.to_le_bytes());
        desc[8..16].copy_from_slice(&start.to_le_bytes());
        desc[24..32].copy_from_slice(&pages.to_le_bytes());
        desc[32..40].copy_from_slice(&attributes.to_le_bytes());
        // Extensions to a version-1 record need not be zero.
        desc[40..].fill(0xa5);
    }
    map
}

#[test]
fn uefiMapAcceptsAdjacentReservedHolesAndExtendedUnorderedRecords() {
    let entries = [
        (7, 0xff000, 2, 0),           // low-memory clipping, one usable page
        (0, 0x101000, 1, 0),          // adjacent reserved page
        (7, 0x102000, 2, 0),          // adjacent usable pages
        (7, 0x108000, 1, 1u64 << 63), // runtime-marked, not allocated
        (11, 0xfed00000, 1, 0),       // MMIO, with an ordinary hole before it
        (0x80000000, 0x100000000, 1, 0), // opaque OEM type, not allocated
    ];
    let expected = [(0x100, 0x101), (0x102, 0x104)];
    for stride in [40, 48, 64] {
        let map = uefiGeometry(stride, &entries);
        assert_eq!(validate_uefi_map(&map, stride, Some(52), None), Ok(()));
        assert_eq!(map.chunks_exact(stride).filter_map(ram).collect::<Vec<_>>(), expected);
        let reordered = [entries[4], entries[2], entries[0], entries[5], entries[1], entries[3]];
        let map = uefiGeometry(stride, &reordered);
        let before = map.clone();
        assert_eq!(validate_uefi_map(&map, stride, Some(52), None), Ok(()));
        assert_eq!(map, before);
        let mut actual = map.chunks_exact(stride).filter_map(ram).collect::<Vec<_>>();
        actual.sort_unstable();
        assert_eq!(actual, expected);
    }
}

#[test]
fn uefiMapRejectsEmptyTruncatedOrTooSmallDescriptorStride() {
    let mut map = uefiGeometry(48, &[(7, 0x100000, 4, 0)]);
    assert!(validate_uefi_map(&[], 40, Some(52), None).is_err());
    for stride in [0, 1, 39, 47, 49] {
        assert!(validate_uefi_map(&map, stride, Some(52), None).is_err());
    }
    assert!(physical_pages(&map[..39]).is_none());
    assert!(ram(&map[..39]).is_none());
    map.push(0);
    assert!(validate_uefi_map(&map, 48, Some(52), None).is_err());
}

#[test]
fn uefiMapRejectsMalformedPhysicalGeometryRegardlessOfMemoryType() {
    for (kind, attributes) in [(7, 0), (7, 1u64 << 63), (0, 0), (9, 0), (11, 0), (0x80000000, 0)] {
        for (start, pages) in [
            (0x200001, 1),     // unaligned
            (0x200000, 0),     // empty
            (0, u64::MAX),     // page-number addition / address range overflow
            (0x200000, 1u64 << 52), // size cannot fit from this start
            (u64::MAX & !4095, 2), // last legal page plus a nonexistent page
        ] {
            let entries = [(7, 0x100000, 1, 0), (kind, start, pages, attributes)];
            let map = uefiGeometry(40, &entries);
            assert!(validate_uefi_map(&map, 40, Some(52), None).is_err());
        }
    }
}

#[test]
fn uefiMapRejectsEveryOverlappingPhysicalPairBeforeClippingOrTypeFiltering() {
    let cases = [
        [(7, 0x100000, 4, 0), (7, 0x100000, 4, 0)], // duplicate
        [(7, 0x100000, 4, 0), (7, 0x103000, 2, 0)], // partial overlap
        [(7, 0x100000, 4, 0), (0, 0x101000, 1, 0)], // reserved inside RAM
        [(11, 0xfed00000, 4, 0), (0, 0xfed02000, 1, 0)], // neither is allocatable
        [(7, 0x100000, 4, 0), (7, 0x102000, 1, 1u64 << 63)], // runtime
        [(7, 0x1000, 2, 0), (0, 0x2000, 1, 0)], // below RAM clipping boundary
    ];
    for pair in cases {
        let unrelated = (0, 0x400000000, 1, 0);
        for entries in [
            [pair[0], pair[1], unrelated],
            [pair[1], pair[0], unrelated],
            [pair[0], unrelated, pair[1]],
            [unrelated, pair[1], pair[0]],
        ] {
            assert!(validate_uefi_map(&uefiGeometry(48, &entries), 48, Some(52), None).is_err());
        }
    }
}

#[test]
fn uefiMapKeepsPhysicalGeometrySeparateFromIdentityMappedRamLimit() {
    // The UEFI format permits the last UINT64 page. Its exclusive page
    // number is representable, even though its exclusive byte address is
    // not. This says nothing about actual hardware backing or CPU width.
    let last = u64::MAX & !4095;
    let limit = IDENTITY_LIMIT as u64;
    let map = uefiGeometry(40, &[
        (7, limit - PAGE as u64, 1, 0),
        (0, limit, 1, 0),
        (11, last, 1, 0),
    ]);
    assert_eq!(validate_uefi_map(&map, 40, Some(52), None), Ok(()));
    assert_eq!(physical_pages(&map[80..]), Some((usize::MAX / PAGE, usize::MAX / PAGE + 1)));
    assert_eq!(map.chunks_exact(40).filter_map(ram).collect::<Vec<_>>(),
               vec![(IDENTITY_LIMIT / PAGE - 1, IDENTITY_LIMIT / PAGE)]);
    // These conventional ranges were already unusable by the subsequent
    // paging::install. Reject before using them for allocator metadata.
    for (start, count) in [(limit, 1), (limit - PAGE as u64, 2)] {
        assert!(validate_uefi_map(&uefiGeometry(40, &[(7, start, count, 0)]), 40, Some(52), None).is_err());
        assert_eq!(validate_uefi_map(&uefiGeometry(40, &[(0, start, count, 0)]), 40, Some(52), None), Ok(()));
    }
}

#[test]
fn uefiMapChecksBspPhysicalWidthBeforeAdmittingConventionalRam() {
    // Pure preflight of page intervals only: never allocate or dereference
    // any of these synthetic addresses. Test CPU widths independently of
    // the host CPU and independently of the existing virtual limit.
    for bits in 32..=52u32 {
        let physical_limit = 1u64 << bits;
        let limit = physical_limit.min(IDENTITY_LIMIT as u64);
        // The other fields of CPUID EAX are not the physical width.
        let capacity = Some(bits | (48 << 8) | (40 << 16));
        for stride in [40, 48, 64] {
            let legal = uefiGeometry(stride, &[(7, limit - PAGE as u64, 1, 0)]);
            assert_eq!(validate_uefi_map(&legal, stride, capacity, None), Ok(()), "{bits}");
            for (start, pages) in [(limit, 1), (limit - PAGE as u64, 2)] {
                let beyond = uefiGeometry(stride, &[(7, start, pages, 0)]);
                assert!(validate_uefi_map(&beyond, stride, capacity, None).is_err(), "{bits}");
            }
        }
    }
    // A range can fit the existing virtual limit while exceeding CPU width.
    let high = uefiGeometry(40, &[(7, 1u64 << 40, 2, 0)]);
    assert!(validate_uefi_map(&high, 40, Some(40), None).is_err());
    assert_eq!(validate_uefi_map(&high, 40, Some(41), None), Ok(()));
}

#[test]
fn uefiMapRejectsConventionalRamHiddenBySignedRangeLimit() {
    // These geometrically valid intervals exceed every supported physical
    // width. Previously conventional_pages silently returned None because
    // the exclusive end did not fit in isize, even with usable RAM present.
    let signed_boundary = 1u64 << 63;
    for (start, pages) in [
        (signed_boundary - PAGE as u64, 1),
        (signed_boundary - PAGE as u64, 2),
        (signed_boundary, 1),
        (u64::MAX & !(PAGE as u64 - 1), 1),
    ] {
        let valid = (7, 0x100000, 4, 0);
        let invalid = (7, start, pages, 0);
        for stride in [40, 48, 64] {
            for entries in [[valid, invalid], [invalid, valid]] {
                let map = uefiGeometry(stride, &entries);
                let before = map.clone();
                assert_eq!(validate_uefi_map(&map, stride, Some(52), None), Err(MapError::Invalid));
                assert_eq!(map, before);
                // The standalone ram() consumer still never exposes the
                // unrepresentable range as a slice-backed allocation.
                let expected = vec![(0x100, 0x104)];
                assert_eq!(map.chunks_exact(stride).filter_map(ram).collect::<Vec<_>>(), expected);
            }
            // Preserve the existing policy for non-allocatable descriptors:
            // their geometry must be valid, but they are not mapped as RAM.
            for (kind, attributes) in [(0, 0), (11, 0), (7, 1u64 << 63)] {
                let map = uefiGeometry(stride, &[valid, (kind, start, pages, attributes)]);
                assert_eq!(validate_uefi_map(&map, stride, Some(52), None), Ok(()));
                assert_eq!(map.chunks_exact(stride).filter_map(ram).collect::<Vec<_>>(),
                           vec![(0x100, 0x104)]);
            }
        }
    }
}

#[test]
fn uefiMapRequiresEnumeratedSupportedPhysicalWidth() {
    let map = uefiGeometry(40, &[(7, 0x100000, 2, 0)]);
    for capacity in [None, Some(0), Some(31), Some(53), Some(255), Some(48 << 8)] {
        assert!(validate_uefi_map(&map, 40, capacity, None).is_err());
    }
    assert_eq!(validate_uefi_map(&map, 40, Some(32), None), Ok(()));
}

#[test]
fn uefiMapKeepsReservedGeometryIndependentOfBspPhysicalWidth() {
    let limit = 1u64 << 36;
    let entries = [
        (7, 0x100000, 2, 0),
        (0, limit, 1, 0),
        (5, limit + PAGE as u64, 1, 1u64 << 63),
        (9, limit + 2 * PAGE as u64, 1, 0),
        (11, limit + 3 * PAGE as u64, 1, 0),
        (7, limit + 4 * PAGE as u64, 1, 1u64 << 63),
        (0x80000000, u64::MAX & !4095, 1, 0),
    ];
    for stride in [40, 64] {
        let mut map = uefiGeometry(stride, &entries);
        let before = map.clone();
        assert_eq!(validate_uefi_map(&map, stride, Some(36), None), Ok(()));
        assert_eq!(map, before);
        assert_eq!(map.chunks_exact(stride).filter_map(ram).collect::<Vec<_>>(),
                   vec![(0x100, 0x102)]);
        // Reserved ranges must not bypass the established overlap check.
        map.extend_from_slice(&uefiGeometry(stride, &[(0, limit, 1, 0)]));
        assert!(validate_uefi_map(&map, stride, Some(36), None).is_err());
        let mut ordinary = entries;
        ordinary[5].3 = 0;
        assert!(validate_uefi_map(&uefiGeometry(stride, &ordinary), stride, Some(36), None).is_err());
    }
}

#[test]
fn gopPageFootprintIncludesStridePaddingAndBothPartialPages() {
    let base = 0x900004;
    // 256 stride * 64 rows * 4 bytes = 16 pages. Unaligned to a page
    // but aligned to a pixel, so the mapping touches a seventeenth page.
    let gop = GopPages::new(base, 200, 64, 256, 1).unwrap();
    assert_eq!((gop.first, gop.end), (0x900, 0x911));
    let aligned = GopPages::new(0x900000, 200, 64, 256, 0).unwrap();
    assert_eq!((aligned.first, aligned.end), (0x900, 0x910));

    for stride in [40, 48, 64] {
        let adjacent = [(7, 0x8ff000, 1, 0), (7, 0x911000, 1, 0)];
        let map = uefiGeometry(stride, &adjacent);
        let before = map.clone();
        assert_eq!(validate_uefi_map(&map, stride, Some(36), Some(gop)), Ok(()));
        assert_eq!(map, before);
        for (start, count) in [
            (0x900000, 1), (0x908000, 1), (0x910000, 1),
            (0x8ff000, 2), (0x910000, 2), (0x8ff000, 19),
        ] {
            let map = uefiGeometry(stride, &[(7, start, count, 0)]);
            assert_eq!(validate_uefi_map(&map, stride, Some(36), Some(gop)),
                       Err(MapError::GopRamOverlap));
        }
        // An exactly aligned exclusive end must not claim the next page.
        let map = uefiGeometry(stride, &[(7, 0x910000, 1, 0)]);
        assert_eq!(validate_uefi_map(&map, stride, Some(36), Some(aligned)), Ok(()));
    }
}

#[test]
fn gopPreflightAllowsHolesAndNonAllocatableFramebufferBacking() {
    let gop = GopPages::new(0x900004, 200, 64, 256, 1).unwrap();
    let ram_entry = (7, 0x100000, 4, 0);
    // Reserved/MMIO or memory already allocated by a firmware boot driver
    // remains outside the current allocator. GOP need not have a dedicated
    // EFI descriptor; no new reclaim or memory typing is implied.
    for (kind, attributes) in [(0, 0), (4, 0), (11, 0), (7, 1u64 << 63)] {
        let backing = (kind, 0x900000, 17, attributes);
        for entries in [[ram_entry, backing], [backing, ram_entry]] {
            let map = uefiGeometry(48, &entries);
            let before = map.clone();
            assert_eq!(validate_uefi_map(&map, 48, Some(36), Some(gop)), Ok(()));
            assert_eq!(map, before);
            assert_eq!(map.chunks_exact(48).filter_map(ram).collect::<Vec<_>>(),
                       vec![(0x100, 0x104)]);
        }
    }
    // The existing low-memory exclusion is not ordinary allocatable RAM.
    let low = GopPages::new(0xa0000, 200, 64, 256, 1).unwrap();
    let map = uefiGeometry(40, &[ram_entry, (7, 0xa0000, 16, 0)]);
    assert_eq!(validate_uefi_map(&map, 40, Some(36), Some(low)), Ok(()));
    // The same kind of descriptor crossing the existing 1 MiB clip is
    // rejected for the admitted pages, not merely for the type number.
    let crossing = GopPages::new(0xff004, 200, 64, 256, 1).unwrap();
    let map = uefiGeometry(40, &[(7, 0xff000, 17, 0)]);
    assert_eq!(validate_uefi_map(&map, 40, Some(36), Some(crossing)),
               Err(MapError::GopRamOverlap));
    // A malformed map is not qualified just because the GOP is elsewhere.
    let map = uefiGeometry(40, &[(0, 0x200000, 2, 0), (11, 0x201000, 1, 0)]);
    assert_eq!(validate_uefi_map(&map, 40, Some(36), Some(gop)), Err(MapError::Invalid));
}

#[test]
fn gopPreflightRejectsInvalidGeometryOrUnrepresentablePageRange() {
    for (base, width, height, stride, format) in [
        (0, 200, 64, 256, 1), (0x900002, 200, 64, 256, 1),
        (0x900000, 199, 64, 256, 1), (0x900000, 200, 63, 256, 1),
        (0x900000, 200, 64, 199, 1), (0x900000, 200, 64, 256, 2),
        (0x900000, u32::MAX, u32::MAX, u32::MAX, 1),
        (usize::MAX & !3, 200, 64, 256, 1),
        (IDENTITY_LIMIT - PAGE, 200, 64, 256, 1),
    ] {
        assert!(GopPages::new(base, width, height, stride, format).is_none());
    }
    let map = uefiGeometry(40, &[(7, 0x100000, 4, 0)]);
    let limit = 1usize << 36;
    let gop = GopPages::new(limit - 16 * PAGE, 200, 64, 256, 1).unwrap();
    assert_eq!(validate_uefi_map(&map, 40, Some(36), Some(gop)), Ok(()));
    let beyond = GopPages::new(limit - 16 * PAGE + 4, 200, 64, 256, 1).unwrap();
    assert_eq!(validate_uefi_map(&map, 40, Some(36), Some(beyond)), Err(MapError::GopAddress));
}


// Pure selection over a valid, immutable UEFI map; the synthetic addresses
// below are never dereferenced. The real preflight still uses host CPUID.
fn metadataCandidate(stride: usize, entries: &[(u32, u64, u64, u64)],
                     pages: usize) -> Option<usize> {
    let map = uefiGeometry(stride, entries);
    let before = map.clone();
    let gop = GopPages::new(0xe0000000, 640, 480, 640, 1).unwrap();
    let selected = ValidatedUefiMap::new(&map, stride, gop).unwrap().metadata_start(pages);
    assert_eq!(map, before);
    selected
}

#[test]
fn metadataUsesAdjacentEquivalentDescriptorsOnlyWhenSingleRegionFails() {
    let a = (7, 0x100000, 2, 8);
    let b = (7, 0x102000, 2, 8);
    let c = (7, 0x104000, 1, 8);
    let unrelated = (0, 0x200000, 1, 0);
    for stride in [40, 48, 64] {
        for entries in [[a, b, c, unrelated], [c, b, a, unrelated],
                        [b, unrelated, c, a]] {
            assert_eq!(metadataCandidate(stride, &entries, 5), Some(0x100));
            assert_eq!(metadataCandidate(stride, &entries, 6), None);
            assert_eq!(metadataCandidate(stride, &entries, 0), None);
        }
        // Preserve first adequate individual descriptor, in firmware order,
        // even when the earlier compatible chain would also be sufficient.
        let first = (7, 0x400000, 6, 8);
        let second = (7, 0x300000, 5, 8);
        assert_eq!(metadataCandidate(stride, &[a, b, c, first, second], 5), Some(0x400));
        assert_eq!(metadataCandidate(stride, &[a, b, c, second, first], 5), Some(0x300));
    }
}

#[test]
fn metadataDoesNotBridgeHolesExcludedMemoryOrDifferentAttributes() {
    let a = (7, 0x100000, 2, 8);
    let c = (7, 0x104000, 2, 8);
    for middle in [
        (0, 0x102000, 2, 8),           // reserved
        (4, 0x102000, 2, 8),           // unreclaimed boot services data
        (11, 0x102000, 2, 8),          // MMIO
        (7, 0x102000, 2, 8 | (1u64 << 63)), // runtime flag
        (7, 0x102000, 2, 9),           // different cache capability
        (7, 0x102000, 2, 8 | (1u64 << 16)), // different reliability capability
        (7, 0x102000, 2, 8 | (1u64 << 50)), // different high attribute bit
    ] {
        assert_eq!(metadataCandidate(48, &[c, middle, a], 5), None);
    }
    assert_eq!(metadataCandidate(48, &[c, a], 3), None); // actual hole
    // A later independent chain must remain selectable.
    let d = (7, 0x200000, 2, 8);
    let e = (7, 0x202000, 3, 8);
    assert_eq!(metadataCandidate(48, &[a, e, c, d], 5), Some(0x200));
    // Respect the existing low-memory clipping, not the raw descriptor size.
    let low = [(7, 0xff000, 2, 8), (7, 0x101000, 1, 8)];
    assert_eq!(metadataCandidate(40, &low, 2), Some(0x100));
    assert_eq!(metadataCandidate(40, &low, 3), None);
}

#[cfg(all(target_os="linux", target_arch="x86_64"))]
#[test]
fn metadataSpanningDescriptorsReservesEveryPageAndPreservesFrameReferences() {
    use core::ffi::c_void;
    extern "C" {
        fn mmap(addr:*mut c_void,len:usize,prot:i32,flags:i32,fd:i32,offset:i64)->*mut c_void;
        fn munmap(addr:*mut c_void,len:usize)->i32;
    }
    // Use a single genuinely owned host mapping. Only its descriptor
    // boundaries are modeled, not the underlying writable memory.
    const PAGES: usize = 4096;
    struct Region(*mut c_void);
    impl Drop for Region {
        fn drop(&mut self) { unsafe { munmap(self.0,PAGES*PAGE); } }
    }
    let memory = unsafe { mmap(ptr::null_mut(), PAGES*PAGE, 3, 0x22|0x40, -1, 0) };
    assert_ne!(memory as usize, usize::MAX, "mmap MAP_32BIT");
    let region = Region(memory);
    let base = region.0 as usize;
    assert!(base >= 0x100000 && base % PAGE == 0 && base + PAGES*PAGE <= 1usize << 31);
    let first = base / PAGE;
    let highest = first + PAGES;
    let words = PAGES.div_ceil(WORD_BITS);
    let bytes = words * size_of::<usize>() + PAGES * size_of::<u16>();
    let table_offset = (bytes + 7) & !7;
    let metadata_pages = (table_offset + 3*size_of::<usize>()).div_ceil(PAGE);
    assert!(metadata_pages > 2 && metadata_pages < PAGES / 2);

    // Every descriptor is too small by itself. The boundary between the
    // first two falls inside the metadata, not just at its final byte.
    let chunk = metadata_pages - 1;
    let mut entries = Vec::new();
    for offset in (0..PAGES).step_by(chunk) {
        entries.push((7, (base + offset*PAGE) as u64, chunk.min(PAGES-offset) as u64, 8));
    }
    entries.reverse();
    let map = uefiGeometry(48, &entries);
    let before = map.clone();
    let gop = GopPages::new(0xe0000000, 640, 480, 640, 1).unwrap();
    let validated = ValidatedUefiMap::new(&map, 48, gop).unwrap();
    assert_eq!(validated.metadata_start(metadata_pages), Some(first));
    let mut frames = unsafe { Frames::from_uefi(validated) }.expect("contiguous metadata chain");
    assert_eq!(map, before);
    assert_eq!(frames.free.as_ptr() as usize, base);
    assert_eq!(frames.refs.as_ptr() as usize, base + words * size_of::<usize>());
    assert_eq!(frames.regions.as_ptr() as usize, base + table_offset);
    assert_eq!(&*frames.regions, &[first, highest, 0]);
    assert_eq!(frames.refs.len(), PAGES);
    assert_eq!(frames.available(), PAGES - metadata_pages);
    for index in 0..metadata_pages {
        assert_eq!(frames.free[index / WORD_BITS] & (1usize << (index % WORD_BITS)), 0);
        assert_eq!(frames.refs[index], 0);
    }

    // Exercise real reference ownership and then exhaust and restore the
    // ordinary frames, independently checking every returned address.
    let frame = frames.alloc().unwrap();
    let address = frame.address();
    assert_eq!(address, base + metadata_pages*PAGE);
    assert_eq!(frames.retain(address), Some(()));
    assert_eq!(frames.references(address), Some(2));
    frames.release(frame);
    assert_eq!(frames.references(address), Some(1));
    frames.release(unsafe { Frame::from_owned_address(address) });
    assert_eq!(frames.references(address), None);
    let mut held = Vec::new();
    for index in first + metadata_pages..highest {
        let frame = frames.alloc().expect("remaining ordinary frame");
        assert_eq!(frame.address(), index*PAGE);
        assert_eq!(frames.references(frame.address()), Some(1));
        held.push(frame);
    }
    assert!(frames.alloc().is_none());
    assert_eq!(frames.available(), 0);
    for frame in held { frames.release(frame); }
    assert_eq!(frames.available(), PAGES - metadata_pages);
    drop(frames);
}


// Explicit CPU width for pure bootstrap placement models, independent of
// host CPUID. The production preflight must accept the exact bytes first.
// Only the test owns this token; no synthetic physical address is touched.
fn bootstrapMetadataCandidate(entries: &[(u32, u64, u64, u64)], pages: usize) -> Option<usize> {
    let stride = 48;
    let map = uefiGeometry(stride, entries);
    let before = map.clone();
    let gop = GopPages::new(0xe0000000, 640, 480, 640, 1).unwrap();
    assert_eq!(validate_uefi_map(&map, stride, Some(36), Some(gop)), Ok(()));
    let validated = ValidatedUefiMap { map: &map, stride };
    let selected = validated.metadata_start(pages);
    assert_eq!(map, before);
    selected
}

#[test]
fn bootstrapMetadataPreservesLastLowFrameWhenAnAlternativeExists() {
    let limit = 1u64 << 32;
    let boundary = limit as usize / PAGE;
    let low = (7, limit - 4*PAGE as u64, 4, 8);
    let high = (7, limit + 0x200000, 4, 8);
    assert_eq!(bootstrapMetadataCandidate(&[low, high], 4), Some(high.1 as usize / PAGE));
    // No individual high descriptor fits, but an equivalent chain does.
    // Separate it from low RAM to require an entirely high placement.
    let a = (7, limit + 8*PAGE as u64, 2, 8);
    let b = (7, limit + 10*PAGE as u64, 2, 8);
    for entries in [[low, a, b], [low, b, a]] {
        assert_eq!(bootstrapMetadataCandidate(&entries, 4), Some(boundary+8));
    }
    // Even adjacent physical pages across 4 GiB are no longer virtually
    // contiguous after the permanent mapping. Keep metadata entirely high.
    let a = (7, limit, 2, 8);
    let b = (7, limit + 2*PAGE as u64, 2, 8);
    for entries in [[low, a, b], [low, b, a]] {
        assert_eq!(bootstrapMetadataCandidate(&entries, 4), Some(boundary));
    }
    // The only admitted low page is the last legal 32-bit CR3 page.
    // The original placement spans it; shifting one page suffices.
    let crossing = (7, limit - PAGE as u64, 6, 8);
    assert_eq!(bootstrapMetadataCandidate(&[crossing], 4), Some(boundary));
    let edge = (7, limit - PAGE as u64, 1, 8);
    let c = (7, limit, 3, 8);
    let d = (7, limit + 3*PAGE as u64, 3, 8);
    assert_eq!(bootstrapMetadataCandidate(&[d, edge, c], 4), Some(boundary));
}

#[test]
fn bootstrapMetadataKeepsExistingPlacementAndDoesNotInventLowRam() {
    let limit = 1u64 << 32;
    let boundary = limit as usize / PAGE;
    let low = (7, 0x100000, 6, 8);
    let high = (7, limit, 6, 8);
    assert_eq!(bootstrapMetadataCandidate(&[low, high], 4), Some(0x100));
    assert_eq!(bootstrapMetadataCandidate(&[low], 4), Some(0x100));
    let other_low = (7, limit - PAGE as u64, 1, 8);
    assert_eq!(bootstrapMetadataCandidate(&[low, other_low], 6), Some(0x100));
    // High RAM alone cannot provide a 32-bit root, and an exactly sized
    // low region cannot leave a page. Preserve the prior failure path.
    assert_eq!(bootstrapMetadataCandidate(&[high], 6), Some(boundary));
    assert_eq!(bootstrapMetadataCandidate(&[low], 6), Some(0x100));
    // The replacement cannot bridge a hole, different attributes, or
    // a non-allocatable region merely to preserve a low frame.
    let low = (7, limit - 4*PAGE as u64, 4, 8);
    let a = (7, limit, 2, 8);
    for b in [(7, limit + 3*PAGE as u64, 2, 8),
              (7, limit + 2*PAGE as u64, 2, 9),
              (0, limit + 2*PAGE as u64, 2, 8),
              (7, limit + 2*PAGE as u64, 2, 8 | (1u64 << 63))] {
        // Keep the low region separate so a valid chain can't form
        // between it and the first high descriptor.
        let a = (a.0, a.1 + 8*PAGE as u64, a.2, a.3);
        let b = (b.0, b.1 + 8*PAGE as u64, b.2, b.3);
        assert_eq!(bootstrapMetadataCandidate(&[low, a, b], 4), Some(boundary-4));
    }
}

#[test]
fn bootstrapMetadataModelLeavesActualConstrainedAllocatorAnEligibleFrame() {
    let boundary = (1usize << 32) / PAGE;
    let highest = boundary + 1024;
    let bytes = highest.div_ceil(WORD_BITS)*size_of::<usize>() + highest*size_of::<u16>();
    let pages = bytes.div_ceil(PAGE);
    assert!(pages > 512 && pages < 1024);
    // A realistic metadata size exhausts the entire first low region.
    // Place metadata in the adjacent high chain without spanning the VA
    // discontinuity, leaving the constrained bootstrap root available.
    let entries = [
        (7, ((boundary-pages)*PAGE) as u64, pages as u64, 8),
        (7, ((boundary+512)*PAGE) as u64, 512, 8),
        (7, (boundary*PAGE) as u64, 512, 8),
    ];
    let start = bootstrapMetadataCandidate(&entries, pages).unwrap();
    assert_eq!(start, boundary);
    let map = uefiGeometry(40, &entries);
    let free: Vec<_> = map.chunks_exact(40).filter_map(ram)
        .flat_map(|(first,end)| first..end)
        .filter(|&page| !(start..start+pages).contains(&page)).collect();
    // Real bitmap/refcount allocation on host-backed arrays only. Do not
    // zero or dereference the modeled physical frames.
    withFree(&free, |frames| {
        let initial = frames.available();
        let first = frames.alloc().unwrap();
        let second = frames.alloc().unwrap();
        frames.release(first);
        frames.release(second);
        assert_eq!(frames.available(), initial);
        let root = frames.alloc_below(u32::MAX as u64).unwrap();
        assert_eq!(root.address(), (boundary-pages)*PAGE);
        assert_eq!(frames.references(root.address()), Some(1));
        frames.release(root);
        assert_eq!(frames.available(), initial);
    });
}

#[test]
fn sparsePhysicalMapPacksOnlyAdmittedPagesAndNeverBridgesHoles() {
    use core::ffi::c_void;
    extern "C" {
        fn mmap(addr:*mut c_void,len:usize,prot:i32,flags:i32,fd:i32,offset:i64)->*mut c_void;
        fn munmap(addr:*mut c_void,len:usize)->i32;
    }
    const PAGES: usize = 16;
    struct Region(*mut c_void);
    impl Drop for Region {
        fn drop(&mut self) { unsafe { munmap(self.0,PAGES*PAGE); } }
    }
    let memory = unsafe { mmap(ptr::null_mut(), PAGES*PAGE, 3, 0x22|0x40, -1, 0) };
    assert_ne!(memory as usize, usize::MAX);
    let region = Region(memory);
    let low = region.0 as usize;
    let high = 1usize << 39;
    // Only low RAM is actually backed by writable host memory. The high
    // ranges model valid PFNs; no allocation in them is zeroed or dereferenced.
    let entries = [
        (7, low as u64, PAGES as u64, 8),
        (7, (high+3*PAGE) as u64, 3, 0),
        (7, (high+7*PAGE) as u64, 2, 8),
        (7, high as u64, 3, 8),
    ];
    let map = uefiGeometry(48, &entries);
    assert_eq!(validate_uefi_map(&map,48,Some(52),None),Ok(()));
    let validated = ValidatedUefiMap { map:&map, stride:48 };
    let layout = validated.metadata_layout().unwrap();
    assert_eq!(layout.pages, PAGES+8);
    assert_eq!(layout.words, 1);
    assert_eq!(layout.metadata_pages, 1);
    assert_eq!(layout.region_words, 9);
    assert_eq!(validated.metadata_start(layout.metadata_pages), Some(low/PAGE));
    let mut frames = unsafe { Frames::from_uefi(validated) }.unwrap();
    assert_eq!(&*frames.regions,&[
        low/PAGE, low/PAGE+PAGES, 0,
        high/PAGE, high/PAGE+6, PAGES,
        high/PAGE+7, high/PAGE+9, PAGES+6,
    ]);
    let initial = frames.available();
    assert_eq!(initial,PAGES+7);
    let preferred=frames.alloc_user_frame().unwrap();
    assert_eq!(preferred.address(),high);
    assert_eq!(frames.references(high),Some(1));
    frames.release(preferred);
    assert_eq!(frames.available(),initial);

    assert!(frames.retain(high+6*PAGE).is_none());
    assert!(frames.references(high+6*PAGE).is_none());
    let before=(frames.free.to_vec(),frames.refs.to_vec(),frames.next_word,initial);
    assert!(frames.alloc_contiguous(7,PAGE,high as u64,(high+9*PAGE-1) as u64).is_none());
    assert_eq!((frames.free.to_vec(),frames.refs.to_vec(),frames.next_word,frames.available()),before);
    // The high range crosses an adjacent descriptor boundary, but not a hole.
    let range=frames.alloc_contiguous(6,PAGE,high as u64,(high+6*PAGE-1) as u64).unwrap();
    assert_eq!(range.address(),high);
    assert_eq!(range.page_count(),6);
    assert_eq!(frames.retain(high+2*PAGE),Some(()));
    frames.release_range(range);
    assert_eq!(frames.references(high+2*PAGE),Some(1));
    frames.release(unsafe { Frame::from_owned_address(high+2*PAGE) });
    assert_eq!(frames.available(),initial);
    let aligned=frames.alloc_contiguous(2,8*PAGE,high as u64,(high+9*PAGE-1) as u64).unwrap();
    assert_eq!(aligned.address(),high);
    frames.release_range(aligned);
    let low_frame=frames.alloc_below(u32::MAX as u64).unwrap();
    assert_eq!(low_frame.address(),low+PAGE);
    frames.release(low_frame);
    let expected:Vec<_>=(1..PAGES).map(|i|low+i*PAGE)
        .chain((0..6).map(|i|high+i*PAGE))
        .chain((7..9).map(|i|high+i*PAGE)).collect();
    let mut held=Vec::new();
    for address in expected {
        let frame=frames.alloc().unwrap();
        assert_eq!(frame.address(),address);
        assert_eq!(frames.references(address),Some(1));
        held.push(frame);
    }
    assert!(frames.alloc().is_none());
    for frame in held.into_iter().rev() { frames.release(frame); }
    assert_eq!((frames.free.to_vec(),frames.refs.to_vec(),frames.next_word,frames.available()),before);
}
