//! Stable process identities and parent/reaper relationships, independent of
//! the CPU run queue. Every access requires the shared Frames gate. This is
//! lifecycle metadata, not a global runnable queue or scheduling lock.
#![allow(non_snake_case)]

use crate::frames::{Frame, Frames};
use core::{cell::UnsafeCell, ptr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub fPid: usize,
    pub fParent: usize,
    pub fReaper: usize,
    // Zero for ordinary processes; otherwise the never-reused PID of the
    // lifetime-scoped leader. Adoption changes parent, never this identity.
    pub fScope: usize,
    pub fStatus: Option<usize>,
    pub fKillPending: bool,
    pub fCollected: bool,
}

struct Node { fNext: usize, fState: Snapshot }
const _: () = assert!(core::mem::size_of::<Node>() <= 4096);

pub struct Registry { fHead: UnsafeCell<usize> }

// All metadata is protected by the same SharedFrames gate, including reads.
unsafe impl Sync for Registry {}

/// Owns one registry node. The Registry must remain at a stable address until
/// all its entries are released. In the kernel it belongs to permanent Programs.
pub struct Entry { fAddress: usize, fRegistry: *const Registry }

// Moving the sole Entry owner does not access its node. Shared metadata is
// still read/written only under the registry's common Frames gate.
unsafe impl Send for Entry {}

impl Registry {
    pub const fn new() -> Self { Self { fHead: UnsafeCell::new(0) } }

    fn find(&self, aPid: usize) -> Option<*mut Node> {
        let mut pAddress = unsafe { *self.fHead.get() };
        while pAddress != 0 {
            let pNode = crate::ram_map::ramAddress(pAddress) as *mut Node;
            unsafe {
                if (*pNode).fState.fPid == aPid { return Some(pNode); }
                pAddress = (*pNode).fNext;
            }
        }
        None
    }

    fn spawnParent(&self, aParent: usize) -> Result<Snapshot, isize> {
        let pParent = self.find(aParent).ok_or(-3isize)?;
        let pState = unsafe { (*pParent).fState };
        if pState.fStatus.is_some() || pState.fCollected || pState.fKillPending {
            return Err(-3);
        }
        Ok(pState)
    }

    /// One flat lifetime scope per process. Only an unscoped live parent
    /// can create a new scope; ordinary spawn/fork inside it inherits it.
    /// Reject nested creation rather than permitting descendants to escape.
    pub fn validateNewScope(&self, _aFrames: &mut Frames<'_>, aParent: usize)
        -> Result<(), isize>
    {
        if aParent == 0 { return Err(-22); }
        if self.spawnParent(aParent)?.fScope != 0 { return Err(-22); }
        Ok(())
    }

    /// Called only while Frames is exclusively held. The returned entry owns
    /// its allocation; a failed fork/load must release it before unlocking.
    /// The caller guarantees this Registry stays at its current address.
    pub unsafe fn register(&self, aFrames: &mut Frames<'_>, aPid: usize, aParent: usize)
        -> Result<Entry, isize>
    {
        self.registerWithScope(aFrames, aPid, aParent, false)
    }

    /// The same allocation/rollback and shared gate as ordinary registration.
    /// The root of an explicit scope has its own PID as the scope identity.
    pub unsafe fn registerWithScope(&self, aFrames: &mut Frames<'_>,
                                    aPid: usize, aParent: usize, aNewScope: bool)
        -> Result<Entry, isize>
    {
        if aPid == 0 || self.find(aPid).is_some() { return Err(-22); }
        if aNewScope { self.validateNewScope(aFrames, aParent)?; }
        let (pReaper, pScope) = if aParent == 0 { (aPid, 0) } else {
            let pState = self.spawnParent(aParent)?;
            (pState.fReaper, if aNewScope { aPid } else { pState.fScope })
        };
        let pAddress = aFrames.alloc().ok_or(-12isize)?.into_address();
        (crate::ram_map::ramAddress(pAddress) as *mut Node).write(Node {
            fNext: *self.fHead.get(),
            fState: Snapshot { fPid: aPid, fParent: aParent, fReaper: pReaper, fScope: pScope,
                fStatus: None, fKillPending: false, fCollected: false },
        });
        *self.fHead.get() = pAddress;
        Ok(Entry { fAddress: pAddress, fRegistry: self })
    }

    pub fn childAfter(&self, _aFrames: &mut Frames<'_>, aParent: usize, aCursor: usize)
        -> Result<usize, isize>
    {
        let mut pResult = None;
        let mut pAddress = unsafe { *self.fHead.get() };
        while pAddress != 0 {
            let pNode = unsafe { &*(crate::ram_map::ramAddress(pAddress) as *const Node) };
            let pState = pNode.fState;
            if !pState.fCollected && pState.fParent == aParent && pState.fPid > aCursor {
                pResult = Some(pResult.map_or(pState.fPid, |pPid: usize| pPid.min(pState.fPid)));
            }
            pAddress = pNode.fNext;
        }
        pResult.ok_or(-10)
    }

    // A scoped leader's status is retained until every other member has
    // actually left the registry, including remotely retired stacks. The
    // leader itself still follows the ordinary deferred owner reclamation.
    fn scopeHasMembers(&self, aState: Snapshot) -> bool {
        if aState.fScope != aState.fPid { return false; }
        let mut pAddress = unsafe { *self.fHead.get() };
        while pAddress != 0 {
            let pNode = unsafe { &*(crate::ram_map::ramAddress(pAddress) as *const Node) };
            if pNode.fState.fScope == aState.fScope && pNode.fState.fPid != aState.fPid {
                return true;
            }
            pAddress = pNode.fNext;
        }
        false
    }

    fn collectable(&self, aState: Snapshot) -> bool {
        aState.fStatus.is_some() && !self.scopeHasMembers(aState)
    }

    pub fn hasExitedChild(&self, _aFrames: &mut Frames<'_>, aParent: usize) -> bool {
        let mut pAddress = unsafe { *self.fHead.get() };
        while pAddress != 0 {
            let pNode = unsafe { &*(crate::ram_map::ramAddress(pAddress) as *const Node) };
            if !pNode.fState.fCollected && pNode.fState.fParent == aParent &&
               self.collectable(pNode.fState) { return true; }
            pAddress = pNode.fNext;
        }
        false
    }

    pub fn childRunning(&self, _aFrames: &mut Frames<'_>, aParent: usize, aPid: usize) -> bool {
        self.find(aPid).map_or(false, |pNode| unsafe {
            let pState = (*pNode).fState;
            pState.fParent == aParent && !pState.fCollected && !self.collectable(pState)
        })
    }

    pub fn parentOf(&self, _aFrames: &mut Frames<'_>, aPid: usize) -> Option<usize> {
        self.find(aPid).map(|pNode| unsafe { (*pNode).fState.fParent })
    }

    pub fn hasProcesses(&self, _aFrames: &mut Frames<'_>) -> bool {
        unsafe { *self.fHead.get() != 0 }
    }

    pub fn sessionEmpty(&self, _aFrames: &mut Frames<'_>, aReaper: usize) -> bool {
        let mut pAddress = unsafe { *self.fHead.get() };
        while pAddress != 0 {
            let pNode = unsafe { &*(crate::ram_map::ramAddress(pAddress) as *const Node) };
            if pNode.fState.fReaper == aReaper { return false; }
            pAddress = pNode.fNext;
        }
        true
    }

    /// Consuming an exit status never frees a remotely executing stack. The
    /// owner queue reclaims the marked zombie after its switch has completed.
    pub fn collect(&self, _aFrames: &mut Frames<'_>, aParent: usize, aPid: usize)
        -> Result<usize, isize>
    {
        let pNode = self.find(aPid).ok_or(-10isize)?;
        unsafe {
            let pState = (*pNode).fState;
            if pState.fParent != aParent || pState.fCollected { return Err(-10); }
            let pStatus = pState.fStatus.ok_or(-11isize)?;
            if self.scopeHasMembers(pState) { return Err(-11); }
            (*pNode).fState.fCollected = true;
            Ok(pStatus)
        }
    }

    /// Remote termination is a request. Only the task owner closes handles
    /// and publishes the exit status after stopping execution in user mode.
    pub fn requestKill(&self, _aFrames: &mut Frames<'_>, aParent: usize, aPid: usize)
        -> Result<usize, isize>
    {
        if aPid == 0 || aPid == aParent { return Err(-22); }
        let pNode = self.find(aPid).ok_or(-3isize)?;
        unsafe {
            let pState = (*pNode).fState;
            if pState.fCollected { return Err(-3); }
            if pState.fParent != aParent { return Err(-1); }
            if pState.fStatus.is_some() { return Ok(1); }
            (*pNode).fState.fKillPending = true;
            if pState.fScope == pState.fPid { self.closeScope(pState.fScope); }
            Ok(0)
        }
    }

    /// Includes collected zombies awaiting owner-side cleanup. A stopped
    /// session cannot claim its frame baseline while such nodes remain.
    pub fn sessionChildrenRemain(&self, _aFrames: &mut Frames<'_>, aReaper: usize) -> bool {
        let mut pAddress = unsafe { *self.fHead.get() };
        while pAddress != 0 {
            let pNode = unsafe { &*(crate::ram_map::ramAddress(pAddress) as *const Node) };
            if pNode.fState.fReaper == aReaper && pNode.fState.fPid != aReaper { return true; }
            pAddress = pNode.fNext;
        }
        false
    }

    /// End a lifetime scope while holding the same gate as spawn/fork.
    /// Detach and arrange owner-side reclamation of all remaining members,
    /// including adopted and already-collected children. No allocation or
    /// cross-CPU stack access; never consume another scope's processes.
    /// Mark every member before releasing the gate so no new child can
    /// escape through a concurrent registration. Preserve published exits.
    unsafe fn closeScope(&self, aScope: usize) {
        let mut pAddress = *self.fHead.get();
        while pAddress != 0 {
            let pNode = &mut *(crate::ram_map::ramAddress(pAddress) as *mut Node);
            let pState = &mut pNode.fState;
            if pState.fScope == aScope && pState.fPid != aScope {
                pState.fParent = 0;
                pState.fCollected = true;
                pState.fKillPending = pState.fStatus.is_none();
            }
            pAddress = pNode.fNext;
        }
    }

    unsafe fn finish(&self, aAddress: usize, aStatus: usize) {
        let pState = (*(crate::ram_map::ramAddress(aAddress) as *mut Node)).fState;
        if pState.fStatus.is_some() { return; }
        (*(crate::ram_map::ramAddress(aAddress) as *mut Node)).fState.fStatus = Some(aStatus);
        (*(crate::ram_map::ramAddress(aAddress) as *mut Node)).fState.fKillPending = false;
        if pState.fScope == pState.fPid { self.closeScope(pState.fScope); }
        let pReaperAlive = pState.fPid != pState.fReaper && self.find(pState.fReaper)
            .map_or(false, |pRoot| {
                let pRootState = (*pRoot).fState;
                pRootState.fStatus.is_none() && !pRootState.fKillPending && !pRootState.fCollected
            });
        let mut pAddress = *self.fHead.get();
        while pAddress != 0 {
            let pNode = &mut *(crate::ram_map::ramAddress(pAddress) as *mut Node);
            let pChild = &mut pNode.fState;
            if pChild.fPid != pState.fPid {
                if pState.fPid == pState.fReaper && pChild.fReaper == pState.fReaper {
                    pChild.fParent = 0;
                    pChild.fCollected = true;
                    pChild.fKillPending = pChild.fStatus.is_none();
                } else if pChild.fParent == pState.fPid {
                    if pReaperAlive { pChild.fParent = pState.fReaper; }
                    else {
                        pChild.fParent = 0;
                        pChild.fCollected = true;
                        pChild.fKillPending = pChild.fStatus.is_none();
                    }
                }
            }
            pAddress = pNode.fNext;
        }
    }
}

impl Entry {
    pub fn snapshot(&self, _aFrames: &mut Frames<'_>) -> Snapshot {
        unsafe { (*(crate::ram_map::ramAddress(self.fAddress) as *const Node)).fState }
    }
    pub fn finish(&self, _aFrames: &mut Frames<'_>, aStatus: usize) {
        unsafe { (*self.fRegistry).finish(self.fAddress, aStatus); }
    }
    pub fn release(self, aFrames: &mut Frames<'_>) {
        unsafe {
            let pRegistry = &*self.fRegistry;
            let mut pLink = pRegistry.fHead.get();
            while *pLink != self.fAddress {
                assert_ne!(*pLink, 0, "process registry owner mismatch");
                pLink = ptr::addr_of_mut!((*(crate::ram_map::ramAddress(*pLink) as *mut Node)).fNext);
            }
            *pLink = (*(crate::ram_map::ramAddress(self.fAddress) as *const Node)).fNext;
            aFrames.release(Frame::from_owned_address(self.fAddress));
        }
    }
}
