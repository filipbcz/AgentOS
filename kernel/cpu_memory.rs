//! Adopt the firmware memory-type policy on each processor before it
//! participates in kernel work. INIT can leave an AP in cache no-fill mode
//! even though the BSP uses normal caching. Do not rewrite MTRRs/PAT on a
//! live SMP machine: a different effective policy requires a coordinated
//! all-CPU memory-type transition, not a local WRMSR.
use core::{arch::{asm,x86_64::__cpuid},sync::atomic::{AtomicBool,AtomicU64,Ordering}};

type Error = &'static [u8];
const MSR:u32=1<<5;
const MTRR:u32=1<<12;
const PAT:u32=1<<16;
const CD:u64=1<<30;
const NW:u64=1<<29;
const MTRR_ENABLE:u64=1<<11;
const MTRR_FIXED:u64=1<<10;
const MTRR_VALID:u64=1<<11;
const MAX_VARIABLE:usize=255;
const FIXED:[u32;11]=[0x250,0x258,0x259,0x268,0x269,0x26a,0x26b,0x26c,0x26d,0x26e,0x26f];
const VARIABLE_START:usize=3+FIXED.len();
pub(crate) const SLOTS:usize=VARIABLE_START+2*MAX_VARIABLE;

const ZERO:AtomicU64=AtomicU64::new(0);
static BSP_MODE:AtomicU64=ZERO;
static BSP_POLICY:[AtomicU64;SLOTS]=[ZERO;SLOTS];
static READY:AtomicBool=AtomicBool::new(false);

/// Enumerate the active architectural policy without reading absent MSRs.
/// Disabled MTRR contents and invalid variable slots have no effect;
/// normalize them rather than treating irrelevant reset bits as changes.
/// No scratch allocation, and the largest index follows MTRRCAP.VCNT.
pub(crate) fn observe(features:u32,mut read:impl FnMut(u32)->u64,
                      mut emit:impl FnMut(usize,u64)->Result<(),Error>)->Result<(),Error> {
    if features&MSR==0 {return Err(b"CPU has no memory-type MSR access");}
    emit(0,u64::from(features&(MTRR|PAT)))?;
    if features&PAT!=0 {emit(1,read(0x277))?;}
    if features&MTRR==0 {return Ok(());}
    let def=read(0x2ff);
    if def&MTRR_ENABLE==0 {emit(2,0)?;return Ok(());}
    // Compare default type, fixed enable and global enable. Ignore
    // reserved bits, but preserve actual active range register values.
    emit(2,def&0xcff)?;
    let cap=read(0xfe);
    if def&MTRR_FIXED!=0 {
        if cap&(1<<8)==0 {return Err(b"enabled fixed MTRRs not supported");}
        for (i,index) in FIXED.iter().enumerate() {emit(3+i,read(*index))?;}
    }
    let count=(cap&0xff) as usize;
    for i in 0..MAX_VARIABLE {
        let mut base=0;
        let mut mask=0;
        if i<count {
            let index=0x200+2*i as u32;
            let raw_mask=read(index+1);
            if raw_mask&MTRR_VALID!=0 {base=read(index);mask=raw_mask;}
        }
        emit(VARIABLE_START+2*i,base)?;
        emit(VARIABLE_START+2*i+1,mask)?;
    }
    Ok(())
}

fn mode(cr0:u64)->Result<u64,Error> {
    let value=cr0&(CD|NW);
    if value==NW {Err(b"invalid CR0 cache mode")} else {Ok(value)}
}

/// Return the non-filling intermediate and final CR0 values. No other
/// control bit (including WP, PE, PG or the FPU configuration) is changed.
pub(crate) fn transition(current:u64,bsp:u64)->Result<Option<(u64,u64)>,Error> {
    let before=mode(current)?;
    let after=mode(bsp)?;
    if before==after {return Ok(None);}
    Ok(Some(((current|CD)&!NW,(current&!(CD|NW))|after)))
}

unsafe fn read_cr0()->u64 {
    let value:u64;
    asm!("mov {}, cr0",out(reg) value,options(nostack));
    value
}

unsafe fn read_msr(index:u32)->u64 {
    let (lo,hi):(u32,u32);
    asm!("rdmsr",in("ecx") index,out("eax") lo,out("edx") hi,options(nostack));
    u64::from(lo)|(u64::from(hi)<<32)
}

/// Called only on the validated BSP, before sending any SIPI. Retained
/// state is immutable after the Release publication.
pub(crate) unsafe fn publish_bsp()->Result<(),Error> {
    if READY.load(Ordering::Relaxed) {return Err(b"BSP memory policy already published");}
    let cache=mode(read_cr0())?;
    observe(__cpuid(1).edx,|index|read_msr(index),|slot,value|{
        BSP_POLICY[slot].store(value,Ordering::Relaxed);
        Ok(())
    })?;
    BSP_MODE.store(cache,Ordering::Relaxed);
    READY.store(true,Ordering::Release);
    Ok(())
}

/// Called with the AP's IDT/TSS installed, before timers, local NMI routes,
/// clock measurements or scheduler participation. Do not enable its caches
/// against a different inherited architectural memory-type policy.
pub(crate) unsafe fn initialize_ap()->Result<(),Error> {
    if !READY.load(Ordering::Acquire) {return Err(b"BSP memory policy unavailable");}
    observe(__cpuid(1).edx,|index|read_msr(index),|slot,value|{
        if BSP_POLICY[slot].load(Ordering::Relaxed)!=value {
            return Err(b"AP memory type policy differs from BSP" as Error);
        }
        Ok(())
    })?;
    let old=read_cr0();
    let bsp=BSP_MODE.load(Ordering::Relaxed);
    if let Some((no_fill,next))=transition(old,bsp)? {
        let flags:u64;
        let cr4:u64;
        let root:u64;
        asm!("pushfq","pop {}",out(reg) flags);
        asm!("mov {}, cr4",out(reg) cr4,options(nostack));
        // AP startup owns this CR3, with interrupts, PGE and PCID disabled.
        if flags&(1<<9)!=0 || cr4&((1<<7)|(1<<17))!=0 {
            return Err(b"AP cache transition outside bootstrap context");
        }
        asm!("mov cr0, {}",in(reg) no_fill,options(nostack));
        asm!("wbinvd",options(nostack));
        asm!("mov {}, cr3",out(reg) root,options(nostack));
        asm!("mov cr3, {}",in(reg) root,options(nostack));
        asm!("mov cr0, {}",in(reg) next,options(nostack));
        if read_cr0()!=next {return Err(b"AP cache control readback mismatch");}
    }
    Ok(())
}
