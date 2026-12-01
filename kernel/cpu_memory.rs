//! Adopt the firmware memory-type policy on each processor before it
//! participates in kernel work. INIT can leave an AP in cache no-fill mode
//! even though the BSP uses normal caching. The serialized INIT/SIPI
//! bring-up installs the immutable BSP policy on each not-yet-online AP.
//! This is not a runtime memory-type change; the already initialized CPUs
//! keep their policy. Runtime MTRR/PAT changes require a separate rendezvous.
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
// Architectural variable pairs start at 0x200; never let an untrusted
// count address the fixed-range MSRs beginning at 0x250.
const MAX_VARIABLE:usize=40;
const FIXED:[u32;11]=[0x250,0x258,0x259,0x268,0x269,0x26a,0x26b,0x26c,0x26d,0x26e,0x26f];
const VARIABLE_START:usize=3+FIXED.len();
pub(crate) const SLOTS:usize=VARIABLE_START+2*MAX_VARIABLE;

const ZERO:AtomicU64=AtomicU64::new(0);
static BSP_MODE:AtomicU64=ZERO;
static BSP_WIDTH:AtomicU64=ZERO;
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
    let count=variable_count(cap)?;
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

fn variable_count(cap:u64)->Result<usize,Error> {
    let n=(cap&0xff) as usize;
    if n>MAX_VARIABLE {Err(b"variable MTRR count overlaps other MSRs")} else {Ok(n)}
}

fn memory_type(value:u64,wc:bool)->bool {
    matches!(value,0|4|5|6) || (wc && value==1)
}

/// Validate every value that could be programmed on this AP *before* the
/// first write. Inactive pairs are normalized, and unknown or incompatible
/// capabilities are never used as a destination for firmware MSR values.
pub(crate) fn validate_restore(features:u32,width:u8,cap:u64,
                               target:impl Fn(usize)->u64)->Result<(),Error> {
    if features&MSR==0 || u64::from(features&(MTRR|PAT))!=target(0) {
        return Err(b"AP memory-type capabilities differ");
    }
    if !(32..=52).contains(&width) {return Err(b"invalid CPU physical address width");}
    if features&PAT!=0 {
        if target(1).to_le_bytes().iter().any(|&t|!matches!(t,0|1|4|5|6|7)) {
            return Err(b"unsupported BSP PAT encoding");
        }
    }
    if features&MTRR==0 || target(2)&MTRR_ENABLE==0 {return Ok(());}
    let count=variable_count(cap)?;
    let def=target(2);
    let wc=cap&(1<<10)!=0;
    if def&!0xcff!=0 || !memory_type(def&0xff,wc) {
        return Err(b"unsupported BSP default memory type");
    }
    if def&MTRR_FIXED!=0 {
        if cap&(1<<8)==0 {return Err(b"AP lacks fixed MTRRs");}
        for i in 0..FIXED.len() {
            if target(3+i).to_le_bytes().iter().any(|&t|!memory_type(u64::from(t),wc)) {
                // Vendor-specific fixed DRAM attributes require their own
                // coordinated SYSCFG/IORR handling, not generic WRMSR.
                return Err(b"unsupported BSP fixed MTRR encoding");
            }
        }
    }
    let address=((1u64<<width)-1)&!0xfff;
    for i in 0..MAX_VARIABLE {
        let base=target(VARIABLE_START+2*i);
        let mask=target(VARIABLE_START+2*i+1);
        if mask==0 {continue;}
        let size=((!mask)&address)+4096;
        if i>=count || mask&MTRR_VALID==0 || mask&!(address|MTRR_VALID)!=0 ||
           base&!(address|0xff)!=0 || !memory_type(base&0xff,wc) ||
           !size.is_power_of_two() || base&address&(size-1)!=0 {
            return Err(b"BSP variable MTRR incompatible with AP");
        }
    }
    Ok(())
}

/// The caller already holds this not-yet-online AP in no-fill mode and
/// has validated the immutable snapshot. Keep all MTRRs disabled until
/// the caller flushes again, then restore the default MSR (including E).
/// Each mask is invalidated before changing its base; extra AP pairs
/// cannot retain an active range. No reserved or absent MSR is written.
pub(crate) fn program_types(features:u32,width:u8,cap:u64,current_def:u64,
    change_mtrr:bool,change_pat:bool,target:impl Fn(usize)->u64,
    mut write:impl FnMut(u32,u64))->Result<(),Error> {
    validate_restore(features,width,cap,&target)?;
    if (change_mtrr && features&MTRR==0) || (change_pat && features&PAT==0) {
        return Err(b"memory-type update without capability");
    }
    // Do not disable a matching MTRR policy merely because PAT differs:
    // some MSRs may be shared by sibling logical processors.
    if change_mtrr {
        write(0x2ff,current_def&!MTRR_ENABLE);
        let def=target(2);
        if def&MTRR_ENABLE!=0 {
            if def&MTRR_FIXED!=0 {
                for (i,index) in FIXED.iter().enumerate() {write(*index,target(3+i));}
            }
            for i in 0..(cap&0xff) as usize {
                let index=0x200+2*i as u32;
                let mask=target(VARIABLE_START+2*i+1);
                write(index+1,0);
                if mask!=0 {
                    write(index,target(VARIABLE_START+2*i));
                    write(index+1,mask);
                }
            }
        }
    }
    if change_pat {write(0x277,target(1));}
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

unsafe fn physical_width()->Result<u8,Error> {
    if __cpuid(0x8000_0000).eax<0x8000_0008 {return Err(b"CPU physical width unavailable");}
    let width=(__cpuid(0x8000_0008).eax&255) as u8;
    if !(32..=52).contains(&width) {return Err(b"invalid CPU physical address width");}
    Ok(width)
}

unsafe fn flush() {
    asm!("wbinvd",options(nostack));
    let root:u64;
    asm!("mov {}, cr3",out(reg) root,options(nostack));
    asm!("mov cr3, {}",in(reg) root,options(nostack));
}

unsafe fn write_msr(index:u32,value:u64) {
    asm!("wrmsr",in("ecx") index,in("eax") value as u32,
         in("edx") (value>>32) as u32,options(nostack));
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
    BSP_WIDTH.store(u64::from(physical_width()?),Ordering::Relaxed);
    observe(__cpuid(1).edx,|index|read_msr(index),|slot,value|{
        BSP_POLICY[slot].store(value,Ordering::Relaxed);
        Ok(())
    })?;
    BSP_MODE.store(cache,Ordering::Relaxed);
    READY.store(true,Ordering::Release);
    Ok(())
}

/// Called with the AP's IDT/TSS installed during serialized INIT/SIPI.
/// The BSP waits for completion before launching another AP. No user
/// thread, local timer, or local NMI route has been enabled on this AP.
pub(crate) unsafe fn initialize_ap()->Result<(),Error> {
    if !READY.load(Ordering::Acquire) {return Err(b"BSP memory policy unavailable");}
    let features=__cpuid(1).edx;
    let width=physical_width()?;
    if u64::from(width)!=BSP_WIDTH.load(Ordering::Relaxed) {
        return Err(b"AP physical address width differs from BSP");
    }
    let target=|slot:usize| BSP_POLICY[slot].load(Ordering::Relaxed);
    let mut first=None;
    let mut change_mtrr=false;
    let mut change_pat=false;
    observe(features,|index|read_msr(index),|slot,value|{
        if target(slot)!=value {
            if first.is_none() {first=Some((slot,value,target(slot)));}
            change_mtrr|=slot>=2;
            change_pat|=slot==1;
        }
        Ok(())
    })?;
    let old=read_cr0();
    let bsp=BSP_MODE.load(Ordering::Relaxed);
    let change=transition(old,bsp)?;
    if first.is_none() && change.is_none() {return Ok(());}
    let flags:u64;
    let cr4:u64;
    asm!("pushfq","pop {}",out(reg) flags);
    asm!("mov {}, cr4",out(reg) cr4,options(nostack));
    if flags&(1<<9)!=0 || cr4&((1<<7)|(1<<17))!=0 {
        return Err(b"AP cache transition outside bootstrap context");
    }
    let cap=if features&MTRR!=0 {read_msr(0xfe)} else {0};
    if let Some((slot,actual,expected))=first {
        validate_restore(features,width,cap,target)?;
        // General hardware diagnostic: distinguish actual policy differences,
        // not a test-specific rendezvous. Emit outside the transition.
        let msr=match slot {
            1=>0x277,
            2=>0x2ff,
            3..=13=>FIXED[slot-3],
            n if n>=VARIABLE_START=>0x200+(n-VARIABLE_START) as u32,
            _=>return Err(b"AP memory-type capabilities differ"),
        };
        let line=crate::tsc::Diagnostic::formatted(format_args!(
            "AP MEMORY POLICY MSR={:08x} OLD={:016x} BSP={:016x}",msr,actual,expected));
        crate::serial(line.bytes());
        crate::serial(b"\r\n");
    }
    // Never change the policy of a running CPU. The existing AP startup
    // path is the only caller and the BSP is waiting for this processor.
    let no_fill=(old|CD)&!NW;
    let next=(old&!(CD|NW))|bsp;
    asm!("mov cr0, {}",in(reg) no_fill,options(nostack));
    flush();
    if first.is_some() {
        let def=if features&MTRR!=0 {read_msr(0x2ff)} else {0};
        program_types(features,width,cap,def,change_mtrr,change_pat,target,
                      |index,value|write_msr(index,value))?;
        flush();
        if change_mtrr {write_msr(0x2ff,target(2));}
        flush();
        // Compare the entire effective standard policy, not just the
        // first differing field, before permitting normal cache filling.
        observe(features,|index|read_msr(index),|slot,value|{
            if target(slot)!=value {return Err(b"AP memory-type restoration readback mismatch");}
            Ok(())
        })?;
    }
    asm!("mov cr0, {}",in(reg) next,options(nostack));
    if read_cr0()!=next {return Err(b"AP cache control readback mismatch");}
    Ok(())
}
