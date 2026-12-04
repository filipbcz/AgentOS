//! Local APIC transport. Physical local ICR destinations and external
//! interrupt destinations are deliberately independent.
use core::{arch::{asm,x86_64::__cpuid},ptr};
type Error = &'static [u8];

const GLOBAL_ENABLE: u64 = 1 << 11;
const EXTENDED: u64 = 1 << 10;
const BSP: u64 = 1 << 8;
const MODE: u64 = GLOBAL_ENABLE | EXTENDED;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Mode { XApic, X2Apic }

pub(crate) fn inherited(base:u64, apic:bool, msr:bool, x2:bool) -> Result<Mode,Error> {
    if !apic || !msr { return Err(b"missing APIC or MSR"); }
    match base & MODE {
        GLOBAL_ENABLE => Ok(Mode::XApic),
        MODE if x2 => Ok(Mode::X2Apic),
        _ => Err(b"disabled, invalid or unsupported local APIC mode"),
    }
}

// KVM implements physical x2APIC delivery of compatibility-format external
// interrupts without native interrupt remapping. This is a virtual platform
// contract, not a general consequence of CPUID x2APIC or low physical IDs.
pub(crate) fn kvm_compat(hypervisor:bool, max:u32, ebx:u32, ecx:u32, edx:u32) -> bool {
    hypervisor && max >= 0x4000_0001 &&
        (ebx,ecx,edx)==(0x4b4d564b,0x564b4d56,0x0000004d)
}

pub(crate) fn choose(current:Mode,x2:bool,external_compat:bool) -> Result<Mode,Error> {
    if external_compat && x2 { return Ok(Mode::X2Apic); }
    if current==Mode::X2Apic { return Err(b"x2APIC external IRQ routing requires interrupt remapping"); }
    Ok(Mode::XApic)
}

pub(crate) fn transition(base:u64,current:Mode,target:Mode,x2:bool) -> Result<u64,Error> {
    match (current,target) {
        (Mode::XApic,Mode::XApic)|(Mode::X2Apic,Mode::X2Apic) => Ok(base),
        (Mode::XApic,Mode::X2Apic) if x2 => Ok(base|EXTENDED),
        _ => Err(b"unsupported local APIC mode transition"),
    }
}

// The ICR is a physical-unicast command. Never encode a broadcast or allow
// arbitrary reserved bits from a caller. INIT/SIPI and fixed delivery only.
pub(crate) fn icr(mode:Mode,id:u32,command:u32) -> Result<u64,Error> {
    if !matches!(command,0x10..=0xff|0xc500|0x4600..=0x46ff) {
        return Err(b"invalid local APIC ICR command");
    }
    match mode {
        Mode::XApic if id<255 => Ok((u64::from(id)<<56)|u64::from(command)),
        Mode::X2Apic if id!=u32::MAX => Ok((u64::from(id)<<32)|u64::from(command)),
        _ => Err(b"unaddressable or broadcast local APIC destination"),
    }
}

unsafe fn read_msr(index:u32) -> u64 {
    let (lo,hi):(u32,u32);
    asm!("rdmsr",in("ecx") index,out("eax") lo,out("edx") hi,options(nostack));
    u64::from(lo)|(u64::from(hi)<<32)
}
unsafe fn write_msr(index:u32,value:u64) {
    asm!("wrmsr",in("ecx") index,in("eax") value as u32,in("edx") (value>>32) as u32,options(nostack));
}

unsafe fn caps() -> Result<(u64,Mode,bool),Error> {
    let leaf=__cpuid(1);
    let apic=leaf.edx&(1<<9)!=0;
    let msr=leaf.edx&(1<<5)!=0;
    let x2=leaf.ecx&(1<<21)!=0;
    if !apic || !msr { return Err(b"missing APIC or MSR"); }
    let base=read_msr(0x1b);
    Ok((base,inherited(base,apic,msr,x2)?,x2))
}

#[derive(Clone,Copy)]
pub(crate) enum LocalApic { XApic(usize), X2Apic }
impl LocalApic {
    fn mode(self)->Mode { match self { Self::XApic(_)=>Mode::XApic,Self::X2Apic=>Mode::X2Apic } }
    pub(crate) unsafe fn select(address:usize)->Result<Self,Error> {
        let (base,current,x2)=caps()?;
        if base&BSP==0 { return Err(b"boot CPU not BSP"); }
        if current==Mode::XApic && (base&!0xfff)!=address as u64 { return Err(b"xAPIC base differs from MADT"); }
        let leaf=__cpuid(1);
        let compat=if leaf.ecx&(1<<31)!=0 {
            let h=__cpuid(0x4000_0000);
            kvm_compat(true,h.eax,h.ebx,h.ecx,h.edx)
        } else { false };
        let selected=choose(current,x2,compat)?;
        let result=match selected { Mode::XApic=>Self::XApic(address),Mode::X2Apic=>Self::X2Apic };
        result.configure(true)?;
        Ok(result)
    }
    // INIT preserves each processor's APIC mode. An AP may therefore still
    // have the firmware's xAPIC state when the BSP already uses x2APIC.
    // Verify the actual readback on *this* processor before any APIC access.
    pub(crate) unsafe fn configure(self,bsp:bool)->Result<(),Error> {
        let (base,current,x2)=caps()?;
        if (base&BSP!=0)!=bsp { return Err(b"local APIC BSP/AP role mismatch"); }
        if let Self::XApic(address)=self {
            if base&!0xfff!=address as u64 { return Err(b"xAPIC base differs from MADT"); }
        }
        let next=transition(base,current,self.mode(),x2)?;
        if next!=base { write_msr(0x1b,next); }
        let (actual,mode,_)=caps()?;
        if actual!=next || mode!=self.mode() { return Err(b"local APIC mode readback mismatch"); }
        Ok(())
    }
    pub(crate) unsafe fn base(self)->u64 { read_msr(0x1b) }
    pub(crate) unsafe fn read(self,offset:usize)->u32 {
        match self {
            Self::XApic(address)=>ptr::read_volatile((address+offset) as *const u32),
            Self::X2Apic=>read_msr(0x800+(offset as u32>>4)) as u32,
        }
    }
    pub(crate) unsafe fn write(self,offset:usize,value:u32) {
        match self {
            Self::XApic(address)=>ptr::write_volatile((address+offset) as *mut u32,value),
            Self::X2Apic=>write_msr(0x800+(offset as u32>>4),u64::from(value)),
        }
    }
    pub(crate) unsafe fn id(self)->u32 {
        let id=self.read(0x20);
        match self { Self::XApic(_)=>id>>24,Self::X2Apic=>id }
    }
    pub(crate) unsafe fn pending(self)->bool {
        // Delivery Status is not defined in the x2APIC ICR.
        matches!(self,Self::XApic(_)) && self.read(0x300)&(1<<12)!=0
    }
    pub(crate) unsafe fn dispatch(self,id:u32,command:u32)->Result<(),Error> {
        let value=icr(self.mode(),id,command)?;
        match self {
            Self::XApic(_)=>{
                self.write(0x310,(value>>32) as u32);
                self.write(0x300,value as u32);
            }
            Self::X2Apic=>{
                // Intel SDM: x2APIC WRMSR is not generally serializing.
                // Order earlier stores (mailbox, queue) before the IPI.
                asm!("mfence","lfence",options(nostack));
                write_msr(0x830,value);
            }
        }
        Ok(())
    }
}
