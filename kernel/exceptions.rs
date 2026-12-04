use crate::{frames::Frames, serial};
use core::{arch::global_asm, ptr};

global_asm!(include_str!("traps.S"));
extern "C" {
    // Signed offsets from the table itself, independent of the load address.
    static vectors: [i32; 32];
    fn timer_gate();
    fn serial_gate();
    fn keyboard_gate();
    fn reschedule_gate();
    fn msi_gate();
    fn msix_gate();
    fn spurious_gate();
    fn load_descriptors(gdt: &Descriptor, idt: &Descriptor);
}

#[repr(C, packed)]
struct Descriptor { limit: u16, base: u64 }

pub struct Descriptors { gdt: usize, idt: usize }

impl Descriptors {
    pub unsafe fn new(frames: &mut Frames<'_>) -> Option<Self> {
        let idt = frames.alloc_zeroed()?;
        let Some(gdt) = frames.alloc_zeroed() else {
            frames.release(idt); return None;
        };
        let Some(emergency) = crate::stack::KernelStack::allocate(frames) else {
            frames.release(gdt); frames.release(idt); return None;
        };
        // NMI can interrupt SYSCALL before RSP has left userspace, or
        // interrupt a kernel stack fault. Do not share #DF's IST1.
        let Some(nmi) = crate::stack::KernelStack::allocate(frames) else {
            emergency.release(frames); frames.release(gdt); frames.release(idt); return None;
        };
        let idt = crate::ram_map::ramAddress(idt.into_address());
        let gdt = crate::ram_map::ramAddress(gdt.into_address());
        let emergency_top = emergency.into_top();
        let nmi_top = nmi.into_top();
        // GDT and the 104-byte long-mode TSS share a permanently owned frame.
        let tss = gdt + 64;
        ptr::write_unaligned((tss + 36) as *mut u64, emergency_top as u64); // IST1 #DF
        ptr::write_unaligned((tss + 44) as *mut u64, nmi_top as u64); // IST2 NMI
        ptr::write_unaligned((tss + 102) as *mut u16, 104); // no I/O bitmap
        let slots = gdt as *mut u64;
        slots.add(1).write(0x00af9b000000ffff);
        slots.add(2).write(0x00cf93000000ffff);
        let base = tss as u64;
        slots.add(3).write(103 | ((base & 0xffffff) << 16) | (0x89 << 40) |
                           (((base >> 24) & 255) << 56));
        slots.add(4).write(base >> 32);
        slots.add(5).write(0x00cff3000000ffff); // DPL3 data
        slots.add(6).write(0x00affb000000ffff); // DPL3 long-mode code
        let install_gate = |i: usize, addr: u64| {
            let gate = (idt as *mut u64).add(2*i);
            let ist = match i { 8 => 1u64, 2 => 2, _ => 0 };
            gate.write((addr & 0xffff) | (8 << 16) | (ist << 32) | (0x8e << 40) |
                       ((addr & 0xffff0000) << 32));
            gate.add(1).write(addr >> 32);
        };
        let table = ptr::addr_of!(vectors) as usize;
        for (i, &offset) in vectors.iter().enumerate() {
            install_gate(i, table.wrapping_add_signed(offset as isize) as u64);
        }
        install_gate(0xe0, timer_gate as usize as u64);
        install_gate(crate::tty::VECTOR as usize, serial_gate as usize as u64);
        install_gate(crate::tty::KEYBOARD_VECTOR as usize, keyboard_gate as usize as u64);
        install_gate(0xe3, reschedule_gate as usize as u64);
        install_gate(crate::pci_irq::MSI as usize, msi_gate as usize as u64);
        install_gate(crate::pci_irq::MSIX as usize, msix_gate as usize as u64);
        install_gate(0xff, spurious_gate as usize as u64);
        Some(Self { gdt, idt })
    }

    pub unsafe fn load(&self) {
        load_descriptors(&Descriptor { limit: 55, base: self.gdt as u64 },
                         &Descriptor { limit: 4095, base: self.idt as u64 });
    }
    pub fn rsp0_slot(&self) -> usize { self.gdt + 64 + 4 }
}

#[repr(C)]
struct Trap {
    vector: u64, error: u64, rip: u64, cs: u64, rflags: u64,
    rsp: u64, ss: u64,
}
const _: () = assert!(core::mem::size_of::<Trap>() == 7 * 8);

pub(super) unsafe fn hex(value: u64) {
    let mut digits = [b'0'; 16];
    for (i, d) in digits.iter_mut().enumerate() {
        *d = b"0123456789abcdef"[((value >> (60 - i*4)) & 15) as usize];
    }
    serial(&digits);
}

#[no_mangle]
unsafe extern "C" fn dispatch_exception(trap: &Trap, cr2: u64) -> usize {
    if trap.cs & 3 == 3 && matches!(trap.vector, 0 | 1 | 3..=7 | 10..=14 | 16 | 17 | 19 | 21) {
        // The pager checks the complete hardware error code and region
        // permissions before handling a demand page or an explicit COW leaf.
        // Protection/guard faults still terminate only the offending task.
        // A successfully paged-in instruction still cannot return through
        // IRETQ with an invalid saved RSP. Keep the actual original vector,
        // error and address on the terminating path.
        if trap.vector == 14 && crate::paging::retryUserPageFault(trap.rsp as usize,
            || unsafe { crate::smp::userPageFault(cr2 as usize, trap.error) }) {
            return 0; // IRETQ retries the faulting user instruction
        }
        return crate::smp::user_fault(trap.vector, trap.error, cr2);
    }
    // A fatal CPU exception can interrupt a normal UART write or any
    // kernel lock holder. Use exactly the same emergency sink as panic,
    // without depending on the interrupted thread or another CPU.
    crate::emit_fatal(format_args!("{}", crate::fatal_report::Exception {
        vector: trap.vector, error: trap.error, rip: trap.rip, cr2,
        cs: trap.cs, rflags: trap.rflags,
    }))
}
