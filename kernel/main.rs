#![no_std]
#![no_main]

use core::{arch::asm, panic::PanicInfo};
mod frames;
mod stack;
mod paging;
mod exceptions;
mod acpi;
mod cpu_topology;
mod local_apic;
mod pci;
mod pci_irq;
mod dma;
mod ahci;
mod block;
#[cfg(nvme_block_acceptance)]
mod nvme;
#[cfg(virtio_net_acceptance)]
mod virtio_net;
#[cfg(xhci_acceptance)]
mod xhci;
#[cfg(any(ahci_block_acceptance, nvme_block_acceptance))]
mod block_acceptance;
mod smp;
mod scheduler;
mod stress;
mod process;
mod lifecycle;
mod hpet;
mod reference_clock;
mod bringup_clock;
mod clock_quorum;
mod tsc_epoch;
mod system_clock;
mod tsc;
mod pit;
mod tsc_watchdog;
mod native_abi;
mod files;
mod ipc;
mod vfs;
mod line;
mod ioapic;
mod tty;
mod legacy_uart;
mod keyboard;
mod ps2;
mod log_policy;
mod log_ring;
mod logger;
mod monotonic;
mod timer;
mod fb_console;
use fb_console::glyph;

// Version 3, shared with boot/loader.c. Addresses are identity mapped at handoff.
#[repr(C)]
pub struct BootInfo {
    version: u64,
    framebuffer: *mut u32,
    width: u32,
    height: u32,
    stride: u32,
    pixel_format: u32,
    memory_map: u64,
    map_size: u64,
    descriptor_size: u64,
    descriptor_version: u64,
    rsdp: u64,
    initramfs: u64,
    initramfs_size: u64,
    image_base: u64,
    image_size: u64,
    stack_base: u64,
    ap_boot: usize,
    log_level: u64,
}

fn halt() -> ! {
    loop { unsafe { asm!("cli", "hlt", options(nomem, nostack)); } }
}

#[panic_handler]
#[allow(non_snake_case)]
fn panic(aInfo: &PanicInfo) -> ! {
    // No IRQ reentry, scheduler/TTY lock, or wait for another CPU. Claim
    // before formatting; a recursive or simultaneous panic just halts.
    unsafe { asm!("cli", options(nomem, nostack)); }
    let Some(output) = fb_console::PANIC_DISPLAY.begin() else { halt(); };
    // Keep failure evidence available even before a terminal exists. Bounded
    // formatting uses no allocator and cannot recursively overflow its buffer.
    struct PanicText { fBytes: [u8; fb_console::PANIC_TEXT_BYTES], fLength: usize }
    impl core::fmt::Write for PanicText {
        fn write_str(&mut self, aText: &str) -> core::fmt::Result {
            let pLength = aText.len().min(self.fBytes.len() - self.fLength);
            self.fBytes[self.fLength..self.fLength + pLength].copy_from_slice(&aText.as_bytes()[..pLength]);
            self.fLength += pLength;
            // Stop further formatting once the same bounded prefix is full.
            if pLength == aText.len() { Ok(()) } else { Err(core::fmt::Error) }
        }
    }
    let mut pText = PanicText { fBytes: [0; fb_console::PANIC_TEXT_BYTES], fLength: 0 };
    let _ = core::fmt::write(&mut pText, format_args!("AGENTOS KERNEL PANIC: {}\r\n", aInfo));
    let message = &pText.fBytes[..pText.fLength];
    // Prefer the already published local display, independent of BOOT.LOG
    // policy or UART presence. The early (unpublished) case writes no GOP.
    let _ = output.paint(message);
    unsafe { panic_serial(message); }
    halt()
}

unsafe fn out(port: u16, value: u8) {
    asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack));
}

unsafe fn input(port: u16) -> u8 {
    let value: u8;
    asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack));
    value
}

const COM: u16 = 0x3f8;
static SERIAL_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static SERIAL_PRESENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(crate) fn serial_available() -> bool {
    SERIAL_PRESENT.load(core::sync::atomic::Ordering::Acquire)
}

unsafe fn init_serial() {
    SERIAL_PRESENT.store(legacy_uart::initialize(COM), core::sync::atomic::Ordering::Release);
}

unsafe fn serial(message: &[u8]) {
    if !serial_available() { return; }
    // Each call publishes one complete message. Mask local interrupts before
    // taking the SMP gate, so the UART IRQ cannot recursively wait on it.
    let flags: usize;
    asm!("pushfq", "pop {}", "cli", out(reg) flags);
    while SERIAL_LOCK.compare_exchange_weak(false, true, core::sync::atomic::Ordering::Acquire,
        core::sync::atomic::Ordering::Relaxed).is_err() { core::hint::spin_loop(); }
    for &byte in message {
        if !legacy_uart::transmit(COM, byte) { break; }
    }
    SERIAL_LOCK.store(false, core::sync::atomic::Ordering::Release);
    if flags & 0x200 != 0 { asm!("sti", options(nomem, nostack)); }
}

// Panic already masked local IRQs. Never enter serial()'s blocking gate:
// the current or a stopped CPU could own it. The existing bounded UART
// transport remains available if the optional device and gate are usable.
unsafe fn panic_serial(message: &[u8]) {
    use core::sync::atomic::Ordering;
    if !serial_available() ||
        SERIAL_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return;
    }
    for &byte in message {
        if !legacy_uart::transmit(COM, byte) { break; }
    }
    SERIAL_LOCK.store(false, Ordering::Release);
}

// The loader checked GOP mode, format and the actual framebuffer size
// (gop_framebuffer_valid). Call only after paging::install returned its
// active CR3, whose identity mapping covers stride*height*4 bytes. Do not
// publish a range in the private user PML4 slot or on another known device
// page: equal MMIO PTE flags alone are not evidence of disjoint ownership.
unsafe fn publish_panic_display(info: &BootInfo, platform: &acpi::Platform) {
    let Some(geometry) = fb_console::Geometry::new(info.framebuffer, info.width as usize,
        info.height as usize, info.stride as usize, info.pixel_format) else { return; };
    let range = geometry.byte_range();
    if range.start < 4096 || range.end > 1 << 47 ||
        (range.start < paging::USER_END && paging::USER_BASE < range.end) { return; }
    let first = range.start & !4095;
    let last = (range.end - 1) & !4095;
    let shares_page = |address: usize| (first..=last).contains(&(address & !4095));
    if shares_page(platform.lapic) || shares_page(platform.hpet) ||
        platform.pm_timer_mmio().is_some_and(shares_page) ||
        platform.io_apics[..platform.io_count].iter().any(|io| shares_page(io.address)) ||
        platform.pci.windows().iter().any(|w| {
            let (start, size) = w.mapping();
            start.checked_add(size).map_or(true, |end| start <= last && first < end)
        }) { return; }
    // All later process roots inherit the permanent kernel mapping outside
    // slot 1. GOP is never remapped or reclaimed during the current session.
    let _ = fb_console::PANIC_DISPLAY.publish(geometry);
}

// Before the final-map/GOP preflight there is no qualified screen sink.
// Keep the ordinary error history and optional serial policy, without
// invoking BootLog::new or its serial-to-screen fallback on an unsafe GOP.
fn boot_handoff_error(info: &BootInfo, message: &[u8]) -> ! {
    let severity = log_policy::Level::Error;
    let _ = logger::LOGGER.record(0, 0, severity, message);
    if log_policy::Policy::new(info.log_level).enabled(severity, log_policy::Sink::Serial) {
        unsafe {
            serial(log_policy::Policy::prefix(severity));
            serial(message);
            serial(b"\r\n");
        }
    }
    halt()
}

#[no_mangle]
pub unsafe extern "sysv64" fn kernel_main(info: &BootInfo) -> ! {
    const MESSAGE: &[u8] = b"AGENTOS KERNEL OK STAGE 1";
    init_serial();
    if info.version != 3 { serial(b"BOOT HANDOFF VERSION ERROR\r\n"); halt(); }
    if info.descriptor_version != 1 || info.memory_map == 0 || info.map_size == 0 ||
       info.map_size > isize::MAX as u64 ||
       info.memory_map.checked_add(info.map_size).is_none() {
        boot_handoff_error(info, b"INVALID MEMORY MAP");
    }
    let Some(gop) = frames::GopPages::new(info.framebuffer as usize, info.width,
        info.height, info.stride, info.pixel_format) else {
        boot_handoff_error(info, b"INVALID GOP FRAMEBUFFER GEOMETRY");
    };
    let map = core::slice::from_raw_parts(info.memory_map as *const u8, info.map_size as usize);
    let validated = match frames::ValidatedUefiMap::new(map, info.descriptor_size as usize, gop) {
        Ok(validated) => validated,
        Err(reason) => boot_handoff_error(info, reason.diagnostic()),
    };
    // BootLog::new itself clears pixels. Neither that clear nor allocation
    // metadata writes are permitted until the shared preflight has passed.
    let mut log = BootLog::new(info);
    log.event(1, b"KERNEL ENTRY");
    let Some(mut frames) = frames::Frames::from_uefi(validated) else {
        log.event(0, b"FRAME MAP INVALID"); halt();
    };
    if !frames.probe() { log.event(0, b"FRAME PROBE FAILED"); halt(); }
    log.event(1, b"PHYSICAL MEMORY READY");
    // The linked addresses in kernel.elf are offsets. Record the real
    // runtime base so a crash RIP can be symbolized on any machine.
    let mut image = *b"KERNEL IMAGE BASE=0000000000000000";
    let base = paging::image_base() as u64;
    for (i, digit) in image[18..].iter_mut().enumerate() {
        *digit = b"0123456789abcdef"[((base >> (60 - 4*i)) & 15) as usize];
    }
    log.event(1, &image);
    serial(b"AGENTOS PHYSICAL FRAMES OK\r\n");
    let Some(platform) = acpi::discover(info, map) else { log.event(0, b"ACPI DISCOVERY FAILED"); halt(); };
    log.event(2, b"ACPI TABLES READY");
    if platform.dmar == acpi::DmarDescription::Absent &&
        platform.ivrs == acpi::IvrsDescription::Absent {
        log.event(2, b"IOMMU: no DMAR or IVRS in ACPI root");
    } else {
        log.event(1, platform.dmar.diagnostic());
        log.event(1, platform.ivrs.diagnostic());
        log.event(1, b"IOMMU handoff unverified; legacy IRQ routing not qualified by tables");
    }
    for io in &platform.io_apics[..platform.io_count] {
        if platform.dmar != acpi::DmarDescription::Absent || io.dmar_link == acpi::IoApicLink::Conflict {
            log.io_apic_link(io.firmware_id, "DMAR", io.dmar_link);
        }
        if platform.ivrs != acpi::IvrsDescription::Absent || io.ivrs_link == acpi::IoApicLink::Conflict {
            log.io_apic_link(io.firmware_id, "IVRS", io.ivrs_link);
        }
    }
    smp::copy_startup(info.ap_boot);
    let windows = platform.pci.windows();
    let Some(root) = paging::install(info, map, &mut frames, &platform, windows.iter().map(|w| w.mapping())) else {
        log.event(0, b"PAGING INIT FAILED"); halt();
    };
    publish_panic_display(info, &platform);
    // IST stacks use the guarded pool in the newly active kernel page tables.
    let Some(descriptors) = exceptions::Descriptors::new(&mut frames) else { log.event(0, b"IDT INIT FAILED"); halt(); };
    descriptors.load();
    if platform.hpet != 0 {
        if let Err(reason) = hpet::init(platform.hpet) {
            log.event(0, reason);
        }
    }
    let source = match system_clock::init(platform.pm_timer, hpet::reference(), hpet::candidate()) {
        Ok(source) => source,
        Err(reason) => { log.event(0, reason); halt(); }
    };
    if let Some(source)=source { log.event(1, system_clock::name(source)); }
    else { log.event(1,b"SYSTEM CLOCK: physical references unavailable; awaiting SMP qualification"); }
    serial(b"AGENTOS OWN CR3="); exceptions::hex(root as u64); serial(b"\r\n");
    if !exceptions::probe(info.stack_base) || !frames.probe() {
        log.event(0, b"EXCEPTION OR RAM PROBE FAILED"); halt();
    }
    serial(b"AGENTOS IDT OK: BP PF-NULL PF-GUARD PF-WP PF-NX\r\n");
    log.event(1, b"PAGING AND IDT READY");
    // Discovery and assigned BAR ownership do not need absolute time.
    // Preserve BSP-exclusive CF8/CFC and mapping initialization.
    let mut devices=match pci::inventory(windows, &platform.io_apics[..platform.io_count],
        |id, result| log.io_apic_link(id, "DMAR PCI", result)) {
        Ok(devices)=>devices,
        Err(reason)=>{ serial(b"AGENTOS PCI FAILED: "); serial(reason); serial(b"\r\n"); halt(); }
    };
    if let Some(device)=devices.oxford.take() {
        if let Err(reason)=device.bind(root,&mut frames) {
            serial(b"AGENTOS PCI FAILED: "); serial(reason); serial(b"\r\n"); halt();
        }
    }
    // A physical epoch can service timed device operations immediately.
    // Otherwise defer them until every enabled CPU is synchronized and
    // the independent TSC monitor has actually started.
    let mut pending=Some(devices);
    if source.is_some() {
        if let Err(reason)=initialize_timed_devices(pending.take().unwrap(),root,&mut frames) {
            serial(b"AGENTOS PCI FAILED: "); serial(reason); serial(b"\r\n"); halt();
        }
    }
    if info.initramfs < info.image_base || info.initramfs.checked_add(info.initramfs_size)
        .zip(info.image_base.checked_add(info.image_size)).map_or(true, |(end, limit)| end > limit) { log.event(0, b"INVALID INITRAMFS"); halt(); }
    let archive = core::slice::from_raw_parts(info.initramfs as *const u8, info.initramfs_size as usize);
    log.event(2, b"INITRAMFS LOCATED");
    if let Err(reason) = smp::run(&platform, info.ap_boot, root, frames, descriptors.rsp0_slot(), archive, &mut log,
        source.is_some(), |frames| {
            if let Some(devices)=pending.take() { initialize_timed_devices(devices,root,frames) }
            else { Ok(()) }
        }) {
        log.event(0, b"SMP FAILED");
        log.event(0, reason);
        serial(b"SMP FAILED: "); serial(reason); serial(b"\r\n"); halt();
    }
    // All direct boot calibration and INIT/SIPI reference users have
    // completed. From now on only the shared clock owner may reset a
    // quarantined HPET, under its IRQ-safe SMP gate.
    system_clock::enable_hpet_recovery(|source| unsafe { hpet::restart_quarantined(source).is_ok() });
    log.event(1, b"BOOT COMPLETE");
    serial(MESSAGE);
    serial(b"\r\n");
    let scale = ((info.width as usize - 16) / (MESSAGE.len() * 6)).clamp(1, 4);
    draw(info, MESSAGE, 8, 16, scale);
    log.event(1, b"STARTING USER PROCESSES");
    log.event(1, b"STARTING INTERACTIVE SHELL");
    if let Err(reason) = smp::shell(&platform, info) {
        log.event(0, b"SHELL FAILED");
        serial(b"SHELL FAILED: "); serial(reason); serial(b"\r\n");
    } else { log.event(1, b"INTERACTIVE SHELL STOPPED"); }
    halt()
}

// Existing timed boot device operations. Their driver implementations
// are unchanged. This owner is called only after clock publication.
unsafe fn initialize_timed_devices(devices: pci::Devices, root: usize, frames: &mut frames::Frames<'_>)
    -> Result<(), &'static [u8]> {
    let _=(&devices,root,&frames);
    #[cfg(ahci_dma_acceptance)]
    {
        devices.ahci.ok_or(b"AHCI missing" as &[u8])?.exercise(root, frames)?;
    }
    #[cfg(ahci_block_acceptance)]
    {
        let mut disk = ahci::AhciDisk::open(devices.ahci.ok_or(b"AHCI missing" as &[u8])?, root, frames)?;
        let result = block_acceptance::run(&mut disk);
        disk.close(frames)?;
        result?;
    }
    #[cfg(nvme_block_acceptance)]
    {
        if devices.nvme_count != 1 { return Err(b"NVMe profile requires exactly one controller" as &[u8]); }
        let mut disk = nvme::NvmeDisk::open(devices.nvme.ok_or(b"NVMe ECAM/BAR missing" as &[u8])?, root, frames)?;
        let result = block_acceptance::run(&mut disk);
        disk.close(frames)?;
        result?;
    }
    #[cfg(virtio_net_acceptance)]
    {
        if devices.virtio_net_count != 1 { return Err(b"VirtIO profile requires exactly one network controller" as &[u8]); }
        let mut net = virtio_net::VirtioNet::open(devices.virtio_net.ok_or(b"VirtIO modern ECAM missing" as &[u8])?, root, frames)?;
        let result = virtio_net::exercise(&mut net);
        net.close(frames)?;
        result?;
    }
    #[cfg(xhci_acceptance)]
    {
        if devices.xhci_count != 1 { return Err(b"xHCI profile requires exactly one controller" as &[u8]); }
        let mut hc = xhci::Xhci::open(devices.xhci.ok_or(b"xHCI ECAM/BAR missing" as &[u8])?, root, frames)?;
        let result = hc.exercise();
        hc.close(frames)?;
        result?;
    }
    Ok(())
}

fn draw(info: &BootInfo, line: &[u8], left: usize, top: usize, scale: usize) {
    for (i, &c) in line.iter().enumerate() {
        for (row, bits) in glyph(c).iter().enumerate() {
            for column in 0..5 {
                if bits & (16 >> column) == 0 { continue; }
                for dy in 0..scale { for dx in 0..scale {
                    let x = left + (i * 6 + column) * scale + dx;
                    let y = top + row * scale + dy;
                    if x < info.width as usize && y < info.height as usize {
                        if !unsafe { fb_console::PANIC_DISPLAY.normal_pixel(
                            info.framebuffer.wrapping_add(y * info.stride as usize + x), 0xffffff) } { return; }
                    }
                }}
            }
        }
    }
}

pub struct BootLog<'a> { info: &'a BootInfo, row: usize, scale: usize }
impl<'a> BootLog<'a> {
    fn new(info: &'a BootInfo) -> Self {
        let mut log = Self { info, row: 52, scale: ((info.width as usize - 16)/240).clamp(1, 2) };
        if info.log_level & 0x200 != 0 { log.clear_from(0); }
        log
    }
    fn clear_from(&mut self, top: usize) {
        for y in top..self.info.height as usize {
            for x in 0..self.info.width as usize {
                if !unsafe { fb_console::PANIC_DISPLAY.normal_pixel(
                    self.info.framebuffer.wrapping_add(y*self.info.stride as usize+x), 0x181818) } { return; }
            }
        }
    }
    // The bounded boot log is the production consumer of firmware links.
    // Never interpret these diagnostics as a routing or MMIO authorization.
    fn io_apic_link(&mut self, id: u8, vendor: &str, link: impl core::fmt::Display) {
        struct Line { bytes: [u8; 96], len: usize }
        impl core::fmt::Write for Line {
            fn write_str(&mut self, text: &str) -> core::fmt::Result {
                let end = self.len.checked_add(text.len()).ok_or(core::fmt::Error)?;
                self.bytes.get_mut(self.len..end).ok_or(core::fmt::Error)?
                    .copy_from_slice(text.as_bytes());
                self.len = end;
                Ok(())
            }
        }
        let mut line = Line { bytes: [0; 96], len: 0 };
        if core::fmt::write(&mut line, format_args!("IOAPIC FW={:02x} {} {}", id, vendor, link)).is_ok() {
            self.event(1, &line.bytes[..line.len]);
        } else {
            self.event(0, b"I/O APIC firmware link diagnostic overflow");
        }
    }
    fn event(&mut self, level: u64, message: &[u8]) {
        let severity = match level {
            0 => log_policy::Level::Error,
            1 => log_policy::Level::Info,
            _ => log_policy::Level::Debug,
        };
        // History is independent of display policy: even BOOT.LOG=none leaves
        // bounded diagnostics for later kernel inspection. The logger never
        // performs UART/MMIO while holding its nonblocking SMP/IRQ gate.
        let _ = logger::LOGGER.record(0, 0, severity, message);
        let policy = log_policy::Policy::new(self.info.log_level);
        let serial_requested = policy.enabled(severity, log_policy::Sink::Serial);
        let serial_enabled = serial_requested && serial_available();
        // A serial-only configuration must not discard diagnostics simply
        // because the optional legacy UART is absent. Explicit none still
        // suppresses ordinary output; the history above is always recorded.
        let screen_enabled = policy.enabled(severity, log_policy::Sink::Screen)
            || (serial_requested && !serial_available());
        if !serial_enabled && !screen_enabled { return; }
        let prefix = log_policy::Policy::prefix(severity);
        if serial_enabled {
            unsafe { serial(prefix); serial(message); serial(b"\r\n"); }
        }
        if !screen_enabled { return; }
        if self.row+7*self.scale > self.info.height as usize { self.clear_from(52); self.row = 52; }
        draw(self.info, prefix, 8, self.row, self.scale);
        draw(self.info, message, 8+6*self.scale*prefix.len(), self.row, self.scale);
        self.row += 9*self.scale;
    }
}
