//! Read-only PCI discovery on the bootstrap processor, before SMP or device IRQs.
use crate::acpi::{DmarPath, Ecam, IoApic, IoApicLink, MAX_DMAR_HOPS, MAX_IO_APICS};
use core::{arch::asm, fmt::{self, Write}, ptr};

#[derive(Clone, Copy)]
pub(crate) enum Config { Ports, Ecam(Ecam) }

impl Config {
    // Use exactly the same transports as inventory. A missing segment/bus
    // in MCFG never falls back to segment zero or a neighboring window.
    fn for_bus(windows: &[Ecam], segment: u16, bus: u8) -> Result<Self, DmarPathResult> {
        if windows.is_empty() {
            return if segment == 0 { Ok(Self::Ports) }
                else { Err(DmarPathResult::ConfigUnavailable(bus)) };
        }
        let mut selected = None;
        for &w in windows {
            if w.segment == segment && (w.first..=w.last).contains(&bus) {
                if selected.is_some() { return Err(DmarPathResult::ConfigConflict(bus)); }
                selected = Some(Self::Ecam(w));
            }
        }
        selected.ok_or(DmarPathResult::ConfigUnavailable(bus))
    }

    // Caller owns the CF8/CFC pair exclusively during early boot. ECAM pages
    // are supervisor-only, uncached and read-only in the active address space.
    unsafe fn read(&self, bus: u8, devfn: u8, offset: u8) -> u32 {
        debug_assert!(offset % 4 == 0);
        match self {
            Self::Ports => {
                let selector = 0x8000_0000 | (u32::from(bus) << 16) |
                               (u32::from(devfn) << 8) | u32::from(offset);
                asm!("out dx, eax", in("dx") 0xcf8u16, in("eax") selector, options(nostack, preserves_flags));
                let value;
                asm!("in eax, dx", in("dx") 0xcfcu16, out("eax") value, options(nostack, preserves_flags));
                value
            }
            Self::Ecam(w) => {
                let address = w.base + ((bus as usize) << 20) + ((devfn as usize) << 12) + usize::from(offset);
                ptr::read_volatile(address as *const u32)
            }
        }
    }
}

// These results concern the declared PCI path in the available boot-time
// configuration snapshot only. ACPI namespace host bridges, actual IOAPIC
// identity/source-id, remapper ownership and capabilities are independent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DmarPathResult {
    ConfigUnavailable(u8),
    ConfigConflict(u8),
    MissingBridge(u16),
    InvalidBridge(u16),
    RouteConflict(u16),
    UnobservedBridge(u16),
    SharedSource { segment: u16, source: u16 },
    Observed { segment: u16, source: u16, bridges: u8, endpoint_seen: bool },
}

impl fmt::Display for DmarPathResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use DmarPathResult::*;
        match *self {
            ConfigUnavailable(bus) => write!(f, "configuration unavailable bus={:02x}", bus),
            ConfigConflict(bus) => write!(f, "configuration conflict bus={:02x}", bus),
            MissingBridge(bdf) => write!(f, "bridge not present BDF={:04x}", bdf),
            InvalidBridge(bdf) => write!(f, "invalid/changed bridge BDF={:04x}", bdf),
            RouteConflict(bdf) => write!(f, "competing bridge route BDF={:04x}", bdf),
            UnobservedBridge(bdf) => write!(f, "bridge not inventoried BDF={:04x}", bdf),
            SharedSource { segment, source } =>
                write!(f, "shared declared source seg={:04x} RID={:04x}", segment, source),
            Observed { segment, source, bridges, endpoint_seen } => {
                if bridges == 0 { f.write_str("direct declaration")?; }
                else { write!(f, "bridges checked={}", bridges)?; }
                write!(f, " seg={:04x} RID={:04x}; {}; root/ID unverified", segment, source,
                    if endpoint_seen { "PCI fn seen" } else { "fn not seen" })
            }
        }
    }
}

fn bdf(bus: u8, devfn: u8) -> u16 { u16::from(bus) << 8 | u16::from(devfn) }
fn valid_vendor(id: u32) -> bool { !matches!(id as u16, 0 | 1 | 0xffff) }
fn pci_bridge(id: u32, class_rev: u32, layout: u8) -> bool {
    valid_vendor(id) && class_rev >> 16 == 0x0604 && layout == 1
}
fn bus_numbers(raw: u32) -> (u8, u8, u8) { (raw as u8, (raw >> 8) as u8, (raw >> 16) as u8) }
fn valid_forwarding(bus: u8, primary: u8, secondary: u8, subordinate: u8) -> bool {
    primary == bus && secondary != 0 && secondary <= subordinate &&
        !(secondary..=subordinate).contains(&bus)
}

// Retain just the buses and limits of the selected bridges, rather than
// building another PCI inventory. Cross-check them against the ordinary
// scan, including competing bridges outside the selected chain.
#[derive(Clone, Copy)]
struct PathCheck {
    buses: [u8; MAX_DMAR_HOPS],
    limits: [u8; MAX_DMAR_HOPS],
    seen: [bool; MAX_DMAR_HOPS],
    fault: Option<DmarPathResult>,
    endpoint_seen: bool,
}
impl PathCheck {
    const EMPTY: Self = Self { buses: [0; MAX_DMAR_HOPS], limits: [0; MAX_DMAR_HOPS],
        seen: [false; MAX_DMAR_HOPS], fault: None, endpoint_seen: false };

    fn prepare(&mut self, path: &DmarPath, windows: &[Ecam],
               read: &mut impl FnMut(Config, u8, u8, u8) -> u32) -> Result<(), DmarPathResult> {
        use DmarPathResult::*;
        let devfns = path.devfns();
        self.buses[0] = path.start_bus;
        for i in 0..devfns.len() - 1 {
            let bus = self.buses[i];
            let devfn = devfns[i];
            let config = Config::for_bus(windows, path.segment, bus)?;
            let id = read(config, bus, devfn, 0);
            if id as u16 == 0xffff { return Err(MissingBridge(bdf(bus, devfn))); }
            let class_rev = read(config, bus, devfn, 8);
            let layout = ((read(config, bus, devfn, 0x0c) >> 16) as u8) & 0x7f;
            if !pci_bridge(id, class_rev, layout) { return Err(InvalidBridge(bdf(bus, devfn))); }
            // PCI-to-PCI Bridge Architecture 1.1 sections 3.2.5.2-4.
            let (primary, secondary, subordinate) = bus_numbers(read(config, bus, devfn, 0x18));
            if !valid_forwarding(bus, primary, secondary, subordinate) ||
                self.buses[..=i].iter().any(|b| (secondary..=subordinate).contains(b)) ||
                (i > 0 && (secondary < bus || subordinate > self.limits[i - 1])) {
                return Err(InvalidBridge(bdf(bus, devfn)));
            }
            // Gaps in the forwarding range would hide competing bridges.
            // Do not read them through a different segment or fallback.
            for downstream in secondary..=subordinate {
                Config::for_bus(windows, path.segment, downstream)?;
            }
            self.limits[i] = subordinate;
            self.buses[i + 1] = secondary;
        }
        // An integrated/non-enumerable source can have no accessible config
        // function. A missing config window is not a firmware-ID proof.
        Config::for_bus(windows, path.segment, self.buses[devfns.len() - 1])?;
        Ok(())
    }

    fn observe(&mut self, path: &DmarPath, bus: u8, devfn: u8, id: u32,
               class_rev: u32, layout: u8, bridge_buses: Option<u32>) {
        use DmarPathResult::*;
        if self.fault.is_some() { return; }
        let devfns = path.devfns();
        let hops = devfns.len() - 1;
        let path_buses = &self.buses[..=hops];
        let address = bdf(bus, devfn);
        if let Some(i) = (0..hops).find(|&i| self.buses[i] == bus && devfns[i] == devfn) {
            let expected = (bus, self.buses[i + 1], self.limits[i]);
            if self.seen[i] || !pci_bridge(id, class_rev, layout) ||
                bridge_buses.map(bus_numbers) != Some(expected) {
                self.fault = Some(InvalidBridge(address));
            } else { self.seen[i] = true; }
            return;
        }
        if bus == self.buses[hops] && devfn == devfns[hops] && valid_vendor(id) {
            // A function at the candidate BDF is not independent evidence of
            // which MADT IOAPIC generated a request (even class 0800).
            self.endpoint_seen = true;
        }
        let on_path = path_buses.contains(&bus) ||
            (0..hops).any(|i| (self.buses[i + 1]..=self.limits[i]).contains(&bus));
        let Some(raw) = bridge_buses else {
            if on_path && (matches!(layout, 1 | 2) || class_rev >> 16 == 0x0604) {
                self.fault = Some(InvalidBridge(address));
            }
            return;
        };
        // An entirely unassigned bridge has no usable downstream range.
        if raw & 0x00ff_ffff == 0 { return; }
        let (primary, secondary, subordinate) = bus_numbers(raw);
        let overlaps = |i: usize| secondary <= self.limits[i] &&
            self.buses[i + 1] <= subordinate;
        let claims_path_bus = path_buses.iter().any(|b| (secondary..=subordinate).contains(b));
        if !valid_vendor(id) || !valid_forwarding(bus, primary, secondary, subordinate) {
            if on_path || path_buses.contains(&primary) || claims_path_bus ||
                (0..hops).any(overlaps) { self.fault = Some(InvalidBridge(address)); }
            return;
        }
        // The declared start is a host-bridge bus, not an arbitrary
        // downstream bus. No unselected bridge may cover it or any other
        // bus on the selected path. Overlap elsewhere is valid only for a
        // strictly downstream, wholly nested range.
        if claims_path_bus || (0..hops).any(|i| overlaps(i) &&
            !((self.buses[i + 1]..=self.limits[i]).contains(&bus) &&
              secondary >= self.buses[i + 1] && subordinate <= self.limits[i])) {
            self.fault = Some(RouteConflict(address));
        }
    }

    fn result(&self, path: &DmarPath) -> DmarPathResult {
        use DmarPathResult::*;
        if let Some(fault) = self.fault { return fault; }
        let devfns = path.devfns();
        let hops = devfns.len() - 1;
        for i in 0..hops {
            if !self.seen[i] { return UnobservedBridge(bdf(self.buses[i], devfns[i])); }
        }
        Observed { segment: path.segment, source: bdf(self.buses[hops], devfns[hops]),
            bridges: hops as u8, endpoint_seen: self.endpoint_seen }
    }
}

pub(crate) struct IoApicPaths<'a> {
    io_apics: &'a [IoApic],
    checks: [PathCheck; MAX_IO_APICS],
}

impl<'a> IoApicPaths<'a> {
    pub(crate) fn new(io_apics: &'a [IoApic], windows: &[Ecam],
                      mut read: impl FnMut(Config, u8, u8, u8) -> u32) -> Self {
        let mut paths = Self { io_apics, checks: [PathCheck::EMPTY; MAX_IO_APICS] };
        for (io, check) in io_apics.iter().zip(paths.checks.iter_mut()) {
            if let IoApicLink::Dmar(path) = &io.dmar_link {
                check.fault = check.prepare(path, windows, &mut read).err();
            }
        }
        paths
    }

    fn interested(&self, segment: u16) -> bool {
        self.io_apics.iter().zip(&self.checks).any(|(io, check)| {
            check.fault.is_none() &&
                matches!(&io.dmar_link, IoApicLink::Dmar(path) if path.segment == segment)
        })
    }

    pub(crate) fn observe(&mut self, segment: u16, bus: u8, devfn: u8, id: u32,
                          class_rev: u32, layout: u8, bridge_buses: Option<u32>) {
        for (io, check) in self.io_apics.iter().zip(self.checks.iter_mut()) {
            if let IoApicLink::Dmar(path) = &io.dmar_link {
                if path.segment == segment {
                    check.observe(path, bus, devfn, id, class_rev, layout, bridge_buses);
                }
            }
        }
    }

    pub(crate) fn report(&self, mut report: impl FnMut(u8, DmarPathResult)) {
        let mut results = [None; MAX_IO_APICS];
        for (i, (io, check)) in self.io_apics.iter().zip(&self.checks).enumerate() {
            if let IoApicLink::Dmar(path) = &io.dmar_link {
                results[i] = Some(check.result(path));
            }
        }
        for (i, result) in results.iter().enumerate() {
            let Some(mut result) = *result else { continue; };
            if let DmarPathResult::Observed { segment, source, .. } = result {
                if results.iter().enumerate().any(|(j, other)| i != j &&
                    matches!(*other, Some(DmarPathResult::Observed { segment: s, source: r, .. })
                        if s == segment && r == source)) {
                    result = DmarPathResult::SharedSource { segment, source };
                }
            }
            report(self.io_apics[i].firmware_id, result);
        }
    }
}

pub(super) struct Console;
impl Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        unsafe { crate::serial(text.as_bytes()); }
        Ok(())
    }
}

type Error = &'static [u8];

#[derive(Default)]
pub struct Devices {
    pub oxford: Option<crate::pci_irq::Oxford>,
    pub ahci: Option<crate::ahci::Controller>,
    #[cfg(nvme_block_acceptance)]
    pub nvme: Option<crate::nvme::Controller>,
    #[cfg(nvme_block_acceptance)]
    pub nvme_count: usize,
    #[cfg(virtio_net_acceptance)]
    pub virtio_net: Option<crate::virtio_net::Controller>,
    #[cfg(virtio_net_acceptance)]
    pub virtio_net_count: usize,
    #[cfg(xhci_acceptance)]
    pub xhci: Option<crate::xhci::Controller>,
    #[cfg(xhci_acceptance)]
    pub xhci_count: usize,
}

// Decode only assigned resources. Sizing by writing all ones would disrupt
// hardware the firmware may still have decoding, including the display.
fn resources(read: &impl Fn(u8) -> u32, header: u8, visit: &mut impl FnMut(u8, &'static str, u64))
    -> Result<(), Error>
{
    let slots = match header { 0 => 6, 1 => 2, _ => 0 };
    let mut index = 0;
    while index < slots {
        let slot = index;
        let low = read(0x10 + 4 * slot);
        index += 1;
        let (kind, address) = if low & 1 != 0 {
            ("io", u64::from(low & !3))
        } else {
            let base = u64::from(low & !15);
            match (low >> 1) & 3 {
                0 => ("mem32", base),
                1 => ("mem1m", base),
                2 if index < slots => {
                    let high = u64::from(read(0x10 + 4 * index));
                    index += 1;
                    ("mem64", base | high << 32)
                }
                _ => return Err(b"invalid memory BAR"),
            }
        };
        if address != 0 { visit(slot, kind, address); }
    }
    Ok(())
}

fn capabilities(read: &impl Fn(u8) -> u32, header: u8) -> Result<[u8; 3], Error> {
    let mut caps = [0; 3]; // MSI, MSI-X, PCI Express capability offsets
    if read(4) & (1 << 20) == 0 { return Ok(caps); }
    let mut next = read(if header == 2 { 0x14 } else { 0x34 }) as u8 & !3;
    let mut seen = 0u64;
    while next != 0 {
        let bit = 1u64 << (next / 4);
        if next < 0x40 || seen & bit != 0 { return Err(b"invalid capability chain"); }
        seen |= bit;
        let cap = read(next);
        let slot = match cap as u8 { 5 => Some(0), 0x11 => Some(1), 0x10 => Some(2), _ => None };
        if let Some(slot) = slot {
            if caps[slot] != 0 { return Err(b"duplicate capability"); }
            caps[slot] = next;
        }
        next = (cap >> 8) as u8 & !3;
    }
    Ok(caps)
}

unsafe fn scan(config: Config, segment: u16, first: u8, last: u8,
               devices: &mut Devices, paths: &mut IoApicPaths<'_>) -> Result<usize, Error> {
    let mut count = 0;
    for bus in first..=last {
        for device in 0..32 {
            for function in 0..8 {
                let read = |offset| config.read(bus, device * 8 + function, offset);
                let id = read(0);
                if id as u16 == 0xffff {
                    if function == 0 { break; }
                    continue;
                }
                let class_rev = read(8);
                let header = (read(0x0c) >> 16) as u8;
                let layout = header & 0x7f;
                if paths.interested(segment) {
                    // Type 1 and CardBus Type 2 both have bus numbers at
                    // 0x18. Only Type 1 PCI-PCI bridges can be chosen hops;
                    // other bridges may still conflict with their routing.
                    let bridge_buses = if matches!(layout, 1 | 2) { Some(read(0x18)) } else { None };
                    paths.observe(segment, bus, device * 8 + function, id, class_rev, layout, bridge_buses);
                }
                let [msi, msix, pcie] = capabilities(&read, layout)?;
                if id == 0xc308_1415 && class_rev >> 8 == 0x070002 && layout == 0 &&
                    (msi != 0 || msix != 0) && devices.oxford.is_none() {
                    if let Config::Ecam(w) = &config {
                        let bdf = (u16::from(bus) << 8) | u16::from(device * 8 + function);
                        let page = w.base + (usize::from(bdf) << 12);
                        devices.oxford = Some(crate::pci_irq::Oxford::discover(segment, bdf, page, msi, msix)?);
                    }
                }
                if class_rev >> 8 == 0x010601 && layout == 0 && devices.ahci.is_none() {
                    if let Config::Ecam(w) = &config {
                        let bdf = (u16::from(bus) << 8) | u16::from(device * 8 + function);
                        let bar = read(0x24);
                        if bar != 0 && bar & 15 == 0 {
                            devices.ahci = Some(crate::ahci::Controller {
                                cfg: w.base + (usize::from(bdf) << 12), abar: bar as usize,
                            });
                        }
                    }
                }
                #[cfg(nvme_block_acceptance)]
                if class_rev >> 8 == 0x010802 && layout == 0 {
                    devices.nvme_count += 1;
                    if let Config::Ecam(w) = &config {
                        let bdf = (u16::from(bus) << 8) | u16::from(device * 8 + function);
                        let low = read(0x10);
                        let wide = low & 7 == 4;
                        if wide || low & 7 == 0 {
                            let base = u64::from(low & !15) | if wide { u64::from(read(0x14)) << 32 } else { 0 };
                            if base != 0 {
                                devices.nvme = Some(crate::nvme::Controller {
                                    cfg: w.base + (usize::from(bdf) << 12), bar: base as usize, wide, msi, msix,
                                });
                            }
                        }
                    }
                }
                #[cfg(virtio_net_acceptance)]
                if id as u16 == 0x1af4 && matches!(id >> 16, 0x1000 | 0x1041) &&
                    class_rev >> 16 == 0x0200 && layout == 0 {
                    devices.virtio_net_count += 1;
                    if let Config::Ecam(w) = &config {
                        let bdf = (u16::from(bus) << 8) | u16::from(device * 8 + function);
                        devices.virtio_net = Some(crate::virtio_net::Controller {
                            cfg: w.base + (usize::from(bdf) << 12), msi, msix,
                        });
                    }
                }
                #[cfg(xhci_acceptance)]
                if class_rev >> 8 == 0x0c0330 && layout == 0 {
                    devices.xhci_count += 1;
                    if let Config::Ecam(w) = &config {
                        let bdf = (u16::from(bus) << 8) | u16::from(device * 8 + function);
                        let low = read(0x10);
                        let wide = low & 7 == 4;
                        if wide || low & 7 == 0 {
                            let base = u64::from(low & !15) | if wide {u64::from(read(0x14)) << 32} else {0};
                            if base != 0 {
                                devices.xhci = Some(crate::xhci::Controller {
                                    cfg: w.base + (usize::from(bdf) << 12), bar: base as usize, wide, msi, msix,
                                });
                            }
                        }
                    }
                }
                let _ = write!(Console, "AGENTOS PCI DEV {:04x}:{:02x}:{:02x}.{} ID={:04x}:{:04x} CLASS={:06x} REV={:02x} MSI={:02x} MSIX={:02x} PCIE={:02x}\r\n",
                    segment, bus, device, function, id as u16, id >> 16, class_rev >> 8, class_rev as u8, msi, msix, pcie);
                resources(&read, layout, &mut |slot, kind, address| {
                    let _ = write!(Console, "AGENTOS PCI BAR {:04x}:{:02x}:{:02x}.{} {} {} {:016x}\r\n",
                                   segment, bus, device, function, slot, kind, address);
                })?;
                count += 1;
                if function == 0 && header & 0x80 == 0 { break; }
            }
        }
    }
    Ok(count)
}

pub unsafe fn inventory(windows: &[Ecam], io_apics: &[IoApic],
                        report: impl FnMut(u8, DmarPathResult)) -> Result<Devices, Error> {
    let mut paths = IoApicPaths::new(io_apics, windows, |config, bus, devfn, offset| {
        config.read(bus, devfn, offset)
    });
    let mut devices = Devices::default();
    let count = if windows.is_empty() {
        crate::serial(b"AGENTOS PCI CONFIG CF8\r\n");
        scan(Config::Ports, 0, 0, 255, &mut devices, &mut paths)?
    } else {
        crate::serial(b"AGENTOS PCI CONFIG ECAM\r\n");
        let mut count = 0;
        for &w in windows { count += scan(Config::Ecam(w), w.segment, w.first, w.last, &mut devices, &mut paths)?; }
        count
    };
    let _ = write!(Console, "AGENTOS PCI END FUNCTIONS={}\r\n", count);
    paths.report(report);
    Ok(devices)
}
