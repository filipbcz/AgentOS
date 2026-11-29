use crate::{BootInfo, cpu_topology::CpuTopology, reference_clock::PmTimer};
use core::slice;

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset+4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(offset..offset+8)?.try_into().ok()?))
}

fn checksum(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) == 0
}

struct Firmware<'a> { map: &'a [u8], stride: usize }

impl Firmware<'_> {
    // Firmware identity mappings are still active. Only read within a described
    // firmware allocation. No references to the tables survive the CR3 switch.
    unsafe fn bytes(&self, address: u64, size: usize) -> Option<&[u8]> {
        let end = address.checked_add(size as u64)?;
        if address == 0 || end > 1 << 47 { return None; }
        for d in self.map.chunks_exact(self.stride) {
            if !matches!(u32_at(d, 0)?, 2 | 4 | 6 | 9 | 10) { continue; }
            let first = u64_at(d, 8)?;
            let limit = first.checked_add(u64_at(d, 24)?.checked_mul(4096)?)?;
            if first <= address && end <= limit {
                return Some(slice::from_raw_parts(address as *const u8, size));
            }
        }
        None
    }

    unsafe fn table(&self, address: u64) -> Option<&[u8]> {
        let header = self.bytes(address, 36)?;
        let length = u32_at(header, 4)? as usize;
        if length < 36 { return None; }
        let bytes = self.bytes(address, length)?;
        checksum(bytes).then_some(bytes)
    }
}

// Device Scope.Length is one byte, with six fixed bytes and an even,
// nonempty Path (VT-d 5.0 section 8.3.1). Preserve every D/F pair losslessly
// as a packed devfn. No reference into firmware survives the CR3 switch.
pub(crate) const MAX_DMAR_HOPS: usize = (u8::MAX as usize - 6) / 2;
pub(crate) const MAX_IO_APICS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DmarPath {
    pub(crate) segment: u16,
    pub(crate) unit: u64,
    pub(crate) start_bus: u8,
    count: u8,
    devfns: [u8; MAX_DMAR_HOPS],
}
impl DmarPath {
    pub(crate) fn from_scope(segment: u16, unit: u64, scope: &[u8]) -> Option<Self> {
        if scope.len() < 8 || scope.len() > u8::MAX as usize ||
            scope[0] != 3 || scope[1] as usize != scope.len() ||
            scope[2..4] != [0, 0] || scope.len() % 2 != 0 { return None; }
        let count = (scope.len() - 6) / 2;
        let mut path = Self { segment, unit, start_bus: scope[5], count: count as u8,
            devfns: [0; MAX_DMAR_HOPS] };
        for (i, pair) in scope[6..].chunks_exact(2).enumerate() {
            if pair[0] >= 32 || pair[1] >= 8 { return None; }
            path.devfns[i] = pair[0] << 3 | pair[1];
        }
        Some(path)
    }

    pub(crate) fn devfns(&self) -> &[u8] {
        &self.devfns[..usize::from(self.count)]
    }
}

// A link is solely an explicit firmware declaration for a MADT I/O APIC.
// It never authorizes a register access, a route, or an APIC mode change.
// In particular, a declared source ID is not a verified hardware requester.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IoApicLink {
    Undescribed,
    Invalid,
    Unsupported,
    Conflict,
    Dmar(DmarPath),
    IvrsSpecial { segment: u16, unit: u64, device: u16, capability: u16, source: u16 },
}

impl IoApicLink {
    fn claim(&mut self, claim: Self) {
        *self = if matches!(self, Self::Undescribed) { claim } else { Self::Conflict };
    }
}

impl core::fmt::Display for IoApicLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Undescribed => f.write_str("no explicit description"),
            Self::Invalid => f.write_str("invalid description"),
            Self::Unsupported => f.write_str("unsupported description"),
            Self::Conflict => f.write_str("conflicting descriptions"),
            Self::Dmar(path) if path.devfns().len() == 1 => {
                let source = u16::from(path.start_bus) << 8 | u16::from(path.devfns()[0]);
                write!(f, "declared seg={:04x} unit={:016x} RID={:04x}", path.segment, path.unit, source)
            }
            Self::Dmar(path) =>
                write!(f, "unresolved seg={:04x} unit={:016x} bus={:02x} hops={}",
                    path.segment, path.unit, path.start_bus, path.devfns().len()),
            Self::IvrsSpecial { segment, unit, device, capability, source } =>
                write!(f, "declared seg={:04x} unit={:016x} dev={:04x} cap={:04x} RID={:04x}",
                    segment, unit, device, capability, source),
        }
    }
}

#[derive(Clone, Copy)]
pub struct IoApic {
    pub address: usize,
    pub gsi: u32,
    // MADT type 1, byte 2: not a CPU ID, GSI, BDF or array slot.
    pub(crate) firmware_id: u8,
    pub(crate) dmar_link: IoApicLink,
    pub(crate) ivrs_link: IoApicLink,
}
impl IoApic {
    const EMPTY: Self = Self { address: 0, gsi: 0, firmware_id: 0,
        dmar_link: IoApicLink::Undescribed, ivrs_link: IoApicLink::Undescribed };
}
#[derive(Clone, Copy)]
pub struct IsaInterrupt { pub gsi: u32, pub low: bool, pub level: bool }

#[derive(Clone, Copy)]
pub struct Ecam {
    pub base: usize, // ACPI MCFG addresses are relative to bus zero.
    pub segment: u16,
    pub first: u8,
    pub last: u8,
}

impl Ecam {
    pub fn mapping(self) -> (usize, usize) {
        (self.base + ((self.first as usize) << 20),
         (usize::from(self.last) + 1 - usize::from(self.first)) << 20)
    }
}

pub struct PciWindows {
    entries: [Ecam; 16],
    count: usize,
}

impl PciWindows {
    fn new() -> Self {
        Self { entries: [Ecam { base: 0, segment: 0, first: 0, last: 0 }; 16], count: 0 }
    }
    pub fn windows(&self) -> &[Ecam] { &self.entries[..self.count] }

    fn parse(&mut self, table: &[u8]) -> Option<()> {
        let rows = table.get(44..)?;
        if self.count != 0 || rows.is_empty() || rows.len() % 16 != 0 { return None; }
        for row in rows.chunks_exact(16) {
            let base = usize::try_from(u64_at(row, 0)?).ok()?;
            let window = Ecam { base, segment: u16::from_le_bytes([row[8], row[9]]),
                                first: row[10], last: row[11] };
            if base == 0 || base & 0xfffff != 0 || window.first > window.last ||
                base.checked_add((usize::from(window.last) + 1) << 20)? > 1 << 39 { return None; }
            let (start, size) = window.mapping();
            for &other in self.windows() {
                let (address, length) = other.mapping();
                if (window.segment == other.segment && window.first <= other.last && other.first <= window.last)
                    || (start < address + length && address < start + size) { return None; }
            }
            *self.entries.get_mut(self.count)? = window;
            self.count += 1;
        }
        Some(())
    }
}

// Firmware description only. Neither a well-framed table nor a declared
// capability proves source coverage, register capabilities, or ownership of
// inherited interrupt/DMA state. No address from these tables is mapped here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DmarDescription {
    Absent, Invalid, UnsupportedRevision, NoIr, OptOut, IrDeclared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IvrsDescription {
    Absent, Invalid, UnsupportedRevision, HardwareDescribed,
}

impl DmarDescription {
    pub(crate) fn diagnostic(self) -> &'static [u8] {
        match self {
            Self::Absent => b"DMAR: absent from ACPI root",
            Self::Invalid => b"DMAR: invalid or duplicate firmware description",
            Self::UnsupportedRevision => b"DMAR: unrecognized revision",
            Self::NoIr => b"DMAR: basic framing OK; interrupt remapping not declared",
            Self::OptOut => b"DMAR: basic framing OK; firmware x2APIC opt-out",
            Self::IrDeclared => b"DMAR: basic framing OK; interrupt remapping declared",
        }
    }

    fn observe(&mut self, table: Option<&[u8]>) {
        *self = if *self == Self::Absent { dmar_description(table) } else { Self::Invalid };
    }
}

impl IvrsDescription {
    pub(crate) fn diagnostic(self) -> &'static [u8] {
        match self {
            Self::Absent => b"IVRS: absent from ACPI root",
            Self::Invalid => b"IVRS: invalid or duplicate firmware description",
            Self::UnsupportedRevision => b"IVRS: unrecognized revision",
            Self::HardwareDescribed => b"IVRS: basic framing OK; IOMMU described",
        }
    }

    fn observe(&mut self, table: Option<&[u8]>) {
        *self = if *self == Self::Absent { ivrs_description(table) } else { Self::Invalid };
    }
}

fn description_header(table: &[u8], signature: &[u8; 4]) -> bool {
    table.len() >= 48 && table.get(..4) == Some(signature.as_slice()) &&
        u32_at(table, 4).map(|n| n as usize) == Some(table.len()) && checksum(table)
}

fn remapping_record(rest: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = u16::from_le_bytes(rest.get(2..4)?.try_into().ok()?) as usize;
    if length < 4 { return None; }
    Some((rest.get(..length)?, rest.get(length..)?))
}

// Intel VT-d rev 5.0 section 8.3/8.3.1: DRHD's Size is a log2 page
// count, not a byte count. Only check basic encoding, never dereference.
fn drhd_framing(record: &[u8]) -> Option<()> {
    if record.len() < 16 || record[4] & !1 != 0 || record[5] & 0xf0 != 0 {
        return None;
    }
    let size = 4096u64 << record[5];
    let base = u64_at(record, 8)?;
    if base == 0 || base & (size - 1) != 0 || base.checked_add(size).is_none() {
        return None;
    }
    let mut scopes = &record[16..];
    while !scopes.is_empty() {
        let length = *scopes.get(1)? as usize;
        if length < 6 { return None; }
        let entry = scopes.get(..length)?;
        if matches!(entry[0], 1..=5) &&
            (length < 8 || length % 2 != 0 ||
             entry[6..].chunks_exact(2).any(|path| path[0] >= 32 || path[1] >= 8)) {
            return None;
        }
        scopes = &scopes[length..];
    }
    Some(())
}

// Intel VT-d section 8.1/8.2. This is deliberately not a complete DMAR
// semantic validator: other structures and source-to-unit coverage still
// require the backend. Unknown records are skipped by their bounded length.
fn dmar_description(table: Option<&[u8]>) -> DmarDescription {
    use DmarDescription::*;
    let Some(table) = table else { return Invalid; };
    if !description_header(table, b"DMAR") { return Invalid; }
    if table[8] != 1 { return UnsupportedRevision; }
    if table[37] & !7 != 0 || table[38..48].iter().any(|&b| b != 0) { return Invalid; }
    let mut rest = &table[48..];
    let mut drhd = false;
    while !rest.is_empty() {
        let Some((record, next)) = remapping_record(rest) else { return Invalid; };
        if record[..2] == [0, 0] {
            if drhd_framing(record).is_none() { return Invalid; }
            drhd = true;
        }
        rest = next;
    }
    if !drhd { return Invalid; }
    if table[37] & 1 == 0 { NoIr }
    else if table[37] & 2 != 0 { OptOut }
    else { IrDeclared }
}

// AMD IOMMU rev 3.10 section 5.2: distinguish IVRS from Intel DMAR,
// and check the basic IVDB framing/known IVHD fixed header sizes. No
// inference of XTSup, device coverage or active state from this summary.
fn ivrs_description(table: Option<&[u8]>) -> IvrsDescription {
    use IvrsDescription::*;
    let Some(table) = table else { return Invalid; };
    if !description_header(table, b"IVRS") { return Invalid; }
    if !matches!(table[8], 1 | 2) { return UnsupportedRevision; }
    if table[40..48].iter().any(|&b| b != 0) { return Invalid; }
    let mut rest = &table[48..];
    let mut ivhd = false;
    while !rest.is_empty() {
        let Some((record, next)) = remapping_record(rest) else { return Invalid; };
        let minimum = match record[0] {
            0x10 => 24,
            0x11 => 40,
            0x40 if table[8] == 2 => 40,
            0x40 => return Invalid,
            _ => 0,
        };
        if minimum != 0 {
            if record.len() < minimum || u64_at(record, 8) == Some(0) { return Invalid; }
            ivhd = true;
        }
        rest = next;
    }
    if ivhd { HardwareDescribed } else { Invalid }
}

// Intel VT-d 5.0 section 8.3.1/8.3.1.1: type 3 explicitly identifies
// the MADT I/O APIC. INCLUDE_PCI_ALL alone does not cover this source.
// A one-hop entry gives the firmware source ID, including for an integrated
// non-enumerable device. Multi-hop paths require real PCI bridge resolution.
fn dmar_io_link(table: Option<&[u8]>, description: DmarDescription, id: u8) -> IoApicLink {
    use IoApicLink::*;
    match description {
        DmarDescription::Absent => return Undescribed,
        DmarDescription::Invalid => return Invalid,
        DmarDescription::UnsupportedRevision => return Unsupported,
        _ => (),
    }
    let Some(table) = table else { return Invalid; };
    let mut rest = &table[48..];
    let mut link = Undescribed;
    let mut unsupported = false;
    while !rest.is_empty() {
        let Some((unit, next)) = remapping_record(rest) else { return Invalid; };
        rest = next;
        if unit[..2] != [0, 0] { continue; }
        if drhd_framing(unit).is_none() { return Invalid; }
        let segment = u16::from_le_bytes([unit[6], unit[7]]);
        let base = u64_at(unit, 8).unwrap();
        let mut scopes = &unit[16..];
        while !scopes.is_empty() {
            // drhd_framing has checked every bound, length and path pair.
            let n = scopes[1] as usize;
            let scope = &scopes[..n];
            scopes = &scopes[n..];
            if !matches!(scope[0], 1..=5) { unsupported = true; continue; }
            if unit[4] & 1 != 0 && matches!(scope[0], 1 | 2) { return Invalid; }
            if scope[0] != 3 { continue; }
            if scope[2..4] != [0, 0] { return Invalid; }
            if scope[4] != id { continue; }
            let Some(path) = DmarPath::from_scope(segment, base, scope) else { return Invalid; };
            link.claim(Dmar(path));
        }
    }
    if matches!(link, Conflict) { Conflict } else if unsupported { Unsupported } else { link }
}

// AMD IOMMU 48882 rev 3.10, section 5.2.2.1, tables 87, 103, 105, 107, 108.
// The IVHD header identifies the unit and its segment. Special device 48h,
// variety 1, identifies an I/O APIC by MADT handle and its assigned DevIDb.
// Neither an ALL/range entry nor an HPET handle identifies an I/O APIC.
// Alternative IVHD versions require selection/consistency policy: report
// mixed types as unsupported rather than treating alternatives as duplicates.
fn ivrs_io_link(table: Option<&[u8]>, description: IvrsDescription, id: u8) -> IoApicLink {
    use IoApicLink::*;
    match description {
        IvrsDescription::Absent => return Undescribed,
        IvrsDescription::Invalid => return Invalid,
        IvrsDescription::UnsupportedRevision => return Unsupported,
        IvrsDescription::HardwareDescribed => (),
    }
    let Some(table) = table else { return Invalid; };
    let mut rest = &table[48..];
    let mut link = Undescribed;
    let mut ivhd_type = None;
    let mut mixed = false;
    let mut unsupported = false;
    while !rest.is_empty() {
        let Some((unit, next)) = remapping_record(rest) else { return Invalid; };
        rest = next;
        let header = match unit[0] {
            0x10 => 24,
            0x11 | 0x40 => 40,
            0x20..=0x22 => continue, // IVMD, not a source declaration.
            _ => { unsupported = true; continue; }
        };
        if ivhd_type.is_some_and(|kind| kind != unit[0]) { mixed = true; }
        ivhd_type = Some(unit[0]);
        if unit.len() <= header || (unit[0] == 0x40 && table[36] & 1 == 0) { return Invalid; }
        let device = u16::from_le_bytes([unit[4], unit[5]]);
        let capability = u16::from_le_bytes([unit[6], unit[7]]);
        let base = u64_at(unit, 8).unwrap();
        let segment = u16::from_le_bytes([unit[16], unit[17]]);
        // Minimum architectural alignment; actual aperture size, capabilities
        // and ownership remain unknown, so the address is diagnostic only.
        if base == 0 || base & 0x3fff != 0 || base.checked_add(0x4000).is_none() ||
            !(0x40..=0xfc).contains(&capability) || capability & 3 != 0 { return Invalid; }

        let mut entries = &unit[header..];
        let mut range = None;
        let mut variable = false;
        while !entries.is_empty() {
            let kind = entries[0];
            let n = match kind {
                0..=4 => 4,
                0x42 | 0x43 | 0x46 | 0x47 | 0x48 => 8,
                0xf0 if unit[0] == 0x40 => {
                    let Some(&uid_len) = entries.get(21) else { return Invalid; };
                    // Table 108 supplies the length explicitly. This scan
                    // does not interpret the unrelated ACPI UID payload.
                    if !matches!((entries[20], uid_len), (0, 0) | (1 | 2, 1..=255)) {
                        return Invalid;
                    }
                    variable = true;
                    22 + usize::from(uid_len)
                }
                _ => { unsupported = true; break; }
            };
            let Some(entry) = entries.get(..n) else { return Invalid; };
            entries = &entries[n..];
            if variable && kind != 0xf0 { return Invalid; }
            let devid = u16::from_le_bytes([entry[1], entry[2]]);
            // Ranges are immediately terminated by type 4. They do not
            // identify an I/O APIC, but malformed framing must not hide one.
            if let Some(first) = range.take() {
                if kind != 4 || devid < first { return Invalid; }
                continue;
            }
            match kind {
                3 | 0x43 | 0x47 => range = Some(devid),
                4 => return Invalid,
                0x48 => {
                    if devid != 0 { return Invalid; }
                    match entry[7] {
                        1 if entry[4] == id => {
                            let source = u16::from_le_bytes([entry[5], entry[6]]);
                            link.claim(IvrsSpecial { segment, unit: base, device, capability, source });
                        }
                        1 | 2 => (),
                        _ => unsupported = true,
                    }
                }
                _ => (),
            }
        }
        if range.is_some() { return Invalid; }
    }
    // A mixed representation is not a conflict by itself. Do not select
    // any candidate before understanding IVHD alternative representations.
    if mixed { Unsupported } else if matches!(link, Conflict) { Conflict }
    else if unsupported { Unsupported } else { link }
}

// SPCR v1--v4 and DBG2 Table 3 describe a firmware console, not device
// presence or ownership. Only compare with the existing byte-I/O COM1
// driver and the MADT-resolved ISA IRQ4; never use SPCR to access hardware.
pub(crate) const LEGACY_COM1: u16 = 0x3f8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpcrDescription {
    Absent, Invalid, UnsupportedRevision, Disabled, UnsupportedTransport,
    UnsupportedRouting, UnsupportedSettings, MatchingCom1,
}

impl SpcrDescription {
    pub(crate) fn diagnostic(self) -> &'static [u8] {
        match self {
            Self::Absent => b"SPCR: not supplied; independent legacy COM1 probe",
            Self::Invalid => b"SPCR: invalid or ambiguous declaration; not adopted",
            Self::UnsupportedRevision => b"SPCR: unknown revision; not adopted",
            Self::Disabled => b"SPCR: firmware redirection disabled",
            Self::UnsupportedTransport => b"SPCR: transport differs from supported legacy COM1",
            Self::UnsupportedRouting => b"SPCR: IRQ differs from legacy COM1 route or is unqualified",
            Self::UnsupportedSettings => b"SPCR: COM1 settings differ from current driver",
            Self::MatchingCom1 => b"SPCR: matches legacy COM1 description; not a device probe",
        }
    }
}

// v4 adds a mandatory NUL-terminated ASCII namespace reference (or ".").
// This only checks the encoding; it does not resolve a namespace object.
fn spcr_namespace(table: &[u8]) -> Option<()> {
    let len = u16::from_le_bytes(table.get(84..86)?.try_into().ok()?) as usize;
    let offset = u16::from_le_bytes(table.get(86..88)?.try_into().ok()?) as usize;
    let end = offset.checked_add(len)?;
    if offset < 88 || len < 2 || end != table.len() { return None; }
    let name = table.get(offset..end)?.strip_suffix(&[0])?;
    if name == b"." { return Some(()); }
    let path = name.strip_prefix(b"\\")?;
    let valid = path.split(|&b| b == b'.').all(|part| {
        (1..=4).contains(&part.len()) &&
            (part[0].is_ascii_uppercase() || part[0] == b'_') &&
            part.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    });
    valid.then_some(())
}

pub(crate) fn spcr_description(table: Option<&[u8]>, platform: &Platform) -> SpcrDescription {
    use SpcrDescription::*;
    let Some(t) = table else { return Invalid; };
    if t.len() < 36 || t.get(..4) != Some(b"SPCR") ||
        u32_at(t, 4).map(|n| n as usize) != Some(t.len()) || !checksum(t) {
        return Invalid;
    }
    let revision = t[8];
    match revision {
        0 => return Invalid,
        1..=3 if t.len() != 80 => return Invalid,
        4 if spcr_namespace(t).is_none() => return Invalid,
        1..=4 => (),
        _ => return UnsupportedRevision,
    }
    if t[37..40] != [0; 3] || t[63] != 0 ||
        (revision <= 2 && u32_at(t, 76) != Some(0)) { return Invalid; }
    let interface = t[36];
    if (revision == 1 && interface > 1) || (revision >= 2 && interface == 7) {
        return Invalid;
    }
    let address = u64_at(t, 44).unwrap();
    if address == 0 { return Disabled; }
    let (space, width, offset, access) = (t[40], t[41], t[42], t[43]);
    if matches!(space, 0x0c..=0x7e) || access > 4 { return Invalid; }
    // The fixed 16550 interfaces span eight consecutive byte registers.
    // DBG2 subtype 0x12 specifies stride and transfer size in its GAS.
    // Validate that entire aperture for recognized 16550 layouts, even for
    // an unsupported address/transport; other devices are not mapped here.
    let gas_16550 = revision >= 2 && interface == 0x12;
    let register_bytes = if access == 0 { 1u64 } else { 1u64 << (access - 1) };
    let extent = if gas_16550 {
        if !matches!(width, 8 | 16 | 32 | 64) || offset != 0 || access == 0 ||
            u64::from(width) < register_bytes * 8 { return Invalid; }
        7 * u64::from(width / 8) + register_bytes
    } else if interface <= 1 {
        7 + register_bytes
    } else {
        register_bytes
    };
    if matches!(space, 0 | 1) {
        let Some(last) = address.checked_add(extent - 1) else { return Invalid; };
        if space == 1 && last > u64::from(u16::MAX) { return Invalid; }
    }
    let irq_type = t[52];
    let irq = t[53];
    let allowed_irq_bits = if revision == 4 { 0x1f } else { 0x0f };
    if irq_type & !allowed_irq_bits != 0 ||
        (irq_type & !1).count_ones() > 1 ||
        (irq_type & 1 != 0 && !matches!(irq, 2..=7 | 9..=12 | 14..=15)) {
        return Invalid;
    }
    let gsi = u32_at(t, 54).unwrap();
    if !matches!(t[58], 0 | 3 | 4 | 6 | 7) || t[59] != 0 ||
        t[60] != 1 || t[61] & !7 != 0 || t[62] > 3 { return Invalid; }
    let precise = if revision == 4 { u32_at(t, 80).unwrap() } else { 0 };
    if precise != 0 && t[58] != 0 { return Invalid; }
    let device = u16::from_le_bytes([t[64], t[65]]);
    let vendor = u16::from_le_bytes([t[66], t[67]]);
    let pci_flags = u32_at(t, 71).unwrap();
    let non_pci = device == u16::MAX && vendor == u16::MAX;
    if (device == u16::MAX) != (vendor == u16::MAX) ||
        pci_flags & !1 != 0 || t[69] >= 32 || t[70] >= 8 ||
        (non_pci && t[68..76] != [0; 8]) { return Invalid; }

    // Rev1 interface 1 is a 16450, rev2+ interface 1 is the DBGP subset.
    // Neither declaration guarantees the full register set used here.
    if !non_pci || !(interface == 0 || gas_16550) || space != 1 ||
        width != 8 || offset != 0 || !matches!(access, 0 | 1) ||
        address != u64::from(LEGACY_COM1) {
        return UnsupportedTransport;
    }
    // The runtime driver uses the MADT's IRQ4 -> GSI and an I/O APIC.
    // Inactive IRQ/GSI fields carry no meaning. PIC-only, polled, foreign
    // interrupt controllers, inconsistent PCAT declarations and alternate
    // GSIs do not qualify this route. Actual I/O APIC coverage/readback
    // remains the existing runtime driver's responsibility.
    if irq_type & 2 == 0 || (irq_type & 1 != 0) != platform.legacy_pic ||
        (irq_type & 1 != 0 && irq != 4) || gsi != platform.serial_irq.gsi ||
        !platform.io_apics[..platform.io_count].iter().any(|io| io.gsi <= gsi) {
        return UnsupportedRouting;
    }
    // The current driver programs the legacy 1.8432 MHz clock divisor and
    // 115200/8N1 without flow control. Zero clock/rate are indeterminate,
    // not a claim that firmware's current settings are known or preserved.
    let clock = u32_at(t, 76).unwrap();
    if !matches!(clock, 0 | 1_843_200) || !matches!(t[58], 0 | 7) ||
        !matches!(precise, 0 | 115_200) || t[61] != 0 {
        return UnsupportedSettings;
    }
    MatchingCom1
}

pub struct Platform {
    pub(crate) spcr: SpcrDescription,
    pub(crate) dmar: DmarDescription,
    pub(crate) ivrs: IvrsDescription,
    pub pci: PciWindows,
    pub lapic: usize,
    pub pm_timer: Option<PmTimer>,
    pub hpet: usize,
    pub topology: CpuTopology,
    pub legacy_pic: bool,
    pub legacy_pit_probe: bool,
    pub ps2_controller: bool,
    pub io_apics: [IoApic; MAX_IO_APICS],
    pub io_count: usize,
    pub serial_irq: IsaInterrupt,
    pub keyboard_irq: IsaInterrupt,
    serial_override: bool,
    keyboard_override: bool,
}

/// This profile maps one complete HPET register page, with 64-bit MMIO reads.
/// Capability/period validation happens against the device before it is used.
#[allow(non_snake_case)]
fn hpetAddress(aBytes: &[u8]) -> Option<usize> {
    if aBytes.len() < 56 || aBytes.get(..4)? != b"HPET" ||
       u32_at(aBytes, 4)? as usize != aBytes.len() || !checksum(aBytes) ||
       aBytes[40] != 0 || !matches!(aBytes[41], 0 | 32 | 64) ||
       aBytes[42] != 0 || !matches!(aBytes[43], 0 | 3 | 4) { return None; }
    let pAddress = usize::try_from(u64_at(aBytes, 44)?).ok()?;
    // Keep hardware outside the sole user PML4 slot and canonical low half.
    (pAddress != 0 && pAddress & 4095 == 0 && pAddress < (1usize << 39))
        .then_some(pAddress)
}

/// FADT IA-PC Boot Architecture Flags, offset 109, bit 1 (ACPI §5.2.9).
/// FADT revision 1/2 predates the 8042 flag; retain conventional legacy
/// discovery there. A truncated modern FADT is invalid, not permission to
/// probe an undeclared controller.
pub(crate) fn fadt_8042(table: &[u8]) -> Option<bool> {
    if table.len() < 36 || table.get(..4)? != b"FACP" ||
       u32_at(table, 4)? as usize != table.len() || !checksum(table) {
        return None;
    }
    if table[8] < 3 { return Some(true); }
    let flags = u16::from_le_bytes(table.get(109..111)?.try_into().ok()?);
    Some(flags & 2 != 0)
}

/// MADT PCAT_COMPAT declares the legacy dual 8259 interrupt model,
/// not proof of an 8254. Permit only a bounded, validated legacy PIT
/// probe on that compatibility path, with a valid non-reduced FADT.
/// IA-PC LEGACY_DEVICES alone describes user-visible ISA/LPC devices,
/// and is not a PIT presence flag. Never probe on reduced platforms.
pub(crate) fn legacy_pit_probe(legacy_pic: bool, fadt: Option<&[u8]>) -> bool {
    if !legacy_pic { return false; }
    let Some(table) = fadt else { return false; };
    table.len() >= 116 && table.get(..4) == Some(b"FACP") &&
        u32_at(table, 4) == Some(table.len() as u32) && checksum(table) &&
        u32_at(table, 112).map_or(false, |flags| flags & (1 << 20) == 0)
}

/// ACPI 6.6 FADT §5.2.9 and PM_TMR §4.8.3.3. Prefer a usable
/// extended address, otherwise the legacy I/O address. HW_REDUCED_ACPI
/// machines need not implement any of these registers.
pub(crate) fn fadt_pm_timer(table: &[u8], mut usable: impl FnMut(PmTimer) -> bool) -> Option<PmTimer> {
    if table.len() < 116 || table.get(..4)? != b"FACP" ||
       u32_at(table, 4)? as usize != table.len() || !checksum(table) { return None; }
    let flags = u32_at(table, 112)?;
    if flags & (1 << 20) != 0 || table[91] != 4 { return None; }
    let wide = flags & (1 << 8) != 0;
    if let Some(gas) = table.get(208..220) {
        // A declared 24-bit counter still occupies a 32-bit register.
        // Access size 0 is the legacy unspecified encoding.
        if gas[2] == 0 && matches!(gas[3], 0 | 3) &&
           (matches!(gas[1], 0 | 32) || gas[1] == 24 && !wide) {
            if let Some(timer) = PmTimer::from_address(gas[0], u64_at(gas, 4)?, wide) {
                if usable(timer) { return Some(timer); }
            }
        }
    }
    let timer = PmTimer::from_address(1, u32_at(table, 76)? as u64, wide)?;
    usable(timer).then_some(timer)
}

/// Only permit a UC device mapping if the containing page is not firmware
/// data, loader data/code or conventional RAM. A firmware MMIO aperture
/// need not appear in GetMemoryMap at all.
pub(crate) fn timer_mmio_page_ok(map: &[u8], stride: usize, address: usize) -> bool {
    if stride < 40 || map.len() % stride != 0 { return false; }
    let first = (address & !4095) as u64;
    for d in map.chunks_exact(stride) {
        let Some(kind) = u32_at(d, 0) else { return false; };
        let Some(start) = u64_at(d, 8) else { return false; };
        let Some(end) = u64_at(d, 24).and_then(|n| n.checked_mul(4096))
            .and_then(|n| start.checked_add(n)) else { return false; };
        if first < end && start < first + 4096 && !matches!(kind, 0 | 11) {
            return false;
        }
    }
    true
}

impl Platform {
    pub(crate) fn new() -> Self {
        Self { spcr: SpcrDescription::Absent, dmar: DmarDescription::Absent, ivrs: IvrsDescription::Absent,
        pci: PciWindows::new(), lapic: 0, pm_timer: None, hpet: 0, topology: CpuTopology::new(), legacy_pic: false, legacy_pit_probe: false, ps2_controller: true,
        io_apics: [IoApic::EMPTY; MAX_IO_APICS], io_count: 0,
        serial_irq: IsaInterrupt { gsi: 4, low: false, level: false }, serial_override: false,
        keyboard_irq: IsaInterrupt { gsi: 1, low: false, level: false }, keyboard_override: false }
    }

    pub fn pm_timer_mmio(&self) -> Option<usize> { self.pm_timer.and_then(PmTimer::mmio) }

    pub(crate) fn madt(&mut self, bytes: &[u8]) -> Option<()> {
        self.lapic = u32_at(bytes, 36)? as usize;
        self.legacy_pic = u32_at(bytes, 40)? & 1 != 0;
        let mut rest = bytes.get(44..)?;
        while !rest.is_empty() {
            let length = *rest.get(1)? as usize;
            if length < 2 { return None; }
            let e = rest.get(..length)?;
            match e[0] {
                0 => {
                    if e.len() != 8 { return None; }
                    self.topology.add(u32::from(e[3]), u32_at(e, 4)?, true)?;
                }
                1 => {
                    if e.len() != 12 || e[3] != 0 { return None; }
                    let address = u32_at(e, 4)? as usize;
                    let gsi = u32_at(e, 8)?;
                    if address == 0 || address % 4096 != 0 ||
                        self.io_apics[..self.io_count].iter().any(|io| io.address == address || io.gsi == gsi) { return None; }
                    *self.io_apics.get_mut(self.io_count)? = IoApic { address, gsi, firmware_id: e[2], ..IoApic::EMPTY };
                    self.io_count += 1;
                }
                2 if e.get(2) == Some(&0) && (e.get(3) == Some(&4) || e.get(3) == Some(&1)) => {
                    let keyboard = e[3] == 1;
                    if if keyboard { self.keyboard_override } else { self.serial_override } { return None; }
                    let flags = u16::from_le_bytes(e.get(8..10)?.try_into().ok()?);
                    if flags & !15 != 0 || flags & 3 == 2 || (flags >> 2) & 3 == 2 { return None; }
                    let irq = IsaInterrupt { gsi: u32_at(e, 4)?, low: flags & 3 == 3,
                                             level: (flags >> 2) & 3 == 3 };
                    if keyboard { self.keyboard_irq = irq; self.keyboard_override = true; }
                    else { self.serial_irq = irq; self.serial_override = true; }
                }
                9 => {
                    if e.len() != 16 { return None; }
                    let flags = u32_at(e, 8)?;
                    if flags & 3 != 0 && e[2..4] != [0, 0] { return None; }
                    self.topology.add(u32_at(e, 4)?, flags, false)?;
                }
                5 => { self.lapic = u64_at(e, 4)? as usize; }
                _ => (),
            }
            rest = &rest[length..];
        }
        (!self.topology.enabled().ids().is_empty() && self.lapic != 0 && self.lapic % 4096 == 0).then_some(())
    }
}

pub unsafe fn discover(info: &BootInfo, map: &[u8]) -> Option<Platform> {
    let fw = Firmware { map, stride: info.descriptor_size as usize };
    let rsdp = fw.bytes(info.rsdp, 36)?;
    if &rsdp[..8] != b"RSD PTR " || rsdp[15] < 2 || !checksum(&rsdp[..20]) { return None; }
    let length = u32_at(rsdp, 20)? as usize;
    if length < 36 || !checksum(fw.bytes(info.rsdp, length)?) { return None; }
    let xsdt = u64_at(rsdp, 24)?;
    let (root, width) = if xsdt != 0 {
        (fw.table(xsdt)?, 8)
    } else {
        (fw.table(u32_at(rsdp, 16)? as u64)?, 4)
    };
    if &root[..4] != (if width == 8 { b"XSDT" } else { b"RSDT" }) ||
        (root.len()-36) % width != 0 { return None; }
    let mut p = Platform::new();
    let mut fadt_table = None;
    let mut dmar_table = None;
    let mut ivrs_table = None;
    let mut hpet_seen = false;
    let mut spcr_seen = false;
    let mut spcr_table = None;
    for entry in root[36..].chunks_exact(width) {
        let address = if width == 8 { u64_at(entry, 0)? } else { u32_at(entry, 0)? as u64 };
        match fw.bytes(address, 4)? {
            b"MCFG" => p.pci.parse(fw.table(address)?)?,
            b"APIC" => p.madt(fw.table(address)?)?,
            b"DMAR" => {
                let table = fw.table(address);
                if p.dmar == DmarDescription::Absent { dmar_table = table; }
                p.dmar.observe(table);
            }
            b"IVRS" => {
                let table = fw.table(address);
                if p.ivrs == IvrsDescription::Absent { ivrs_table = table; }
                p.ivrs.observe(table);
            }
            b"SPCR" => {
                // Optional metadata: even a malformed/duplicate table must
                // not disable the independently detected legacy console.
                spcr_table = if spcr_seen { None } else { fw.table(address) };
                spcr_seen = true;
            }
            b"HPET" => {
                if hpet_seen { return None; }
                hpet_seen = true;
                // HPET is optional. An invalid table cannot authorize MMIO.
                p.hpet = fw.table(address).and_then(hpetAddress).unwrap_or(0);
            }
            b"FACP" => {
                if fadt_table.is_some() { return None; }
                let fadt = fw.table(address)?;
                p.ps2_controller = fadt_8042(fadt)?;
                fadt_table = Some(fadt);
            }
            _ => (),
        }
    }
    // Resolve only after scanning the complete root, regardless of ACPI table
    // order. No firmware slice survives discovery or the CR3 switch.
    if spcr_seen { p.spcr = spcr_description(spcr_table, &p); }
    for i in 0..p.io_count {
        let id = p.io_apics[i].firmware_id;
        if p.io_apics[..p.io_count].iter().filter(|io| io.firmware_id == id).count() != 1 {
            // Existing legacy routing uses validated GSI/address, not this ID.
            // Keep it unchanged, but never attribute an ambiguous firmware ID.
            p.io_apics[i].dmar_link = IoApicLink::Conflict;
            p.io_apics[i].ivrs_link = IoApicLink::Conflict;
        } else {
            p.io_apics[i].dmar_link = dmar_io_link(dmar_table, p.dmar, id);
            p.io_apics[i].ivrs_link = ivrs_io_link(ivrs_table, p.ivrs, id);
        }
    }
    if p.hpet != 0 {
        let fb_start = info.framebuffer as usize;
        let fb_end = (info.stride as usize).checked_mul(info.height as usize)?
            .checked_mul(4)?.checked_add(fb_start)?;
        if !timer_mmio_page_ok(map, fw.stride, p.hpet) ||
           (p.hpet < fb_end && fb_start < p.hpet + 4096) ||
           p.hpet == p.lapic || p.io_apics[..p.io_count].iter().any(|io| io.address == p.hpet) ||
           p.pci.windows().iter().any(|w| {
               let (start, size) = w.mapping();
               (start..start+size).contains(&p.hpet)
           }) { p.hpet = 0; }
    }
    p.legacy_pit_probe = legacy_pit_probe(p.legacy_pic, fadt_table);
    if let Some(fadt) = fadt_table {
        p.pm_timer = fadt_pm_timer(fadt, |timer| {
            let Some(address) = timer.mmio() else { return true; };
            let page = address & !4095;
            let fb_start = info.framebuffer as usize;
            let Some(fb_end) = (info.stride as usize).checked_mul(info.height as usize)
                .and_then(|pixels| pixels.checked_mul(4)).and_then(|size| fb_start.checked_add(size))
                else { return false; };
            // The framebuffer is also MMIO, often absent from the firmware
            // map. Never remap any of its pages read-only as a timer.
            !(page < fb_end && fb_start < page + 4096) &&
                timer_mmio_page_ok(map, fw.stride, address) &&
                page != p.lapic && page != p.hpet &&
                !p.io_apics[..p.io_count].iter().any(|io| io.address == page) &&
                !p.pci.windows().iter().any(|w| {
                    let (start, size) = w.mapping();
                    (start..start+size).contains(&page)
                })
        });
    }
    (p.lapic != 0).then_some(p)
}

#[cfg(test)]
#[allow(non_snake_case)]
mod tests {
    use super::*;

    fn fixChecksum(aBytes: &mut [u8]) {
        aBytes[9] = 0;
        aBytes[9] = 0u8.wrapping_sub(aBytes.iter().fold(0u8, |pSum, pByte| pSum.wrapping_add(*pByte)));
    }

    fn hpetTable() -> Vec<u8> {
        let mut pBytes = vec![0u8; 56];
        pBytes[..4].copy_from_slice(b"HPET");
        pBytes[4..8].copy_from_slice(&56u32.to_le_bytes());
        pBytes[8] = 1;
        pBytes[36..40].copy_from_slice(&0x8086_a201u32.to_le_bytes());
        pBytes[44..52].copy_from_slice(&0xfed0_0000u64.to_le_bytes());
        fixChecksum(&mut pBytes);
        pBytes
    }

    #[test]
    fn acceptsSystemMemoryWithDeclaredOrUnspecifiedRegisterWidth() {
        let mut pBytes = hpetTable();
        assert_eq!(hpetAddress(&pBytes), Some(0xfed0_0000));
        pBytes[41] = 32;
        pBytes[43] = 3;
        fixChecksum(&mut pBytes);
        assert_eq!(hpetAddress(&pBytes), Some(0xfed0_0000));
        pBytes[41] = 64;
        pBytes[43] = 4;
        fixChecksum(&mut pBytes);
        assert_eq!(hpetAddress(&pBytes), Some(0xfed0_0000));
    }

    #[test]
    fn rejectsMalformedHeaderChecksumAndGasBeforeMapping() {
        let pValid = hpetTable();
        for pLength in 0..56 { assert_eq!(hpetAddress(&pValid[..pLength]), None); }
        for (pOffset, pValue) in [(0, b'X'), (4, 55), (9, pValid[9].wrapping_add(1)),
            (40, 1), (41, 16), (42, 1), (43, 2)] {
            let mut pBytes = pValid.clone();
            pBytes[pOffset] = pValue;
            if pOffset != 9 { fixChecksum(&mut pBytes); }
            assert_eq!(hpetAddress(&pBytes), None);
        }
    }

    #[test]
    fn rejectsZeroUnalignedAndUserRegionAddresses() {
        for pAddress in [0u64, 0xfed0_0008, 1 << 39, 1 << 47, u64::MAX] {
            let mut pBytes = hpetTable();
            pBytes[44..52].copy_from_slice(&pAddress.to_le_bytes());
            fixChecksum(&mut pBytes);
            assert_eq!(hpetAddress(&pBytes), None);
        }
    }
}
