//! Compile the actual ACPI parser and its HPET table validation on the host.
//! No firmware address is dereferenced by these pure table-decoding tests.
#![allow(dead_code, non_snake_case)]

pub struct BootInfo {
    pub rsdp: u64, pub descriptor_size: u64, pub framebuffer: *mut u32,
    pub stride: u32, pub height: u32,
}

#[path = "../../kernel/reference_clock.rs"]
mod reference_clock;

#[path = "../../kernel/acpi.rs"]
mod acpi;
#[path = "../../kernel/cpu_topology.rs"]
mod cpu_topology;
#[path = "../../kernel/ioapic.rs"]
mod ioapic;

// Compile the actual PCI inventory/path implementation. Only unrelated
// device bindings and serial output are unavailable on this host.
#[path = "../../kernel/pci.rs"]
mod pci;
mod pci_irq {
    pub struct Oxford;
    impl Oxford {
        pub unsafe fn discover(_: u16, _: u16, _: usize, _: u8, _: u8)
            -> Result<Self, &'static [u8]> { panic!("host must not bind a PCI device") }
    }
}
mod ahci { pub struct Controller { pub cfg: usize, pub abar: usize } }
unsafe fn serial(_: &[u8]) { panic!("host must not access serial hardware"); }


fn fadt(revision: u8, length: usize, flags: u16) -> Vec<u8> {
    let mut table=vec![0u8;length];
    table[..4].copy_from_slice(b"FACP");
    table[4..8].copy_from_slice(&(length as u32).to_le_bytes());
    table[8]=revision;
    if length>=111 { table[109..111].copy_from_slice(&flags.to_le_bytes()); }
    table[9]=0u8.wrapping_sub(table.iter().fold(0u8,|sum,b|sum.wrapping_add(*b)));
    table
}
#[test]
fn fadtControlsLegacy8042Discovery() {
    assert_eq!(acpi::fadt_8042(&fadt(1,116,0)),Some(true));
    for revision in [3,4,5,6] {
        for flags in [0,1,2,3,4,0x100,0x102] {
            assert_eq!(acpi::fadt_8042(&fadt(revision,244,flags)),Some(flags&2!=0));
        }
        assert_eq!(acpi::fadt_8042(&fadt(revision,110,0)),None);
    }
    let mut invalid=fadt(6,244,2);
    invalid[109]^=1;
    assert_eq!(acpi::fadt_8042(&invalid),None);
}

use reference_clock::{PmAccess, PmTimer};

fn pm_fadt(length: usize, flags: u32, legacy: u32, extended: Option<(u8,u8,u8,u8,u64)>) -> Vec<u8> {
    let mut table = fadt(if length == 116 { 1 } else { 6 }, length, 0);
    table[76..80].copy_from_slice(&legacy.to_le_bytes());
    table[91] = 4;
    table[112..116].copy_from_slice(&flags.to_le_bytes());
    if let Some((space,width,offset,access,address)) = extended {
        table[208..212].copy_from_slice(&[space,width,offset,access]);
        table[212..220].copy_from_slice(&address.to_le_bytes());
    }
    fix_pm_checksum(&mut table);
    table
}

fn fix_pm_checksum(table: &mut [u8]) {
    table[9] = 0;
    table[9] = 0u8.wrapping_sub(table.iter().fold(0u8, |sum,b| sum.wrapping_add(*b)));
}

#[test]
fn acpi_pm_timer_width_transport_and_extended_precedence() {
    for wide in [false,true] {
        let flags = if wide { 1 << 8 } else { 0 };
        let legacy = pm_fadt(116, flags, 0x408, None);
        assert_eq!(acpi::fadt_pm_timer(&legacy, |_| true),
                   Some(PmTimer { access: PmAccess::Io(0x408), wide }));
        let extended_io = pm_fadt(244, flags, 0x408, Some((1,32,0,3,0x804)));
        assert_eq!(acpi::fadt_pm_timer(&extended_io, |_| true),
                   Some(PmTimer { access: PmAccess::Io(0x804), wide }));
        let extended_mmio = pm_fadt(244, flags, 0x408, Some((0,32,0,3,0xfed8_0010)));
        assert_eq!(acpi::fadt_pm_timer(&extended_mmio, |_| true),
                   Some(PmTimer { access: PmAccess::Memory(0xfed8_0010), wide }));
        // Mapping policy may reject an otherwise valid extended address.
        assert_eq!(acpi::fadt_pm_timer(&extended_mmio, |t| t.mmio().is_none()),
                   Some(PmTimer { access: PmAccess::Io(0x408), wide }));
    }
}

#[test]
fn acpi_pm_timer_optional_reduced_and_malformed_metadata() {
    let absent = pm_fadt(244, 0, 0, None);
    assert_eq!(acpi::fadt_pm_timer(&absent, |_| true), None);
    let reduced = pm_fadt(244, 1<<20, 0x408, Some((1,32,0,3,0x804)));
    assert_eq!(acpi::fadt_pm_timer(&reduced, |_| true), None);
    for gas in [(2,32,0,3,0x408), (1,16,0,3,0x408), (1,32,1,3,0x408),
                (1,32,0,2,0x408), (1,32,0,3,0xfffe), (0,32,0,3,0xfed8_0002),
                (0,32,0,3,1u64<<39), (0,32,0,3,0)] {
        let table = pm_fadt(244, 0, 0, Some(gas));
        assert_eq!(acpi::fadt_pm_timer(&table, |_| true), None);
    }
    let mut table = pm_fadt(244, 0, 0x408, None);
    table[91] = 2;
    fix_pm_checksum(&mut table);
    assert_eq!(acpi::fadt_pm_timer(&table, |_| true), None);
    table[91] = 4; // checksum is now wrong
    assert_eq!(acpi::fadt_pm_timer(&table, |_| true), None);
    for length in 0..116 {
        assert_eq!(acpi::fadt_pm_timer(&table[..length], |_| true), None);
    }
}

#[test]
fn pm_mmio_mapping_refuses_conflicting_firmware_pages() {
    let mut descriptor = [0u8;48];
    let address = 0xfed8_0010usize;
    descriptor[8..16].copy_from_slice(&((address & !4095) as u64).to_le_bytes());
    descriptor[24..32].copy_from_slice(&1u64.to_le_bytes());
    for kind in [0u32,11] {
        descriptor[..4].copy_from_slice(&kind.to_le_bytes());
        assert!(acpi::timer_mmio_page_ok(&descriptor,48,address));
    }
    for kind in [1u32,2,3,4,5,6,7,8,9,10,12,13,14] {
        descriptor[..4].copy_from_slice(&kind.to_le_bytes());
        assert!(!acpi::timer_mmio_page_ok(&descriptor,48,address));
    }
    assert!(acpi::timer_mmio_page_ok(&descriptor,48,address+4096));
    assert!(!acpi::timer_mmio_page_ok(&descriptor[..47],48,address));
    descriptor[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(!acpi::timer_mmio_page_ok(&descriptor,48,address));
}


#[test]
fn legacy_pit_probe_requires_legacy_pic_and_valid_nonreduced_acpi() {
    let normal=pm_fadt(244,0,0,None);
    assert!(acpi::legacy_pit_probe(true,Some(&normal)));
    assert!(!acpi::legacy_pit_probe(false,Some(&normal)));
    assert!(!acpi::legacy_pit_probe(true,None));
    // A user-visible ISA/LPC device declaration is not a PIT declaration.
    let legacy_devices=fadt(6,244,1);
    assert!(!acpi::legacy_pit_probe(false,Some(&legacy_devices)));
    let reduced=pm_fadt(244,1<<20,0,None);
    assert!(!acpi::legacy_pit_probe(true,Some(&reduced)));
    let mut malformed=normal.clone();
    malformed[112]^=1;
    assert!(!acpi::legacy_pit_probe(true,Some(&malformed)));
    for size in 0..116 {
        assert!(!acpi::legacy_pit_probe(true,Some(&normal[..size])));
    }
    assert!(acpi::legacy_pit_probe(true,Some(&pm_fadt(116,0,0,None))));
}

// Actual MADT record parser, including ACPI type 0 and type 9. No
// hardware MMIO is executed: invalid destinations are rejected first.
fn lapic_record(id: u8, flags: u32) -> Vec<u8> {
    let mut entry=vec![0,8,0,id];
    entry.extend_from_slice(&flags.to_le_bytes());
    entry
}
fn x2apic_record(id: u32, flags: u32) -> Vec<u8> {
    let mut entry=vec![9,16,0,0];
    entry.extend_from_slice(&id.to_le_bytes());
    entry.extend_from_slice(&flags.to_le_bytes());
    entry.extend_from_slice(&id.to_le_bytes());
    entry
}
fn parse_madt(records: &[Vec<u8>]) -> Option<acpi::Platform> {
    let mut table=vec![0u8;44];
    table[..4].copy_from_slice(b"APIC");
    table[8]=5;
    table[36..40].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
    table[40..44].copy_from_slice(&1u32.to_le_bytes());
    for entry in records { table.extend_from_slice(entry); }
    let len=table.len() as u32;
    table[4..8].copy_from_slice(&len.to_le_bytes());
    fix_pm_checksum(&mut table);
    let mut platform=acpi::Platform::new();
    platform.madt(&table)?;
    Some(platform)
}

#[test]
fn madt_full_ids_dense_slots_and_firmware_order() {
    let high=0xffff_fffe;
    let platform=parse_madt(&[x2apic_record(256,1),lapic_record(201,1),
        x2apic_record(high,1),lapic_record(0,1),x2apic_record(255,1),
        x2apic_record(0x8000_0000,2)]).unwrap();
    let enabled=platform.topology.enabled();
    assert_eq!(enabled.ids(), &[0,201,255,256,high]);
    assert_eq!(enabled.firmware_order().collect::<Vec<_>>(), vec![256,201,high,0,255]);
    for (index,&id) in enabled.ids().iter().enumerate() {
        let slot=enabled.slot(id).unwrap();
        assert_eq!(slot.index(),index);
        assert_eq!(enabled.id_at(slot),Some(id));
    }
    assert_eq!(platform.topology.online_capable().ids(), &[0x8000_0000]);
    assert!(enabled.slot(0x8000_0000).is_none());
    assert!(enabled.slot(1).is_none());
    assert_eq!(enabled.validate_legacy(0),Err(b"APIC ID requires x2APIC transport" as &[u8]));
    for id in [255,256,high] {
        assert_eq!(enabled.legacy_target(id),Err(b"APIC ID requires x2APIC transport" as &[u8]));
    }
    for id in [1,0x8000_0000,u32::MAX] {
        assert_eq!(enabled.legacy_target(id),Err(b"APIC target absent or disabled" as &[u8]));
    }
}

#[test]
fn madt_boot_bsp_and_physical_destination_checks_precede_irq_mmio() {
    let platform=parse_madt(&[lapic_record(201,1),x2apic_record(7,1),
        lapic_record(254,1),lapic_record(8,2)]).unwrap();
    let roster=platform.topology.enabled();
    assert_eq!(roster.validate_legacy(201).unwrap().index(),1);
    assert!(roster.validate_legacy(8).is_err());
    assert!(roster.validate_legacy(0).is_err());
    assert!(roster.validate_legacy(256).is_err());
    for id in [7,201,254] {
        let target=roster.legacy_target(id).unwrap();
        assert_eq!(u32::from(target.id()),id);
        assert_eq!(target.high(),id<<24);
        assert_eq!(target.msi_address(),0xfee0_0000 | id<<12);
    }
    // Empty IOAPIC list is sufficient to test the real route entry point:
    // unknown/disabled targets fail before inspecting MMIO or GSI.
    for id in [8,0,255,256] {
        assert_eq!(unsafe { ioapic::Route::serial(&platform,id,0xe1) }.err(),
                   Some(b"APIC target absent or disabled" as &[u8]));
        assert_eq!(unsafe { ioapic::Route::keyboard(&platform,id,0xe2) }.err(),
                   Some(b"APIC target absent or disabled" as &[u8]));
    }
    assert_eq!(unsafe { ioapic::Route::serial(&platform,201,0xe1) }.err(),
               Some(b"ISA GSI has no IOAPIC" as &[u8]));
    let wide_only=parse_madt(&[x2apic_record(256,1)]).unwrap();
    assert_eq!(wide_only.topology.enabled().validate_legacy(0),
               Err(b"APIC ID requires x2APIC transport" as &[u8]));
    let wide=parse_madt(&[lapic_record(0,1),x2apic_record(256,1)]).unwrap();
    assert_eq!(unsafe { ioapic::Route::keyboard(&wide,256,0xe2) }.err(),
               Some(b"APIC ID requires x2APIC transport" as &[u8]));
}

#[test]
fn madt_enabled_online_capable_duplicates_and_reserved_ids() {
    // Neither flag: ignore contents, including broadcast placeholder IDs
    // and duplicates of an enabled record. Online Capable alone is offline.
    let platform=parse_madt(&[lapic_record(0,1),lapic_record(255,0),
        x2apic_record(u32::MAX,0),x2apic_record(0,0),x2apic_record(256,2)]).unwrap();
    assert_eq!(platform.topology.enabled().ids(), &[0]);
    assert_eq!(platform.topology.online_capable().ids(), &[256]);
    assert!(platform.topology.enabled().validate_legacy(0).is_ok());
    for entries in [
        vec![lapic_record(0,1),x2apic_record(0,1)],
        vec![lapic_record(0,1),x2apic_record(256,1),x2apic_record(256,1)],
        vec![lapic_record(0,1),x2apic_record(256,2),x2apic_record(256,1)],
        vec![lapic_record(0,1),x2apic_record(256,2),x2apic_record(256,2)],
        vec![lapic_record(0,1),lapic_record(255,1)],
        vec![lapic_record(0,1),lapic_record(255,2)],
        vec![lapic_record(0,1),x2apic_record(u32::MAX,1)],
        vec![lapic_record(0,1),x2apic_record(u32::MAX,2)],
        vec![lapic_record(0,1),x2apic_record(256,3)],
        vec![lapic_record(0,1),x2apic_record(256,5)],
        vec![lapic_record(0,1),x2apic_record(256,6)],
        vec![x2apic_record(256,2)],
    ] {
        assert!(parse_madt(&entries).is_none(),"accepted malformed roster");
    }
    let mut malformed=x2apic_record(256,1);
    malformed[2]=1;
    assert!(parse_madt(&[lapic_record(0,1),malformed]).is_none());
    let mut truncated=x2apic_record(256,1);
    truncated.pop();
    assert!(parse_madt(&[lapic_record(0,1),truncated]).is_none());
    let mut short=lapic_record(1,1);
    short[1]=7;short.pop();
    assert!(parse_madt(&[lapic_record(0,1),short]).is_none());
}

#[test]
fn madt_cpu_capacity_is_a_count_not_the_largest_id() {
    let mut entries=(0..cpu_topology::MAX_CPUS as u32).rev()
        .map(|i| x2apic_record(0xf000_0000+i*256,1)).collect::<Vec<_>>();
    let platform=parse_madt(&entries).unwrap();
    let enabled=platform.topology.enabled();
    assert_eq!(enabled.ids().len(),cpu_topology::MAX_CPUS);
    assert_eq!(enabled.slot(0xf000_0000).unwrap().index(),0);
    assert_eq!(enabled.slot(0xf000_0000+(cpu_topology::MAX_CPUS as u32-1)*256).unwrap().index(),
               cpu_topology::MAX_CPUS-1);
    assert_eq!(enabled.firmware_order().next(),Some(0xf000_0000+(cpu_topology::MAX_CPUS as u32-1)*256));
    entries.push(x2apic_record(0,1));
    assert!(parse_madt(&entries).is_none());
}

// Exercise the actual XSDT discovery (not an independent parser). The
// host allocation is the only described firmware page; DRHD/IVHD bases
// are intentionally outside it and must never be read.
fn remapping_table(signature: &[u8; 4], revision: u8, records: &[u8]) -> Vec<u8> {
    let mut table = vec![0u8; 48];
    table[..4].copy_from_slice(signature);
    table[8] = revision;
    table.extend_from_slice(records);
    let len = table.len() as u32;
    table[4..8].copy_from_slice(&len.to_le_bytes());
    fix_pm_checksum(&mut table);
    table
}

fn dmar_fixture(flags: u8) -> Vec<u8> {
    let mut unit = vec![0u8; 24];
    unit[2..4].copy_from_slice(&24u16.to_le_bytes());
    unit[4] = 1;
    unit[8..16].copy_from_slice(&0xfed9_0000u64.to_le_bytes());
    unit[16..24].copy_from_slice(&[3, 8, 0, 0, 2, 0, 31, 0]);
    let mut table = remapping_table(b"DMAR", 1, &unit);
    table[36] = 47;
    table[37] = flags;
    fix_pm_checksum(&mut table);
    table
}

fn ivrs_fixture(revision: u8, kind: u8) -> Vec<u8> {
    let len: usize = if kind == 0x10 { 24 } else { 40 };
    let mut unit = vec![0u8; len];
    unit[0] = kind;
    unit[2..4].copy_from_slice(&(len as u16).to_le_bytes());
    unit[6..8].copy_from_slice(&0x40u16.to_le_bytes());
    unit[8..16].copy_from_slice(&0xfed8_0000u64.to_le_bytes());
    let mut table = remapping_table(b"IVRS", revision, &unit);
    table[36] = 1; // IVinfo.EFRSup
    fix_pm_checksum(&mut table);
    table
}

fn discover_remapping(tables: &[Vec<u8>]) -> acpi::Platform {
    discover_io_links(tables, &[], false)
}

fn discover_io_links(tables: &[Vec<u8>], io_entries: &[Vec<u8>], madt_last: bool) -> acpi::Platform {
    #[repr(align(4096))]
    struct Page([u8; 8192]);
    let mut storage = Box::new(Page([0; 8192]));
    let base = storage.0.as_ptr() as u64;
    assert!(base < 1 << 47 && tables.len() <= 12);
    let mut madt = vec![0u8; 44];
    madt[..4].copy_from_slice(b"APIC");
    madt[8] = 5;
    madt[36..40].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
    madt.extend_from_slice(&lapic_record(0, 1));
    for io in io_entries { madt.extend_from_slice(io); }
    assert!(madt.len() <= 256);
    let len = madt.len() as u32;
    madt[4..8].copy_from_slice(&len.to_le_bytes());
    fix_pm_checksum(&mut madt);
    storage.0[256..256+madt.len()].copy_from_slice(&madt);

    let mut xsdt = vec![0u8; 36];
    xsdt[..4].copy_from_slice(b"XSDT");
    xsdt[8] = 1;
    if !madt_last { xsdt.extend_from_slice(&(base+256).to_le_bytes()); }
    for (i, table) in tables.iter().enumerate() {
        let offset = 512 + i * 512;
        assert!(table.len() <= 512);
        storage.0[offset..offset+table.len()].copy_from_slice(table);
        xsdt.extend_from_slice(&(base+offset as u64).to_le_bytes());
    }
    if madt_last { xsdt.extend_from_slice(&(base+256).to_le_bytes()); }
    let len = xsdt.len() as u32;
    xsdt[4..8].copy_from_slice(&len.to_le_bytes());
    fix_pm_checksum(&mut xsdt);
    storage.0[64..64+xsdt.len()].copy_from_slice(&xsdt);

    let rsdp = &mut storage.0[..36];
    rsdp[..8].copy_from_slice(b"RSD PTR ");
    rsdp[15] = 2;
    rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
    rsdp[24..32].copy_from_slice(&(base+64).to_le_bytes());
    rsdp[8] = 0u8.wrapping_sub(rsdp[..20].iter().fold(0u8, |sum,b| sum.wrapping_add(*b)));
    rsdp[32] = 0u8.wrapping_sub(rsdp.iter().fold(0u8, |sum,b| sum.wrapping_add(*b)));

    let mut map = [0u8; 40];
    map[..4].copy_from_slice(&9u32.to_le_bytes());
    map[8..16].copy_from_slice(&base.to_le_bytes());
    map[24..32].copy_from_slice(&2u64.to_le_bytes());
    let info = BootInfo { rsdp: base, descriptor_size: 40, framebuffer: std::ptr::null_mut(),
        stride: 0, height: 0 };
    let platform = unsafe { acpi::discover(&info, &map) }.expect("MADT remains usable");
    assert_eq!(platform.topology.enabled().ids(), &[0]);
    platform
}

// SPCR fixtures exercise real ACPI discovery; no UART or IRQ MMIO is used.
fn spcr_fixture(revision: u8) -> Vec<u8> {
    let mut t = vec![0; if revision == 4 { 90 } else { 80 }];
    t[..4].copy_from_slice(b"SPCR");
    let len = t.len() as u32;
    t[4..8].copy_from_slice(&len.to_le_bytes());
    t[8] = revision;
    t[40..44].copy_from_slice(&[1, 8, 0, 0]);
    t[44..52].copy_from_slice(&0x3f8u64.to_le_bytes());
    t[52] = 2;
    t[53] = 4; // ignored unless the PIC bit is present
    t[54..58].copy_from_slice(&4u32.to_le_bytes());
    t[58] = 7;
    t[60] = 1;
    t[64..68].fill(0xff);
    if revision == 4 {
        t[84..86].copy_from_slice(&2u16.to_le_bytes());
        t[86..88].copy_from_slice(&88u16.to_le_bytes());
        t[88] = b'.';
    }
    fix_pm_checksum(&mut t);
    t
}

fn spcr_discover(tables: &[Vec<u8>], madt_last: bool) -> acpi::Platform {
    discover_io_links(tables, &[io_madt(2, 0xfec0_0000, 0)], madt_last)
}

#[test]
fn spcr_optional_declaration_and_complete_madt_resolution() {
    use acpi::SpcrDescription::*;
    assert_eq!(spcr_discover(&[], false).spcr, Absent);
    for revision in 1..=4 {
        for madt_last in [false, true] {
            let mut table = spcr_fixture(revision);
            for access in [0, 1] {
                table[43] = access;
                table[53] = 255; // inactive IRQ must be ignored
                fix_pm_checksum(&mut table);
                let p = spcr_discover(&[table.clone()], madt_last);
                assert_eq!(p.spcr, MatchingCom1);
                assert_eq!((p.serial_irq.gsi, p.keyboard_irq.gsi), (4, 1));
                assert!(p.ps2_controller);
            }
        }
    }
    // Explicit GAS subtype with precisely the existing byte port geometry.
    let mut gas = spcr_fixture(3);
    gas[36] = 0x12;
    gas[43] = 1;
    fix_pm_checksum(&mut gas);
    assert_eq!(spcr_discover(&[gas], true).spcr, MatchingCom1);
    // PIC source and APIC GSI must match MADT, including an ISA override.
    let mut iso = vec![2, 10, 0, 4];
    iso.extend_from_slice(&19u32.to_le_bytes());
    iso.extend_from_slice(&0u16.to_le_bytes());
    let p = parse_madt(&[lapic_record(0, 1), io_madt(2, 0xfec0_0000, 0), iso]).unwrap();
    assert!(p.legacy_pic);
    let mut t = spcr_fixture(4);
    t[52] = 3;
    t[54..58].copy_from_slice(&19u32.to_le_bytes());
    fix_pm_checksum(&mut t);
    assert_eq!(acpi::spcr_description(Some(&t), &p), MatchingCom1);
    t[54..58].copy_from_slice(&4u32.to_le_bytes());
    fix_pm_checksum(&mut t);
    assert_eq!(acpi::spcr_description(Some(&t), &p), UnsupportedRouting);
    assert_eq!(p.serial_irq.gsi, 19);
}

#[test]
fn spcr_different_transport_route_or_configuration_never_claims_com1() {
    use acpi::SpcrDescription::*;
    let base = spcr_fixture(4);
    for (at, byte, expected) in [
        (36, 1, UnsupportedTransport), (36, 3, UnsupportedTransport),
        (36, 0x14, UnsupportedTransport), (36, 0x16, UnsupportedTransport),
        (40, 0, UnsupportedTransport), (40, 2, UnsupportedTransport),
        (41, 32, UnsupportedTransport), (42, 1, UnsupportedTransport),
        (43, 2, UnsupportedTransport),
        (52, 0, UnsupportedRouting), (52, 1, UnsupportedRouting),
        (52, 3, UnsupportedRouting), (52, 4, UnsupportedRouting),
        (52, 8, UnsupportedRouting), (52, 16, UnsupportedRouting),
        (54, 5, UnsupportedRouting), (58, 3, UnsupportedSettings),
        (61, 2, UnsupportedSettings),
    ] {
        let mut t = base.clone();
        t[at] = byte;
        fix_pm_checksum(&mut t);
        let p = spcr_discover(&[t], true);
        assert_eq!(p.spcr, expected, "field {at} value {byte}");
        assert_eq!((p.serial_irq.gsi, p.keyboard_irq.gsi), (4, 1));
    }
    let mut t = base.clone();
    t[44..52].copy_from_slice(&0x2f8u64.to_le_bytes());
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, UnsupportedTransport);
    let mut t = base.clone();
    t[64..68].copy_from_slice(&[0x34, 0x12, 0x86, 0x80]);
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, UnsupportedTransport);
    let mut t = base.clone();
    t[76..80].copy_from_slice(&7_372_800u32.to_le_bytes());
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, UnsupportedSettings);
    let mut t = base.clone();
    t[58] = 0;
    t[80..84].copy_from_slice(&115_200u32.to_le_bytes());
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t.clone()], false).spcr, MatchingCom1);
    t[80..84].copy_from_slice(&1_500_000u32.to_le_bytes());
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, UnsupportedSettings);
    let mut t = base.clone();
    t[44..52].fill(0);
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, Disabled);
    assert_eq!(discover_remapping(&[base]).spcr, UnsupportedRouting); // no I/O APIC
}

#[test]
fn spcr_rejects_invalid_envelopes_geometry_and_duplicate_declarations() {
    use acpi::SpcrDescription::*;
    let base = spcr_fixture(4);
    for length in [4usize, 35, 36, 79, 80, 87, 88, 89] {
        let mut t = base[..length].to_vec();
        if length >= 36 {
            t[4..8].copy_from_slice(&(length as u32).to_le_bytes());
            fix_pm_checksum(&mut t);
        }
        assert_eq!(spcr_discover(&[t], true).spcr, Invalid, "length {length}");
    }
    for (at, byte) in [
        (37, 1), (40, 0x20), (43, 5), (52, 0x80),
        (52, 6), (59, 1), (60, 2), (61, 0x80), (62, 4),
        (63, 1), (64, 0), (69, 32), (70, 8), (71, 2),
        (84, 0), (86, 87), (88, b'X'), (89, b'X'),
    ] {
        let mut t = base.clone();
        t[at] = byte;
        fix_pm_checksum(&mut t);
        assert_eq!(spcr_discover(&[t], false).spcr, Invalid, "field {at}");
    }
    for (space, address) in [(1, 0xfff9u64), (1, 0x1_03f8), (0, u64::MAX - 6)] {
        let mut t = base.clone();
        t[40] = space;
        t[44..52].copy_from_slice(&address.to_le_bytes());
        fix_pm_checksum(&mut t);
        assert_eq!(spcr_discover(&[t], false).spcr, Invalid);
    }
    let mut t = base.clone();
    t[36] = 0x12;
    t[41] = 8;
    t[43] = 3;
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, Invalid);
    let mut t = base.clone();
    t[52] = 3;
    t[53] = 8; // reserved ISA IRQ
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, Invalid);
    let mut t = base.clone();
    t[80..84].copy_from_slice(&115_200u32.to_le_bytes()); // both baud fields nonzero
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, Invalid);
    let mut t = spcr_fixture(2);
    t[76] = 1; // reserved until revision 3
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, Invalid);
    let mut t = spcr_fixture(1);
    t[36] = 3;
    fix_pm_checksum(&mut t);
    assert_eq!(spcr_discover(&[t], false).spcr, Invalid);
    let mut bad = base.clone();
    bad[9] = bad[9].wrapping_add(1);
    assert_eq!(spcr_discover(&[bad.clone()], false).spcr, Invalid);
    assert_eq!(spcr_discover(&[bad, base.clone()], false).spcr, Invalid);
    assert_eq!(spcr_discover(&[base.clone(), base.clone()], true).spcr, Invalid);
    let mut future = base;
    future[8] = 5;
    fix_pm_checksum(&mut future);
    assert_eq!(spcr_discover(&[future], false).spcr, UnsupportedRevision);
}

#[test]
fn remapping_discovery_absence_and_vendor_declarations() {
    use acpi::{DmarDescription as D, IvrsDescription as I};
    let missing = discover_remapping(&[]);
    assert_eq!((missing.dmar, missing.ivrs), (D::Absent, I::Absent));
    for (flags, expected) in [(0, D::NoIr), (1, D::IrDeclared), (3, D::OptOut), (5, D::IrDeclared)] {
        let p = discover_remapping(&[dmar_fixture(flags)]);
        assert_eq!((p.dmar, p.ivrs), (expected, I::Absent));
    }
    for (rev, kind) in [(1, 0x10), (1, 0x11), (2, 0x40)] {
        let p = discover_remapping(&[ivrs_fixture(rev, kind)]);
        assert_eq!((p.dmar, p.ivrs), (D::Absent, I::HardwareDescribed));
    }
    let p = discover_remapping(&[dmar_fixture(1), ivrs_fixture(2, 0x40)]);
    assert_eq!((p.dmar, p.ivrs), (D::IrDeclared, I::HardwareDescribed));
}

#[test]
fn remapping_discovery_rejects_bad_envelopes_and_duplicates() {
    use acpi::{DmarDescription as D, IvrsDescription as I};
    for valid in [dmar_fixture(1), ivrs_fixture(1, 0x10)] {
        for length in [4usize, 35, 36, 47, 48, valid.len()-1] {
            let mut bad = valid[..length].to_vec();
            if length >= 36 {
                bad[4..8].copy_from_slice(&(length as u32).to_le_bytes());
                fix_pm_checksum(&mut bad);
            }
            let p = discover_remapping(&[bad]);
            if valid[..4] == *b"DMAR" { assert_eq!(p.dmar, D::Invalid); }
            else { assert_eq!(p.ivrs, I::Invalid); }
        }
        let mut bad = valid.clone();
        bad[9] = bad[9].wrapping_add(1);
        let p = discover_remapping(&[bad]);
        if valid[..4] == *b"DMAR" { assert_eq!(p.dmar, D::Invalid); }
        else { assert_eq!(p.ivrs, I::Invalid); }

        let mut bad = valid.clone();
        bad[4..8].copy_from_slice(&8192u32.to_le_bytes());
        let p = discover_remapping(&[bad]);
        if valid[..4] == *b"DMAR" { assert_eq!(p.dmar, D::Invalid); }
        else { assert_eq!(p.ivrs, I::Invalid); }

        let p = discover_remapping(&[valid.clone(), valid.clone()]);
        if valid[..4] == *b"DMAR" { assert_eq!(p.dmar, D::Invalid); }
        else { assert_eq!(p.ivrs, I::Invalid); }

        let mut future = valid.clone();
        future[8] = 0xfe;
        fix_pm_checksum(&mut future);
        let p = discover_remapping(&[future]);
        if valid[..4] == *b"DMAR" { assert_eq!(p.dmar, D::UnsupportedRevision); }
        else { assert_eq!(p.ivrs, I::UnsupportedRevision); }
    }
}

#[test]
fn remapping_discovery_rejects_malformed_known_unit_framing() {
    use acpi::{DmarDescription as D, IvrsDescription as I};
    for (offset, value) in [(37, 0x80), (38, 1), (50, 0), (50, 3), (50, 25),
                            (53, 0x10), (56, 1), (65, 0), (70, 32), (71, 8)] {
        let mut bad = dmar_fixture(1);
        bad[offset] = value;
        fix_pm_checksum(&mut bad);
        assert_eq!(discover_remapping(&[bad]).dmar, D::Invalid, "offset {}", offset);
    }
    for (offset, value) in [(40, 1), (50, 0), (50, 4), (50, 25)] {
        let mut bad = ivrs_fixture(1, 0x10);
        bad[offset] = value;
        fix_pm_checksum(&mut bad);
        assert_eq!(discover_remapping(&[bad]).ivrs, I::Invalid, "offset {}", offset);
    }
    assert_eq!(discover_remapping(&[ivrs_fixture(1, 0x40)]).ivrs, I::Invalid);
    let mut zero = ivrs_fixture(1, 0x10);
    zero[56..64].fill(0);
    fix_pm_checksum(&mut zero);
    assert_eq!(discover_remapping(&[zero]).ivrs, I::Invalid);
}

#[test]
fn remapping_discovery_skips_bounded_unknown_records_without_authorizing_routing() {
    use acpi::{DmarDescription as D, IvrsDescription as I};
    let mut dmar = dmar_fixture(1);
    dmar.extend_from_slice(&[0xff, 0, 4, 0]);
    let len = dmar.len() as u32;
    dmar[4..8].copy_from_slice(&len.to_le_bytes());
    fix_pm_checksum(&mut dmar);
    let mut ivrs = ivrs_fixture(2, 0x40);
    ivrs.extend_from_slice(&[0xff, 0, 4, 0]);
    let len = ivrs.len() as u32;
    ivrs[4..8].copy_from_slice(&len.to_le_bytes());
    fix_pm_checksum(&mut ivrs);
    let p = discover_remapping(&[dmar, ivrs]);
    assert_eq!((p.dmar, p.ivrs), (D::IrDeclared, I::HardwareDescribed));
    assert!(p.topology.enabled().legacy_target(256).is_err());
}

fn io_madt(id: u8, address: u32, gsi: u32) -> Vec<u8> {
    let mut record = vec![1, 12, id, 0];
    record.extend_from_slice(&address.to_le_bytes());
    record.extend_from_slice(&gsi.to_le_bytes());
    record
}

fn drhd(segment: u16, base: u64, include_all: bool, scopes: &[&[u8]]) -> Vec<u8> {
    let mut unit = vec![0; 16];
    unit[4] = u8::from(include_all);
    unit[6..8].copy_from_slice(&segment.to_le_bytes());
    unit[8..16].copy_from_slice(&base.to_le_bytes());
    for scope in scopes { unit.extend_from_slice(scope); }
    let n = unit.len() as u16;
    unit[2..4].copy_from_slice(&n.to_le_bytes());
    unit
}

fn dmar_units(units: &[Vec<u8>]) -> Vec<u8> {
    let mut records = Vec::new();
    for unit in units { records.extend_from_slice(unit); }
    let mut table = remapping_table(b"DMAR", 1, &records);
    table[36] = 47;
    table[37] = 1;
    fix_pm_checksum(&mut table);
    table
}

fn ivhd(kind: u8, segment: u16, base: u64, device: u16, entries: &[&[u8]]) -> Vec<u8> {
    let mut unit = vec![0; if kind == 0x10 { 24 } else { 40 }];
    unit[0] = kind;
    unit[4..6].copy_from_slice(&device.to_le_bytes());
    unit[6..8].copy_from_slice(&0x40u16.to_le_bytes());
    unit[8..16].copy_from_slice(&base.to_le_bytes());
    unit[16..18].copy_from_slice(&segment.to_le_bytes());
    for entry in entries { unit.extend_from_slice(entry); }
    let n = unit.len() as u16;
    unit[2..4].copy_from_slice(&n.to_le_bytes());
    unit
}

fn ivrs_units(units: &[Vec<u8>]) -> Vec<u8> {
    let mut records = Vec::new();
    for unit in units { records.extend_from_slice(unit); }
    let mut table = remapping_table(b"IVRS", 2, &records);
    table[36] = 1;
    fix_pm_checksum(&mut table);
    table
}

#[test]
fn io_apic_dmar_explicit_identity_segment_and_source_not_cpu_or_gsi() {
    use acpi::IoApicLink::*;
    let ios = [io_madt(2, 0xfec0_0000, 0), io_madt(0, 0xfec0_1000, 24)];
    // CPU ID 0 is also a valid, independent I/O APIC ID. GSI 0 belongs
    // to IOAPIC 2; neither CPU ID nor GSI can select the firmware link.
    let direct = drhd(0x1234, 0xfed9_0000, false, &[&[3,8,0,0,2,0x44,31,7]]);
    let other = drhd(7, 0xfeda_0000, true, &[&[3,8,0,0,0,0x12,5,3]]);
    for madt_last in [false, true] {
        let p = discover_io_links(&[dmar_units(&[direct.clone(), other.clone()])], &ios, madt_last);
        assert_eq!(p.io_count, 2);
        assert_eq!((p.io_apics[0].firmware_id,p.io_apics[0].gsi,p.io_apics[0].address), (2,0,0xfec0_0000));
        assert_dmar_path(p.io_apics[0].dmar_link,0x1234,0xfed9_0000,0x44,&[0xff]);
        assert_dmar_path(p.io_apics[1].dmar_link,7,0xfeda_0000,0x12,&[0x2b]);
        assert_eq!(p.io_apics[0].ivrs_link, Undescribed);
        assert_eq!(p.topology.enabled().legacy_target(0).unwrap().id(), 0);
        assert!(p.topology.enabled().legacy_target(256).is_err());
        assert_eq!((p.serial_irq.gsi,p.keyboard_irq.gsi),(4,1));
    }
}

#[test]
fn io_apic_dmar_missing_bridge_path_and_unrelated_scope() {
    use acpi::IoApicLink::*;
    let ios = [io_madt(2,0xfec0_0000,0)];
    assert_eq!(discover_io_links(&[],&ios,false).io_apics[0].dmar_link,Undescribed);
    // INCLUDE_PCI_ALL, a PCI endpoint, a different IOAPIC, and an HPET
    // with the same enumeration ID cannot supply this IOAPIC's source.
    let unit=drhd(1,0xfed9_0000,true,&[&[3,8,0,0,3,0,31,0],&[4,8,0,0,2,0,31,1]]);
    let pci=drhd(2,0xfeda_0000,false,&[&[1,8,0,0,0,0,2,0]]);
    assert_eq!(discover_io_links(&[dmar_units(&[pci,unit])],&ios,false).io_apics[0].dmar_link,Undescribed);
    let path=drhd(0x44,0xfed9_0000,false,&[&[3,10,0,0,2,0x21,4,0,6,7]]);
    assert_dmar_path(discover_io_links(&[dmar_units(&[path])],&ios,true).io_apics[0].dmar_link,
        0x44,0xfed9_0000,0x21,&[0x20,0x37]);
}

#[test]
fn io_apic_dmar_conflicts_invalid_and_unsupported_are_not_routes() {
    use acpi::IoApicLink::*;
    let ios = [io_madt(2,0xfec0_0000,0)];
    let scope = [3,8,0,0,2,0,31,0];
    let a=drhd(0,0xfed9_0000,false,&[&scope]);
    let b=drhd(1,0xfeda_0000,false,&[&scope]);
    let repeated=drhd(0,0xfed9_0000,false,&[&scope,&scope]);
    for table in [dmar_units(&[a.clone(),b]), dmar_units(&[repeated])] {
        let p=discover_io_links(&[table],&ios,false);
        assert_eq!(p.io_apics[0].dmar_link,Conflict);
        assert!(p.topology.enabled().legacy_target(0).is_ok());
    }
    let table=dmar_units(&[a.clone()]);
    let dup=[io_madt(2,0xfec0_0000,0),io_madt(2,0xfec0_1000,24)];
    let p=discover_io_links(&[table.clone()],&dup,true);
    for io in &p.io_apics[..p.io_count] { assert_eq!(io.dmar_link,Conflict); }
    assert_eq!(p.io_count,2);
    assert_eq!(discover_io_links(&[table.clone(),table.clone()],&ios,false).io_apics[0].dmar_link,Invalid);
    for (offset,value) in [(9,table[9].wrapping_add(1)),(65,7),(66,1),(70,32),(71,8)] {
        let mut bad=table.clone();
        bad[offset]=value;
        if offset != 9 { fix_pm_checksum(&mut bad); }
        assert_eq!(discover_io_links(&[bad],&ios,false).io_apics[0].dmar_link,Invalid);
    }
    let mut future=table;
    future[8]=0x7f;
    fix_pm_checksum(&mut future);
    assert_eq!(discover_io_links(&[future],&ios,false).io_apics[0].dmar_link,Unsupported);
    let unknown=drhd(0,0xfed9_0000,false,&[&scope,&[0x7f,6,0,0,0,0]]);
    assert_eq!(discover_io_links(&[dmar_units(&[unknown])],&ios,false).io_apics[0].dmar_link,Unsupported);
}

#[test]
fn io_apic_ivrs_special_handle_segment_and_source() {
    use acpi::IoApicLink::*;
    let ios=[io_madt(2,0xfec0_0000,0),io_madt(0,0xfec0_1000,24)];
    let all=[1,0,0,0];
    let hpet=[0x48,0,0,0,0,0x99,0x88,2];
    let special=[0x48,0,0,0,2,0xab,0xcd,1];
    for kind in [0x10,0x11,0x40] {
        let unit=ivhd(kind,0x34,0xfed8_0000,0x5678,&[&all,&hpet,&special]);
        let p=discover_io_links(&[ivrs_units(&[unit])],&ios,true);
        assert_eq!(p.io_apics[0].ivrs_link,IvrsSpecial {segment:0x34,unit:0xfed8_0000,
            device:0x5678,capability:0x40,source:0xcdab});
        assert_eq!(p.io_apics[1].ivrs_link,Undescribed);
        assert_eq!(p.io_apics[0].dmar_link,Undescribed);
        assert!(p.topology.enabled().legacy_target(0).is_ok());
    }
    let hid=[0xf0,0x34,0x12,0,b'A',b'M',b'D',b'I',b'0',b'0',b'0',b'1',0,0,0,0,0,0,0,0,0,0];
    let mut wide_uid=hid.to_vec();
    wide_uid[20]=1;
    wide_uid[21]=8;
    wide_uid.extend_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
    for entry in [&hid[..], &wide_uid[..]] {
        let unit=ivhd(0x40,0x34,0xfed8_0000,0x5678,&[&special,entry]);
        assert_eq!(discover_io_links(&[ivrs_units(&[unit])],&ios,false).io_apics[0].ivrs_link,
            IvrsSpecial {segment:0x34,unit:0xfed8_0000,device:0x5678,capability:0x40,source:0xcdab});
    }
}

#[test]
fn io_apic_ivrs_conflict_malformed_and_alternative_formats() {
    use acpi::IoApicLink::*;
    let ios=[io_madt(2,0xfec0_0000,0)];
    let special=[0x48,0,0,0,2,0x12,0x34,1];
    let a=ivhd(0x11,0,0xfed8_0000,0x40,&[&special]);
    let b=ivhd(0x11,1,0xfed8_4000,0x41,&[&special]);
    let alt=ivhd(0x10,0,0xfed8_0000,0x40,&[&special]);
    assert_eq!(discover_io_links(&[ivrs_units(&[a.clone(),b])],&ios,false).io_apics[0].ivrs_link,Conflict);
    assert_eq!(discover_io_links(&[ivrs_units(&[alt,a.clone()])],&ios,false).io_apics[0].ivrs_link,Unsupported);
    let duplicate=ivhd(0x11,0,0xfed8_0000,0x40,&[&special,&special]);
    assert_eq!(discover_io_links(&[ivrs_units(&[duplicate])],&ios,false).io_apics[0].ivrs_link,Conflict);
    let missing=ivhd(0x11,0,0xfed8_0000,0x40,&[&[1,0,0,0]]);
    assert_eq!(discover_io_links(&[ivrs_units(&[missing])],&ios,false).io_apics[0].ivrs_link,Undescribed);
    let unknown=ivhd(0x11,0,0xfed8_0000,0x40,&[&special,&[0x80,0,0,0]]);
    assert_eq!(discover_io_links(&[ivrs_units(&[unknown])],&ios,false).io_apics[0].ivrs_link,Unsupported);
    for entries in [vec![&special[..7]], vec![&[3,0,0,0][..],&special[..]],
        vec![&[4,0,0,0][..]],vec![&[0x48,1,0,0,2,0x12,0x34,1][..]]] {
        let bad=ivhd(0x11,0,0xfed8_0000,0x40,&entries);
        let p=discover_io_links(&[ivrs_units(&[bad])],&ios,false);
        assert_eq!(p.io_apics[0].ivrs_link,Invalid);
        assert!(p.topology.enabled().legacy_target(0).is_ok());
    }
    let table=ivrs_units(&[a]);
    assert_eq!(discover_io_links(&[table.clone(),table.clone()],&ios,false).io_apics[0].ivrs_link,Invalid);
    let mut bad=table;
    bad[9]=bad[9].wrapping_add(1);
    assert_eq!(discover_io_links(&[bad],&ios,false).io_apics[0].ivrs_link,Invalid);
    let malformed_hid=ivhd(0x40,0,0xfed8_0000,0x40,&[&special,&[0xf0,0,0,0]]);
    assert_eq!(discover_io_links(&[ivrs_units(&[malformed_hid])],&ios,false).io_apics[0].ivrs_link,Invalid);
}

#[test]
fn io_apic_madt_record_shape_and_diagnostics() {
    use acpi::IoApicLink::*;
    let mut bad=io_madt(2,0xfec0_0000,0);
    bad[3]=1;
    assert!(parse_madt(&[lapic_record(0,1),bad]).is_none());
    let mut bad=io_madt(2,0xfec0_0000,0);
    bad[1]=13;
    bad.push(0);
    assert!(parse_madt(&[lapic_record(0,1),bad]).is_none());
    // Actual production formatting uses only explicitly declared data and
    // never calls a partial bridge path "resolved" or a declaration "active".
    let cases=[
        (Undescribed,"no explicit description"),
        (Invalid,"invalid description"),
        (Unsupported,"unsupported description"),
        (Conflict,"conflicting descriptions"),
        (Dmar(acpi::DmarPath::from_scope(0xffff,u64::MAX,&[3,8,0,0,2,255,31,7]).unwrap()),"declared seg=ffff"),
        (Dmar(acpi::DmarPath::from_scope(0xffff,u64::MAX,&[3,10,0,0,2,255,31,7,0,0]).unwrap()),"unresolved seg=ffff"),
        (IvrsSpecial{segment:0xffff,unit:u64::MAX,device:0xffff,capability:0xffff,source:0xffff},"declared seg=ffff"),
    ];
    for (link,prefix) in cases {
        let line=format!("{}",link);
        assert!(line.starts_with(prefix));
        assert!(format!("IOAPIC FW=ff IVRS {}",line).len()<=96);
    }
}

fn assert_dmar_path(link: acpi::IoApicLink, segment: u16, unit: u64, start: u8, devfns: &[u8]) {
    let acpi::IoApicLink::Dmar(path) = link else { panic!("not a DMAR path: {:?}", link); };
    assert_eq!((path.segment,path.unit,path.start_bus),(segment,unit,start));
    assert_eq!(path.devfns(),devfns);
}

fn mcfg_fixture(windows: &[acpi::Ecam]) -> Vec<u8> {
    let mut table=vec![0u8;44];
    table[..4].copy_from_slice(b"MCFG");
    table[8]=1;
    for w in windows {
        table.extend_from_slice(&(w.base as u64).to_le_bytes());
        table.extend_from_slice(&w.segment.to_le_bytes());
        table.extend_from_slice(&[w.first,w.last,0,0,0,0]);
    }
    let n=table.len() as u32;
    table[4..8].copy_from_slice(&n.to_le_bytes());
    fix_pm_checksum(&mut table);
    table
}

const SEG: u16=0x34;
const START: u8=0x10;
const PATH_SCOPE: [u8;12]=[3,12,0,0,2,START,4,0,6,1,31,7];
fn windows_fixture() -> [acpi::Ecam;3] {
    // Two mapped ranges for the requested segment, plus another segment
    // with identical bus numbers. They must never be interchangeable.
    [acpi::Ecam{base:0x8000_0000,segment:SEG,first:0x10,last:0x20},
     acpi::Ecam{base:0x8000_0000,segment:SEG,first:0x21,last:0x35},
     acpi::Ecam{base:0x9000_0000,segment:0,first:0x10,last:0x35}]
}

fn path_platform(scopes: &[&[u8]], windows: &[acpi::Ecam]) -> acpi::Platform {
    let mut tables=vec![dmar_units(&[drhd(SEG,0xfed9_0000,false,scopes)])];
    if !windows.is_empty() { tables.push(mcfg_fixture(windows)); }
    discover_io_links(&tables,&[io_madt(2,0xfec0_0000,0),io_madt(3,0xfec0_1000,24)],true)
}

#[derive(Clone,Copy)]
struct PciFixture {
    segment: u16, bus: u8, devfn: u8, id: u32, class_rev: u32, layout: u8, numbers: u32,
}
fn bridge(segment:u16,bus:u8,devfn:u8,secondary:u8,subordinate:u8) -> PciFixture {
    PciFixture { segment,bus,devfn,id:0x1234_8086,class_rev:0x06040001,layout:1,
        numbers:u32::from(bus)|u32::from(secondary)<<8|u32::from(subordinate)<<16 }
}
fn endpoint(segment:u16,bus:u8,devfn:u8) -> PciFixture {
    PciFixture { segment,bus,devfn,id:0xabcd_1234,class_rev:0x08002001,layout:0,numbers:0 }
}
fn valid_bridges() -> [PciFixture;2] {
    [bridge(SEG,START,0x20,0x20,0x2f),bridge(SEG,0x20,0x31,0x28,0x2a)]
}

fn check_pci_paths(platform:&acpi::Platform, windows:&[acpi::Ecam], readable:&[PciFixture],
                   observed:&[PciFixture]) -> Vec<(u8,pci::DmarPathResult)> {
    let mut checks=pci::IoApicPaths::new(&platform.io_apics[..platform.io_count],windows,
        |config,bus,devfn,offset| {
            let segment=match config {
                pci::Config::Ports => { assert!(windows.is_empty()); 0 }
                pci::Config::Ecam(w) => {
                    assert!((w.first..=w.last).contains(&bus));
                    assert!(windows.iter().any(|v| v.base==w.base && v.segment==w.segment &&
                        v.first==w.first && v.last==w.last));
                    w.segment
                }
            };
            let Some(p)=readable.iter().find(|p| p.segment==segment && p.bus==bus && p.devfn==devfn)
                else {return u32::MAX;};
            match offset {
                0 => p.id, 8 => p.class_rev, 0x0c => u32::from(p.layout)<<16,
                0x18 => p.numbers, _ => panic!("unexpected config offset"),
            }
        });
    // These are the values the ordinary scan supplies, not emulated
    // remapper registers or an alternate implementation of the validator.
    for p in observed {
        if !windows.is_empty() && !windows.iter().any(|w| w.segment==p.segment &&
            (w.first..=w.last).contains(&p.bus)) {continue;}
        if windows.is_empty() && p.segment!=0 {continue;}
        let numbers=if matches!(p.layout,1|2) {Some(p.numbers)} else {None};
        checks.observe(p.segment,p.bus,p.devfn,p.id,p.class_rev,p.layout,numbers);
    }
    let mut out=Vec::new();
    checks.report(|id,result|out.push((id,result)));
    out
}

fn check_path(platform:&acpi::Platform, readable:&[PciFixture], observed:&[PciFixture]) -> pci::DmarPathResult {
    let out=check_pci_paths(platform,platform.pci.windows(),readable,observed);
    assert_eq!(out.len(),1);
    assert_eq!(out[0].0,2);
    assert_eq!(platform.topology.enabled().legacy_target(0).unwrap().id(),0);
    assert!(platform.topology.enabled().legacy_target(256).is_err());
    assert_eq!((platform.serial_irq.gsi,platform.keyboard_irq.gsi),(4,1));
    out[0].1
}

#[test]
fn dmar_path_retains_every_pair_at_wire_limit() {
    let mut scope=vec![3,254,0,0,2,START];
    let pairs:Vec<u8>=(0..124).map(|i| ((i*37+17)%256) as u8).collect();
    for &devfn in &pairs { scope.extend_from_slice(&[devfn>>3,devfn&7]); }
    let p=path_platform(&[&scope],&[]);
    assert_dmar_path(p.io_apics[0].dmar_link,SEG,0xfed9_0000,START,&pairs);
    // The returned Platform owns the bytes, including the final hop,
    // after the host firmware allocation in discover_io_links is dropped.
    assert_eq!(acpi::MAX_DMAR_HOPS,124);
    let mut bad=scope;
    bad[253]=8;
    assert_eq!(path_platform(&[&bad],&[]).io_apics[0].dmar_link,acpi::IoApicLink::Invalid);
}

#[test]
fn dmar_pci_path_checks_real_bridge_fields_and_non_enumerable_source() {
    use pci::DmarPathResult::*;
    let p=path_platform(&[&PATH_SCOPE],&windows_fixture());
    assert_dmar_path(p.io_apics[0].dmar_link,SEG,0xfed9_0000,START,&[0x20,0x31,0xff]);
    let mut observed=valid_bridges().to_vec();
    // Unrelated sibling, nested off-path bridge and same BDF in another
    // segment do not compete with the chosen chain.
    observed.push(bridge(SEG,START,0x28,0x30,0x35));
    observed.push(bridge(SEG,0x21,0x10,0x22,0x25));
    observed.push(bridge(0,START,0x20,0x20,0x2f));
    assert_eq!(check_path(&p,&observed,&observed),
        Observed{segment:SEG,source:0x28ff,bridges:2,endpoint_seen:false});
    observed.push(endpoint(SEG,0x28,0xff));
    let result=check_path(&p,&observed,&observed);
    assert_eq!(result,Observed{segment:SEG,source:0x28ff,bridges:2,endpoint_seen:true});
    assert!(format!("{}",result).contains("root/ID unverified"));
    assert!(format!("{}",result).contains("bridges checked=2"));
}

#[test]
fn dmar_pci_path_missing_segment_gap_and_ambiguous_config() {
    use pci::DmarPathResult::*;
    let p=path_platform(&[&PATH_SCOPE],&windows_fixture()[2..]);
    assert_eq!(check_path(&p,&[],&[]),ConfigUnavailable(START));
    let p=path_platform(&[&PATH_SCOPE],&[]);
    assert_eq!(check_path(&p,&[],&[]),ConfigUnavailable(START)); // no CF8 for segment 34h
    let p=path_platform(&[&PATH_SCOPE],&windows_fixture()[..1]);
    let bridges=valid_bridges();
    assert_eq!(check_path(&p,&bridges,&bridges),ConfigUnavailable(0x21));
    let p=path_platform(&[&PATH_SCOPE],&windows_fixture());
    let mut duplicate=windows_fixture().to_vec();
    duplicate.push(duplicate[0]);
    assert_eq!(check_pci_paths(&p,&duplicate,&[],&[]),vec![(2,ConfigConflict(START))]);
    // An actual bridge present only in a different segment cannot be used.
    let other=[bridge(0,START,0x20,0x20,0x2f)];
    assert_eq!(check_path(&p,&other,&other),MissingBridge(0x1020));
}

#[test]
fn dmar_pci_path_rejects_missing_invalid_or_changed_selected_bridge() {
    use pci::DmarPathResult::*;
    let p=path_platform(&[&PATH_SCOPE],&windows_fixture());
    let good=valid_bridges();
    assert_eq!(check_path(&p,&good[..1],&good[..1]),MissingBridge(0x2031));
    assert_eq!(check_path(&p,&good,&good[..1]),UnobservedBridge(0x2031));
    for bad in [
        PciFixture{layout:0,..good[0]},
        PciFixture{class_rev:0x03000001,..good[0]},
        PciFixture{id:0x1234_0001,..good[0]},
        PciFixture{numbers:0x002f_2011,..good[0]}, // wrong primary
        PciFixture{numbers:0x002f_1010,..good[0]}, // loop to primary
        PciFixture{numbers:0x0020_2f10,..good[0]}, // inverted range
    ] {
        let pair=[bad,good[1]];
        assert_eq!(check_path(&p,&pair,&pair),InvalidBridge(0x1020));
    }
    let outside=[good[0],bridge(SEG,0x20,0x31,0x28,0x30)];
    assert_eq!(check_path(&p,&outside,&outside),InvalidBridge(0x2031));
    let back=[good[0],bridge(SEG,0x20,0x31,START,0x28)];
    assert_eq!(check_path(&p,&back,&back),InvalidBridge(0x2031));
    let changed=[good[0],bridge(SEG,0x20,0x31,0x29,0x2a)];
    assert_eq!(check_path(&p,&good,&changed),InvalidBridge(0x2031));
}

#[test]
fn dmar_pci_path_rejects_competing_routes_and_shared_source() {
    use pci::DmarPathResult::*;
    let p=path_platform(&[&PATH_SCOPE],&windows_fixture());
    let good=valid_bridges();
    for (bad,expected) in [
        (bridge(SEG,START,0x28,0x22,0x25),0x1028),
        (bridge(SEG,0x21,0x10,0x28,0x28),0x2110),
        (bridge(SEG,0x32,0x08,START,0x11),0x3208),
        (bridge(SEG,0x20,0x30,0x29,0x2b),0x2030),
        (PciFixture{layout:2,class_rev:0x06070001,..bridge(SEG,START,0x28,0x20,0x20)},0x1028),
    ] {
        let observed=[good[0],good[1],bad];
        assert_eq!(check_path(&p,&observed,&observed),RouteConflict(expected));
    }
    let mut other=PATH_SCOPE;
    other[4]=3;
    let p=path_platform(&[&PATH_SCOPE,&other],&windows_fixture());
    assert_eq!(check_pci_paths(&p,p.pci.windows(),&good,&good),
        vec![(2,SharedSource{segment:SEG,source:0x28ff}),
             (3,SharedSource{segment:SEG,source:0x28ff})]);
}

#[test]
fn dmar_pci_direct_source_is_not_a_verified_identity_and_cf8_is_segment_zero() {
    use pci::DmarPathResult::*;
    let direct=[3,8,0,0,2,START,31,7];
    let p=path_platform(&[&direct],&windows_fixture());
    let result=check_path(&p,&[],&[]);
    assert_eq!(result,Observed{segment:SEG,source:0x10ff,bridges:0,endpoint_seen:false});
    assert!(format!("{}",result).contains("direct declaration"));
    assert!(!format!("{}",result).contains("checked"));
    let actual=[endpoint(SEG,START,0xff)];
    let result=check_path(&p,&actual,&actual);
    assert_eq!(result,Observed{segment:SEG,source:0x10ff,bridges:0,endpoint_seen:true});
    assert!(format!("{}",result).contains("root/ID unverified"));
    // CF8 is permitted only by the same no-MCFG, segment-zero policy as
    // inventory. A firmware-allocated direct source need not enumerate.
    let p=discover_io_links(&[dmar_units(&[drhd(0,0xfed9_0000,false,&[&direct])])],
        &[io_madt(2,0xfec0_0000,0)],false);
    assert_eq!(check_path(&p,&[],&[]),Observed{segment:0,source:0x10ff,bridges:0,endpoint_seen:false});
    // Old missing/invalid/duplicate firmware states never become a path.
    let p=path_platform(&[],&windows_fixture());
    assert!(check_pci_paths(&p,p.pci.windows(),&actual,&actual).is_empty());
    let p=path_platform(&[&direct,&direct],&windows_fixture());
    assert!(check_pci_paths(&p,p.pci.windows(),&actual,&actual).is_empty());
    for bridges in [0,123] {
        for endpoint_seen in [false,true] {
            let result=Observed{segment:0xffff,source:0xffff,bridges,endpoint_seen};
            assert!(format!("IOAPIC FW=ff DMAR PCI {}",result).len()<=96);
        }
    }
}
