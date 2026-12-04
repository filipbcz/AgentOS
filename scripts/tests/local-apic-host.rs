#![allow(dead_code)]
#[path="../../kernel/local_apic.rs"] mod local_apic;
use local_apic::{Mode, inherited, choose, transition, icr, kvm_compat};
#[test]
fn actual_mode_and_capabilities() {
    assert_eq!(inherited(0xfee00900,true,true,false),Ok(Mode::XApic));
    assert_eq!(inherited(0xfee00d00,true,true,true),Ok(Mode::X2Apic));
    for b in [0xfee00000,0xfee00400] { assert!(inherited(b,true,true,true).is_err()); }
    assert!(inherited(0xfee00d00,true,true,false).is_err());
    assert!(inherited(0xfee00900,true,false,false).is_err());
    assert!(inherited(0xfee00900,false,true,false).is_err());
}
#[test]
fn external_compatibility_is_platform_policy() {
    assert!(kvm_compat(true,0x40000001,0x4b4d564b,0x564b4d56,0x4d));
    assert!(!kvm_compat(false,0x40000001,0x4b4d564b,0x564b4d56,0x4d));
    assert!(!kvm_compat(true,0x40000000,0x4b4d564b,0x564b4d56,0x4d));
    assert!(!kvm_compat(true,0x40000001,0,0,0));
    assert_eq!(choose(Mode::XApic,true,false),Ok(Mode::XApic));
    assert_eq!(choose(Mode::XApic,true,true),Ok(Mode::X2Apic));
    assert_eq!(choose(Mode::XApic,false,true),Ok(Mode::XApic));
    assert!(choose(Mode::X2Apic,true,false).is_err());
    assert_eq!(transition(0xfee00800,Mode::XApic,Mode::X2Apic,true),Ok(0xfee00c00));
    assert_eq!(transition(0xfee00d00,Mode::X2Apic,Mode::X2Apic,true),Ok(0xfee00d00));
    assert!(transition(0xfee00d00,Mode::X2Apic,Mode::XApic,true).is_err());
    assert!(transition(0xfee00800,Mode::XApic,Mode::X2Apic,false).is_err());
}
#[test]
fn local_icr_never_truncates_or_broadcasts() {
    assert_eq!(icr(Mode::XApic,254,0xe3),Ok(0xfe000000000000e3));
    assert_eq!(icr(Mode::X2Apic,0x12345678,0xe3),Ok(0x12345678000000e3));
    assert_eq!(icr(Mode::X2Apic,256,0xc500),Ok(0x1000000c500));
    assert_eq!(icr(Mode::X2Apic,255,0x4608),Ok(0xff00004608));
    for id in [255,256,u32::MAX] { assert!(icr(Mode::XApic,id,0xe3).is_err()); }
    assert!(icr(Mode::X2Apic,u32::MAX,0xe3).is_err());
    for command in [0,0x100,0x400e3,0x1000,0xffff_ffff] {
        assert!(icr(Mode::XApic,1,command).is_err());
        assert!(icr(Mode::X2Apic,1,command).is_err());
    }
}
