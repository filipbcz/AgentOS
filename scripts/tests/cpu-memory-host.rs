//! Host-only synthetic register models; no privileged instruction runs here.
#![allow(dead_code)]
#[path="../../kernel/cpu_memory.rs"] mod cpu_memory;
use cpu_memory::{observe,transition,validate_restore,program_types,SLOTS};
mod tsc {
    pub struct Diagnostic;
    impl Diagnostic {
        pub fn formatted(_:core::fmt::Arguments<'_>)->Self {Self}
        pub fn bytes(&self)->&[u8] {b""}
    }
}
unsafe fn serial(_: &[u8]) {panic!("host model must not execute hardware initialization");}
use std::collections::BTreeMap;

const MSR:u32=1<<5;
const MTRR:u32=1<<12;
const PAT:u32=1<<16;

fn capture(features:u32,registers:&BTreeMap<u32,u64>)->Result<Vec<u64>,&'static [u8]> {
    let mut values=vec![0;SLOTS];
    observe(features,|index|*registers.get(&index).expect("unexpected MSR access"),|slot,value|{
        values[slot]=value;
        Ok(())
    })?;
    Ok(values)
}

#[test]
fn ap_cache_transition_clears_init_no_fill_without_changing_protection_bits() {
    let bsp=0x80010033;
    let ap=0xe0010013;
    assert_eq!(transition(ap,bsp),Ok(Some((0xc0010013,0x80010013))));
    assert_eq!(transition(0x80010013,bsp),Ok(None));
    // Preserve an intentionally inherited BSP no-fill policy, and never
    // construct the architecturally invalid CD=0/NW=1 combination.
    assert_eq!(transition(0x80010013,0xc0010033),Ok(Some((0xc0010013,0xc0010013))));
    assert!(transition(ap,0xa0010033).is_err());
    assert!(transition(0xa0010013,bsp).is_err());
}

#[test]
fn absent_and_disabled_mtrrs_never_read_unavailable_or_inactive_registers() {
    assert!(capture(0,&BTreeMap::new()).is_err());
    assert!(capture(MSR,&BTreeMap::new()).is_ok());
    let a=BTreeMap::from([(0x2ff,0)]);
    let b=BTreeMap::from([(0x2ff,0x406)]);
    assert_eq!(capture(MSR|MTRR,&a),capture(MSR|MTRR,&b));
    let pat=BTreeMap::from([(0x277,0x0007040600070406)]);
    assert_ne!(capture(MSR|PAT,&pat),capture(MSR,&BTreeMap::new()));
}

#[test]
fn active_policy_compares_pat_default_fixed_and_valid_variable_ranges() {
    // Same active ranges, different number of unused pairs and arbitrary
    // invalid mask contents: these have the same normalized snapshot.
    let mut bsp=BTreeMap::from([
        (0x277,0x0007040600070406),(0x2ff,0xc06),(0xfe,0x102),
        (0x200,6),(0x201,0x000f_ffff_8000_0800),(0x203,0x40),
    ]);
    for i in [0x250,0x258,0x259,0x268,0x269,0x26a,0x26b,0x26c,0x26d,0x26e,0x26f] {
        bsp.insert(i,0x0606060606060606);
    }
    let expected=capture(MSR|MTRR|PAT,&bsp).unwrap();
    let mut ap=bsp.clone();
    ap.insert(0xfe,0x103);
    ap.insert(0x205,0);
    ap.insert(0x203,0x20);
    assert_eq!(capture(MSR|MTRR|PAT,&ap).unwrap(),expected);
    for (index,value) in [(0x277,0),(0x2ff,0x806),(0x250,0),
                         (0x200,0),(0x201,0),(0x2ff,0xc00)] {
        let mut altered=ap.clone();
        altered.insert(index,value);
        assert_ne!(capture(MSR|MTRR|PAT,&altered).unwrap(),expected);
    }
    ap.insert(0xfe,3);
    assert!(capture(MSR|MTRR|PAT,&ap).is_err());
}

#[test]
fn startup_restores_active_bsp_policy_and_disables_extra_ap_ranges() {
    let mut bsp=BTreeMap::from([
        (0x277,0x0007040600070406),(0x2ff,0xc06),(0xfe,0x502),
        (0x200,6),(0x201,0x000f_ffff_8000_0800),(0x203,0),
    ]);
    for i in [0x250,0x258,0x259,0x268,0x269,0x26a,0x26b,0x26c,0x26d,0x26e,0x26f] {
        bsp.insert(i,0x0606060606060606);
    }
    let features=MSR|MTRR|PAT;
    let target=capture(features,&bsp).unwrap();
    let cap=0x503;
    // Synthetic reset-like AP: disabled default, different PAT and
    // extra valid range. This is not a claim about the failing VM's MSRs.
    let mut ap=BTreeMap::from([(0xfe,cap),(0x2ff,0),(0x277,0),
        (0x200,0),(0x201,0),(0x202,0),(0x203,0),
        (0x204,0x80000006),(0x205,0x000f_ffff_8000_0800)]);
    validate_restore(features,52,cap,|i|target[i]).unwrap();
    let mut writes=Vec::new();
    program_types(features,52,cap,ap[&0x2ff],true,true,|i|target[i],|index,value|{
        writes.push((index,value));
        ap.insert(index,value);
    }).unwrap();
    assert_eq!(writes[0],(0x2ff,0));
    assert_eq!(writes.last(),Some(&(0x277,target[1])));
    assert_eq!(&writes[12..15],&[(0x201,0),(0x200,6),(0x201,target[15])]);
    assert_eq!(ap[&0x205],0);
    assert_eq!(ap[&0x2ff]&0x800,0);
    // Caller flushes before and after the final default-enable write.
    ap.insert(0x2ff,target[2]);
    assert_eq!(capture(features,&ap).unwrap(),target);
}

#[test]
fn startup_preflight_rejects_unsupported_msr_values_before_programming() {
    let features=MSR|MTRR|PAT;
    let mut target=vec![0;SLOTS];
    target[0]=u64::from(MTRR|PAT);
    target[1]=0x0007040600070406;
    target[2]=0x806;
    target[14]=6;
    target[15]=0x000f_ffff_8000_0800;
    assert!(validate_restore(features,52,1,|i|target[i]).is_ok());
    for (width,cap) in [(36,1),(52,0),(52,41)] {
        assert!(validate_restore(features,width,cap,|i|target[i]).is_err());
    }
    assert!(validate_restore(MSR|MTRR,52,1,|i|target[i]).is_err());
    for (slot,value) in [(1,2),(2,0x802),(14,0x1006),
                          (15,0x000f_ffff_a000_0800),(15,0x000f_ffff_8000_0801)] {
        let mut invalid=target.clone();
        invalid[slot]=value;
        assert!(validate_restore(features,52,1,|i|invalid[i]).is_err());
        assert!(program_types(features,52,1,0,true,true,|i|invalid[i],|_,_|panic!("invalid target wrote an MSR")).is_err());
    }
}

#[test]
fn independent_pat_change_never_disables_matching_mtrrs() {
    let features=MSR|MTRR|PAT;
    let mut target=vec![0;SLOTS];
    target[0]=u64::from(MTRR|PAT);
    target[1]=0x0007040600070406;
    target[2]=0x806;
    let mut writes=Vec::new();
    program_types(features,52,1,target[2],false,true,|i|target[i],
                  |index,value|writes.push((index,value))).unwrap();
    assert_eq!(writes,vec![(0x277,target[1])]);
    writes.clear();
    program_types(features,52,1,0,true,false,|i|target[i],
                  |index,value|writes.push((index,value))).unwrap();
    assert_eq!(writes,vec![(0x2ff,0),(0x201,0)]);
}
