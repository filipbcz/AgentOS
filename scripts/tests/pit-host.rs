//! The actual 8254 driver, with a separate model of port I/O and CPU
//! counter samples. Host tests never access real privileged I/O ports.
#![allow(dead_code)]
#[path = "../../kernel/reference_clock.rs"]
mod reference_clock;
#[path = "../../kernel/tsc.rs"]
mod tsc;
#[path = "../../kernel/pit.rs"]
mod pit;

use core::cell::Cell;
use pit::{Ports, Error};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault { None, Stopped, InitialHigh, ImmediateHigh, WrongStatus, TerminalNull, GateStuck, CleanupStuck,
    LatchFrozen, LatchIncreasing, LatchNull, LatchTerminal, LatchWrongStatus }

struct Model<'a> {
    ticks: &'a Cell<u64>,
    hz: u64,
    control: u8,
    programmed: bool,
    status_latched: bool,
    latched_status:u8,
    latched_count:Option<[u8;2]>,
    latch_index:usize,
    latch_reads:u32,
    count: [u8; 2],
    count_bytes: usize,
    gate_start: Option<u64>,
    fault: Fault,
    writes: Vec<(u16,u8)>,
    reads: usize,
    started: bool,
    start_delay:u64,
    terminal_delay:u64,
    latch_delay:u64,
    data_delay:u64,
    attempts:Option<&'a Cell<u32>>,
}

impl<'a> Model<'a> {
    fn new(ticks: &'a Cell<u64>, hz: u64, fault: Fault) -> Self {
        Self { ticks, hz, control: 0x0f, programmed: false, status_latched: false,
            latched_status:0,latched_count:None,latch_index:0,latch_reads:0,
            count: [0;2], count_bytes: 0, gate_start: None, fault,
            writes: Vec::new(), reads: 0, started: false,
            start_delay:0,terminal_delay:0,latch_delay:0,data_delay:0,attempts:None }
    }

    fn out_high(&self) -> bool {
        if self.fault==Fault::InitialHigh { return true; }
        if !self.programmed { return true; }
        let Some(start)=self.gate_start else { return false; };
        if self.fault==Fault::Stopped { return false; }
        if self.fault==Fault::ImmediateHigh { return true; }
        let divisor=u16::from_le_bytes(self.count) as u128;
        (self.ticks.get().saturating_sub(start) as u128)*1_193_182 >= divisor*self.hz as u128
    }

    fn io_delay(&self) { self.ticks.set(self.ticks.get()+self.hz/10_000_000); }
}

impl Ports for Model<'_> {
    fn read(&mut self, port:u16)->u8 {
        self.reads+=1;
        self.io_delay();
        if port==0x42 && self.latched_count.is_some() {
            self.ticks.set(self.ticks.get()+self.data_delay);
        }
        if port==0x61 && self.gate_start.is_some() && self.out_high() && self.terminal_delay!=0 {
            self.ticks.set(self.ticks.get()+self.terminal_delay);
            self.terminal_delay=0;
        }
        match port {
            0x61 => self.control | 0xd0 | if self.out_high(){0x20}else{0},
            0x42 => {
                if self.status_latched {
                    self.status_latched=false;
                    return self.latched_status;
                }
                let value=self.latched_count.expect("no latched status or count")[self.latch_index];
                self.latch_index+=1;
                if self.latch_index==2 {self.latched_count=None;self.latch_index=0;}
                value
            }
            _=>panic!("unexpected read {port:#x}"),
        }
    }

    fn write(&mut self, port:u16, value:u8) {
        self.io_delay();
        self.writes.push((port,value));
        match port {
            0x61 => {
                assert_eq!(value&!0x0f,0,"read-only status echoed into control port");
                if self.fault==Fault::GateStuck {return;}
                if self.fault==Fault::CleanupStuck && self.started && value&1==0 {return;}
                self.control=value;
                if value&1!=0 {
                    self.ticks.set(self.ticks.get()+self.start_delay);
                    self.start_delay=0;
                    self.gate_start=Some(self.ticks.get());
                    self.started=true;
                }
            }
            0x43 if value==0xb0 => {
                assert_eq!(self.control&3,0);
                self.programmed=true;
                if let Some(attempts)=self.attempts {attempts.set(attempts.get()+1);}
                self.status_latched=false;
                self.latched_count=None;
                self.latch_index=0;
                self.latch_reads=0;
                self.count_bytes=0;
                self.gate_start=None;
            }
            0x43 if value==0xe8 => {
                assert!(self.programmed);
                assert_eq!(self.count_bytes,2);
                assert!(self.latched_count.is_none());
                self.status_latched=true;
                let high=self.out_high();
                self.latched_status=if self.fault==Fault::WrongStatus {0xff} else {
                    0x30 | if high{0x80}else{0} |
                        if !high || self.fault==Fault::TerminalNull {0x40}else{0}
                };
            }
            0x43 if value==0xc8 => {
                assert!(self.programmed);
                assert_eq!(self.count_bytes,2);
                assert!(self.latched_count.is_none()&&!self.status_latched);
                self.ticks.set(self.ticks.get()+self.latch_delay);
                let start=self.gate_start.expect("count latch before enabling gate");
                let divisor=u16::from_le_bytes(self.count);
                let elapsed=((self.ticks.get()-start) as u128*1_193_182/self.hz as u128) as u64;
                let count=divisor.saturating_sub(elapsed.min(u16::MAX as u64) as u16);
                self.latch_reads+=1;
                let count=match self.fault {
                    Fault::LatchFrozen=>divisor-100,
                    Fault::LatchIncreasing=>if self.latch_reads==1{divisor-100}else{divisor-1},
                    _=>count,
                };
                self.latched_status=match self.fault {
                    Fault::LatchWrongStatus=>0xff,
                    Fault::LatchNull if self.latch_reads>1=>0x70,
                    Fault::LatchTerminal=>0xb0,
                    _=>if self.out_high(){0xb0}else{0x30},
                };
                self.status_latched=true;
                self.latched_count=Some(count.to_le_bytes());
                self.latch_index=0;
            }
            0x42 => {
                assert!(self.programmed);
                assert!(self.count_bytes<2);
                self.count[self.count_bytes]=value;
                self.count_bytes+=1;
            }
            _=>panic!("unexpected write {port:#x} {value:#x}"),
        }
    }
}

fn sample(model: &mut Model<'_>, max_polls:u32, step_ns:u64)
    -> Result<tsc::Observation,Error> {
    let ticks=model.ticks;
    let step=(model.hz as u128*step_ns as u128/1_000_000_000) as u64;
    pit::measure(true,model,max_polls,||ticks.get(),||ticks.set(ticks.get()+step))
}

#[test]
fn real_driver_never_touches_ports_on_undeclared_platform() {
    let ticks=Cell::new(0);
    let mut model=Model::new(&ticks,3_000_000_000,Fault::None);
    assert_eq!(pit::measure(false,&mut model,1,
        ||panic!("timestamp"),||panic!("maintenance")),Err(Error::NotDeclared));
    assert!(model.writes.is_empty());
    assert_eq!(model.reads,0);
}

#[test]
fn complete_finite_one_shots_measure_independent_tsc_rates() {
    for hz in [1_000_000_000,3_000_000_000,4_800_000_000] {
        let ticks=Cell::new(1_000_000);
        let mut model=Model::new(&ticks,hz,Fault::None);
        let mut rates=[0;3];
        for rate in &mut rates {
            let observation=sample(&mut model,30_000,4_000).unwrap();
            assert_eq!(observation.reference_ns,59_660u64*1_000_000_000/1_193_182);
            *rate=tsc::measured_rate(observation).unwrap();
            assert!(rate.abs_diff(hz) < hz/1000);
            assert_eq!(model.control,0x0c);
            assert_eq!(model.count,59_660u16.to_le_bytes());
        }
        let caps=tsc::Capabilities{available:true,invariant:true,nominal_hz:Some(hz)};
        assert_eq!(tsc::qualified_rate(caps,rates),Some(hz));
        let bad=tsc::Capabilities{nominal_hz:Some(hz*2),..caps};
        assert_eq!(tsc::qualified_rate(bad,rates),None);
        // Each finite measurement uses exactly the documented channel-2
        // control and data operations, and does not touch IRQ0/channel 1.
        let expected=[
            (0x61,0x0c),(0x43,0xb0),(0x42,59_660u16 as u8),
            (0x42,(59_660u16>>8) as u8),(0x43,0xe8),
            (0x61,0x0d),(0x43,0xe8),(0x61,0x0c)
        ];
        assert_eq!(model.writes,expected.repeat(3));
    }
}

#[test]
fn absent_frozen_or_immediate_terminal_count_cannot_qualify() {
    for (fault,error) in [
        (Fault::Stopped,Error::NoEdge),
        (Fault::InitialHigh,Error::Configuration),
        (Fault::ImmediateHigh,Error::NoEdge),
        (Fault::WrongStatus,Error::Configuration),
        (Fault::TerminalNull,Error::Configuration),
    ] {
        let ticks=Cell::new(0);
        let mut model=Model::new(&ticks,3_000_000_000,fault);
        assert_eq!(sample(&mut model,30_000,4_000),Err(error));
        assert_eq!(model.control&3,0);
        assert_eq!(model.writes.last(),Some(&(0x61,0x0c)));
        assert!(model.reads<=30_010);
    }
}

#[test]
fn malformed_gate_and_failed_cleanup_are_errors_not_calibration() {
    for fault in [Fault::GateStuck,Fault::CleanupStuck] {
        let ticks=Cell::new(0);
        let mut model=Model::new(&ticks,3_000_000_000,fault);
        assert_eq!(sample(&mut model,30_000,4_000),Err(Error::Configuration));
        assert_eq!(model.writes.last(),Some(&(0x61,0x0c)));
    }
}

#[test]
fn regressions_and_unbounded_terminal_edge_brackets_are_rejected() {
    let ticks=Cell::new(1_000_000);
    let mut model=Model::new(&ticks,3_000_000_000,Fault::None);
    let mut calls=0;
    assert_eq!(pit::measure(true,&mut model,100,
        ||{calls+=1; if calls==3 {0} else {ticks.get()}},
        ||ticks.set(ticks.get()+3000)),Err(Error::Regression));
    assert_eq!(model.control&3,0);

    let ticks=Cell::new(0);
    let mut model=Model::new(&ticks,3_000_000_000,Fault::None);
    assert_eq!(sample(&mut model,100,10_000_000),Err(Error::Uncertain));
    assert_eq!(model.control&3,0);
}

#[test]
fn poll_limit_never_becomes_synthetic_elapsed_time() {
    let ticks=Cell::new(0);
    let mut model=Model::new(&ticks,3_000_000_000,Fault::None);
    for max in [0,1,10] {
        assert_eq!(sample(&mut model,max,4_000),Err(Error::NoEdge));
        assert_eq!(model.control&3,0);
    }
}


#[test]
fn independent_pit_observations_create_rate_proof_and_leave_channel_silent() {
    let hz=3_000_000_000;
    let caps=tsc::Capabilities{available:true,invariant:true,nominal_hz:Some(hz)};
    let ticks=Cell::new(1_000_000);
    let mut model=Model::new(&ticks,hz,Fault::None);
    let mut calibration=tsc::Calibration::new(caps);
    for _ in 0..3 {
        calibration.observe(sample(&mut model,30_000,4_000).unwrap()).unwrap();
        assert_eq!(model.control&3,0);
    }
    assert_eq!(calibration.finish().unwrap().hz(),hz);
    // A subsequent failed physical observation cannot yield a new token.
    let mut rejected=tsc::Calibration::new(caps);
    rejected.observe(sample(&mut model,30_000,4_000).unwrap()).unwrap();
    model.fault=Fault::Stopped;
    assert_eq!(sample(&mut model,30_000,4_000),Err(Error::NoEdge));
    assert!(rejected.finish().is_none());
    assert_eq!(model.control&3,0);
}

#[test]
fn missed_terminal_interval_cannot_become_a_calibration() {
    let ticks=Cell::new(1_000_000);
    let mut model=Model::new(&ticks,3_000_000_000,Fault::None);
    // Miss more than two finite counter periods before the first poll.
    assert_eq!(sample(&mut model,10,200_000_000),Err(Error::NoEdge));
    assert_eq!(model.control&3,0);
}

#[test]
fn rejected_physical_measurements_preserve_the_actual_operation_and_operands() {
    use pit::Stage::*;
    let hz=3_000_000_000;
    for (fault,stage) in [(Fault::Stopped,PollLimit),(Fault::InitialHigh,ProgramStatus),
        (Fault::ImmediateHigh,FirstHigh),(Fault::WrongStatus,ProgramStatus),
        (Fault::TerminalNull,TerminalStatus),(Fault::GateStuck,DisableGate),
        (Fault::CleanupStuck,CleanupGate)] {
        let ticks=Cell::new(1_000_000);
        let mut model=Model::new(&ticks,hz,fault);
        let result=pit::measure_detailed(true,&mut model,30_000,||ticks.get(),
            ||ticks.set(ticks.get()+12_000)).unwrap_err();
        assert_eq!(result.stage,stage);
        assert_eq!(result.cleanup_state.is_some(),fault==Fault::CleanupStuck || fault==Fault::GateStuck);
    }
    let ticks=Cell::new(1_000_000);
    let mut model=Model::new(&ticks,hz,Fault::None);
    let caps=tsc::Capabilities{available:true,invariant:true,nominal_hz:Some(hz)};
    let mut discarded=pit::AcquisitionEvidence::new();
    model.start_delay=300_000;
    model.latch_delay=300_000;
    let rejection=pit::qualify_samples(caps,&mut model,30_000,||ticks.get(),
        ||ticks.set(ticks.get()+12_000),&mut discarded).unwrap_err();
    assert_eq!(rejection.reason,pit::QualificationReason::PrecisionBudget);
    assert_eq!(discarded.len(),6);
    assert_eq!(rejection.window,1);
    assert_eq!(rejection.rates,[0;3]);
    let [a,b,c,d]=rejection.values;
    let lo=c-b; let hi=d-a;
    assert!((hi-lo) as u128*1_000_000>((hi+lo)/2) as u128*960);
    assert_eq!(model.control&3,0);
    assert_eq!(model.writes.iter().filter(|&&(port,value)|port==0x43&&value==0xb0).count(),7);
    let mut messages=Vec::new();
    rejection.report(254,"bsp-confirm",|line|messages.push(line.to_vec()));
    assert_eq!(messages.len(),4);
    assert!(messages[0].ends_with(b"FAULT=PrecisionBudget"));
    assert!(messages[1].ends_with(format!("D={d:016x}").as_bytes()));
    assert!(messages.iter().all(|line|line.len()<=96));
}

#[test]
fn rejected_calibration_preserves_prior_rates_and_disagrees_with_nominal() {
    let ticks=Cell::new(1_000_000);
    let hz=3_000_000_000;
    let mut model=Model::new(&ticks,hz,Fault::None);
    let caps=tsc::Capabilities{available:true,invariant:true,nominal_hz:Some(hz*2)};
    let mut discarded=pit::AcquisitionEvidence::new();
    let fault=pit::qualify_samples(caps,&mut model,30_000,||ticks.get(),
        ||ticks.set(ticks.get()+12_000),&mut discarded).unwrap_err();
    assert_eq!(discarded.len(),0);
    assert_eq!(fault.reason,pit::QualificationReason::Calibration(tsc::CalibrationFault::NominalMismatch));
    assert_eq!(fault.window,0);
    assert!(fault.rates.iter().all(|rate|rate.abs_diff(hz)<hz/1000));
    assert_eq!(fault.nominal,Some(hz*2));
    assert_eq!(model.control&3,0);
}

#[test]
fn conflicting_precise_edge_rates_retain_operands_without_retrying() {
    let hz=2_700_000_000u64;
    let ticks=Cell::new(1_000_000);
    let attempts=Cell::new(0);
    let offset=Cell::new(0u64);
    let mut model=Model::new(&ticks,hz,Fault::None);
    model.attempts=Some(&attempts);
    let caps=tsc::Capabilities{available:true,invariant:true,nominal_hz:None};
    let mut evidence=pit::AcquisitionEvidence::new();
    // Model a raw TSC discontinuity inside the first measured span, not
    // at an endpoint. This is a synthetic regression, not a diagnosis
    // of the actual host. Three individually precise rates disagree.
    let fault=pit::qualify_samples(caps,&mut model,30_000,||ticks.get()+offset.get(),||{
        ticks.set(ticks.get()+hz/250_000);
        if attempts.get()==1 && ticks.get()>=1_000_000+hz/50 && offset.get()==0 {
            offset.set(hz/50);
        }
    },&mut evidence).unwrap_err();
    assert_eq!(fault.reason,pit::QualificationReason::Calibration(tsc::CalibrationFault::RateSpread));
    assert_eq!(attempts.get(),3);
    assert_eq!(evidence.len(),0);
    assert_eq!(evidence.count_len(),0);
    assert!(fault.rates[0].abs_diff(hz*14/10)<hz/1000);
    assert!(fault.rates[1..].iter().all(|&rate|rate.abs_diff(hz)<hz/1000));
    assert_eq!(model.control&3,0);
    let mut regular=Vec::new();
    evidence.report(0,"bsp-start",|line|regular.push(line.to_vec()));
    assert!(regular.is_empty());
    let mut lines=Vec::new();
    evidence.report_failed_edges(0,"bsp-start",|line|lines.push(String::from_utf8(line.to_vec()).unwrap()));
    assert_eq!(lines.len(),9);
    for (i,record) in lines.chunks_exact(3).enumerate() {
        assert!(record[0].ends_with(&format!("WINDOW={} ATTEMPT={} EDGE TICKS=59660",i+1,i+1)));
        let values:Vec<_>=record[1].split_whitespace().skip(3).map(|word|
            u64::from_str_radix(word.split_once('=').unwrap().1,16).unwrap()).collect();
        assert_eq!(values.len(),4);
        let o=tsc::Observation{before_start:values[0],after_start:values[1],
            before_end:values[2],after_end:values[3],reference_ns:59_660u64*1_000_000_000/1_193_182};
        assert_eq!(tsc::measured_rate(o),Some(fault.rates[i]));
        let gap=record[2].split_whitespace().find(|word|word.starts_with("GAP=")).unwrap();
        let gap=u64::from_str_radix(&gap[4..],16).unwrap();
        if i==0 {assert!(gap>=hz/50);} else {assert!(gap<hz/1000);}
    }
    assert!(lines.iter().all(|line|line.len()<=96));
}

#[test]
fn actual_rejected_bsp_and_ap_brackets_require_fresh_precise_windows() {
    // Actual COM1 endpoints, diagnostic CI 45903433211. These are evidence
    // of an excessive bracket width, NOT fabricated successful rates.
    for (values,hz) in [
        ([0x4c6df2204,0x4c6dff2f6,0x4ceead914,0x4ceecb804],2_700_069_082),
        ([0x498065fea,0x498072d14,0x4a012537a,0x4a013dd0c],2_700_012_263),
    ] {
        let [a,b,c,d]=values;
        let lo=c-b;let hi=d-a;
        assert!((hi-lo) as u128*1_000_000>((hi+lo)/2) as u128*960);
        let raw=pit::DiscardedWindow{window:1,attempt:1,values,reference_ticks:59_660,stage:pit::Stage::EdgeUncertain};
        assert!(raw.compatible_with(hz));
        assert!(!raw.compatible_with(2_500_000_000));
        let ticks=Cell::new(1_000_000);
        let mut model=Model::new(&ticks,hz,Fault::None);
        // Independently simulated real port transactions: once introduce
        // the measured start/terminal delays, then use ordinary tight I/O.
        model.start_delay=b-a;
        model.terminal_delay=d-c;
        let caps=tsc::Capabilities{available:true,invariant:true,nominal_hz:Some(hz)};
        let mut discarded=pit::AcquisitionEvidence::new();
        let rate=pit::qualify_samples(caps,&mut model,30_000,||ticks.get(),
            ||ticks.set(ticks.get()+hz/250_000),&mut discarded).unwrap();
        assert_eq!(rate.hz(),hz);
        assert_eq!(discarded.len(),1);
        assert_eq!(discarded.count_len(),3);
        let entry=discarded.iter().next().unwrap();
        assert_eq!((entry.window,entry.attempt),(1,1));
        let [a,b,c,d]=entry.values;
        assert!((d-a-(c-b)) as u128*1_000_000>((d-a+c-b)/2) as u128*960);
        assert_eq!(model.writes.iter().filter(|&&(port,value)|port==0x43&&value==0xb0).count(),4);
        assert_eq!(model.control&3,0);
        let mut messages=Vec::new();
        discarded.report(1,"ap-start",|line|messages.push(line.to_vec()));
        assert_eq!(messages.len(),8);
        assert!(messages[0].ends_with(b"TICKS=59660 RETRY=EdgeUncertain"));
        assert!(messages[2].windows(b"COUNT ".len()).any(|w|w==b"COUNT "));
        assert!(messages.iter().all(|m|m.len()<=96));
    }
}

#[test]
fn imprecise_but_contradictory_interval_cannot_be_hidden_by_good_later_rate() {
    let ticks=Cell::new(1_000_000);
    let attempts=Cell::new(0);
    let hz=2_700_000_000u64;
    let mut model=Model::new(&ticks,hz,Fault::None);
    model.attempts=Some(&attempts);
    model.start_delay=60_000;
    model.terminal_delay=100_000;
    let prior=Cell::new(ticks.get());
    let raw=Cell::new(ticks.get());
    let mut discarded=pit::AcquisitionEvidence::new();
    let caps=tsc::Capabilities{available:true,invariant:true,nominal_hz:None};
    let fault=pit::qualify_samples(caps,&mut model,30_000,||{
        let now=ticks.get();
        let step=now-prior.replace(now);
        // First physical interval sees a doubled raw frequency, later
        // measurements nominal frequency, but with no raw regression.
        raw.set(raw.get()+step*if attempts.get()==1{2}else{1});
        raw.get()
    },||ticks.set(ticks.get()+hz/250_000),&mut discarded).unwrap_err();
    assert_eq!(fault.reason,pit::QualificationReason::DiscardedRangeConflict);
    assert_eq!(attempts.get(),2);
    assert_eq!(discarded.len(),1);
    assert!(fault.rates[0].abs_diff(hz)<hz/1000);
    assert_eq!(model.control&3,0);
}

#[test]
fn missing_edge_and_gate_failure_are_never_retried() {
    let hz=2_700_000_000u64;
    for fault in [Fault::Stopped,Fault::ImmediateHigh,Fault::TerminalNull,Fault::CleanupStuck] {
        let ticks=Cell::new(1_000_000);
        let attempts=Cell::new(0);
        let mut model=Model::new(&ticks,hz,fault);
        model.attempts=Some(&attempts);
        let mut discarded=pit::AcquisitionEvidence::new();
        let caps=tsc::Capabilities{available:true,invariant:true,nominal_hz:None};
        let result=pit::qualify_samples(caps,&mut model,30_000,||ticks.get(),
            ||ticks.set(ticks.get()+hz/250_000),&mut discarded);
        assert!(result.is_err());
        assert_eq!(attempts.get(),1);
        assert_eq!(discarded.len(),0);
    }
}

#[test]
fn latched_count_brackets_exclude_data_read_and_poll_latency() {
    let hz=2_700_000_000;
    let ticks=Cell::new(1_000_000);
    let mut model=Model::new(&ticks,hz,Fault::None);
    // 19us latch-command cost on BOTH endpoints, as opposed to a
    // gate-start and two successive slow OUT polling operations.
    model.latch_delay=51_300;
    // Delay each of the three read-back bytes by another 20us.
    // The reference count must remain frozen at the latch instant.
    model.data_delay=54_000;
    let m=pit::measure_latched(true,&mut model,30_000,||ticks.get(),
        ||ticks.set(ticks.get()+hz/250_000)).unwrap();
    assert!(m.start_count>m.end_count && m.start_count-m.end_count>=59_660);
    assert_eq!(m.observation.reference_ns,(m.start_count-m.end_count) as u64*1_000_000_000/1_193_182);
    assert!(tsc::measured_rate(m.observation).unwrap().abs_diff(hz)<hz/1000);
    assert!(m.span_start<=m.observation.before_start && m.span_end>=m.observation.after_end);
    assert!(model.latched_count.is_none()&&!model.status_latched);
    assert_eq!(model.control&3,0);
    assert!(model.writes.iter().filter(|&&(p,v)|p==0x43&&v==0xc8).count()>2);
    assert!(model.writes.iter().all(|&(p,v)|p!=0x43||matches!(v,0xb0|0xe8|0xc8)));
    assert_eq!(model.count,u16::MAX.to_le_bytes());
}

#[test]
fn count_latch_never_qualifies_stale_wrapped_increasing_or_unloaded_values() {
    let hz=2_700_000_000;
    for (fault,stage) in [
        (Fault::LatchIncreasing,pit::Stage::LatchCount),
        (Fault::LatchNull,pit::Stage::LatchStatus),
        (Fault::LatchTerminal,pit::Stage::LatchTerminal),
        (Fault::LatchWrongStatus,pit::Stage::LatchStatus),
        (Fault::LatchFrozen,pit::Stage::LatchTerminal),
        (Fault::CleanupStuck,pit::Stage::CleanupGate),
    ] {
        let ticks=Cell::new(1_000_000);
        let mut model=Model::new(&ticks,hz,fault);
        let error=pit::measure_latched(true,&mut model,30_000,||ticks.get(),
            ||ticks.set(ticks.get()+hz/250_000)).unwrap_err();
        assert_eq!(error.stage,stage);
        assert!(model.latched_count.is_none()&&!model.status_latched);
        if fault!=Fault::CleanupStuck {assert_eq!(model.control&3,0);}
    }
    let ticks=Cell::new(1_000_000);
    let mut model=Model::new(&ticks,hz,Fault::None);
    let error=pit::measure_latched(true,&mut model,100,||ticks.get(),
        ||ticks.set(ticks.get()+hz/100)).unwrap_err();
    assert_eq!(error.stage,pit::Stage::LatchStartLate);
    assert_eq!(model.control&3,0);
}

#[test]
fn actual_conflicting_accepted_edge_and_wide_window_must_fail_closed() {
    // No-ACPI KVM 2 CPU, job 142420088953, 2026-12-01. The first
    // individually precise observation is incompatible with the second
    // and the third wide physical interval. A long internal read does not
    // authorize subtracting time, discarding a precise result or retrying.
    let rows = [
        [0x443d1fc8d,0x443d26a22,0x44f786237,0x44f792916],
        [0x44f7d4c6c,0x44f7dba63,0x456c6c507,0x456c789cb],
        [0x456cbaaa4,0x456cc67d9,0x45e15370e,0x45e164fa8],
    ];
    let ns=59_660u64*1_000_000_000/1_193_182;
    let caps=tsc::Capabilities{available:true,invariant:true,nominal_hz:None};
    let mut rates=[0u64;3];
    for (i,[a,b,c,d]) in rows.into_iter().enumerate() {
        let lo=c-b; let hi=d-a;
        let width=(hi-lo) as u128*1_000_000;
        let limit=((hi+lo)/2) as u128*960;
        assert_eq!(width<=limit,i<2);
        rates[i]=tsc::measured_rate(tsc::Observation{
            before_start:a,after_start:b,before_end:c,after_end:d,reference_ns:ns,
        }).unwrap();
    }
    assert_eq!(rates[..2],[3_909_257_188,2_445_295_624]);
    let discarded=pit::DiscardedWindow{window:3,attempt:3,values:rows[2],
        reference_ticks:59_660,stage:pit::Stage::EdgeUncertain};
    assert!(!discarded.compatible_with(rates[0]));
    assert!(discarded.compatible_with(rates[1]));
    assert_eq!(tsc::qualified_rate_checked(caps,rates),Err(tsc::CalibrationFault::RateSpread));
}
