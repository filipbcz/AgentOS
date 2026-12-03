"""Strict actual local APIC readback and IRQ accounting; no guest fixtures."""
import re

from lapic_roster import cpu_roster

HEX = rb"[0-9a-f]{16}"
BOOT = re.compile(rb"(?m)^AGENTOS LAPIC APIC=("+HEX+rb") BASE=("+HEX+rb")\r\n")
IRQ = re.compile(rb"(?m)^AGENTOS LAPIC IRQ APIC=("+HEX+rb") SELF=("+HEX+rb") REMOTE=("+HEX+rb") HANDLED=("+HEX+rb") TIMERS=("+HEX+rb")\r\n")
TASK = re.compile(rb"(?m)^AGENTOS TASK (BSP|AP) APIC=("+HEX+rb") TIMER-WAKES=0000000000000003\r\n")
STOP = re.compile(rb"(?m)^AGENTOS MANAGER SESSION STOP PID="+HEX+rb" STATUS=0000000000000000 FRAMES=OK\r\n")
STOP_EXTERNAL = re.compile(rb"(?m)^AGENTOS MANAGER SESSION STOP PID="+HEX+rb" STATUS=0000000000000000\r\n")
FINISH = b"[INFO] INTERACTIVE SHELL STOPPED\r\n"

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def verify(log, apics, session=False, extended=None, *, external_frames=False, runtime_timers=False):
    apics=set(apics)
    roles = dict((cpu, role) for role, cpu in cpu_roster(log, allow_legacy=not runtime_timers))
    require(set(roles)==apics, "Missing local APIC identity")
    tasks=list(TASK.finditer(log))
    boots=list(BOOT.finditer(log))
    irqs=list(IRQ.finditer(log))
    require(log.count(b"AGENTOS LAPIC ")==len(boots)+len(irqs),"Malformed LAPIC diagnostic")
    require(len(boots)==len(apics),"Missing or duplicate active LAPIC readback")
    states={}
    for m in boots:
        id,base=map(lambda n:int(n,16),m.groups())
        require(id in apics and id not in states,"Unexpected or duplicate LAPIC ID")
        require(bool(base&0x100)==(roles[id]=="BSP"),"LAPIC BSP/AP mismatch")
        mode=base&0xc00
        require(mode in (0x800,0xc00),"LAPIC not enabled in a valid mode")
        if extended is not None:
            require(mode==(0xc00 if extended else 0x800),"Wrong actual LAPIC transport")
        if tasks:
            task=next(t for t in tasks if int(t[2],16)==id)
            require(m.end()<=task.start(),"LAPIC mode not established before actual timer wakes")
        states[id]={"apic_id":id,"base_msr":base,"mode":"x2apic" if mode==0xc00 else "xapic"}
    require(len({v["mode"] for v in states.values()})==1,"Mixed LAPIC transport")
    if not session:
        require(not irqs,"Unexpected IRQ shutdown accounting")
        return list(states.values())
    stops=list((STOP_EXTERNAL if external_frames else STOP).finditer(log))
    require(len(stops)==1 and log.count(b"AGENTOS MANAGER SESSION STOP")==1 and len(irqs)==len(apics),"Incomplete LAPIC shutdown accounting")
    end=stops[0].end()
    require(log[end:]==b"".join(m[0] for m in irqs)+FINISH or log[end:]==b"".join(m[0] for m in irqs),
            "Unexpected data after manager stop")
    for m in irqs:
        id,local,remote,handled,timers=map(lambda n:int(n,16),m.groups())
        require(id in states and "handled" not in states[id],"Unexpected or duplicate IRQ accounting ID")
        states[id].update(self_sent=local,remote_sent=remote,handled=handled,timers=timers,
                          remote_received_lower_bound=max(0,handled-local))
        if runtime_timers:
            require(timers>0, f"CPU APIC {id} handled no runtime timer interrupts")
        if extended:
            require(timers>0 and remote>0 and handled>local,
                    "Missing actual runtime timer or remote reschedule delivery on CPU")
    if extended:
        require(len(states)==2,"Explicit low-ID two-CPU x2APIC contract")
        a,b=states.values()
        require(a["remote_received_lower_bound"]<=b["remote_sent"] and
                b["remote_received_lower_bound"]<=a["remote_sent"],
                "Inconsistent cross-CPU IPI accounting")
    return list(states.values())
