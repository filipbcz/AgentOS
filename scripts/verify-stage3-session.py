"""Shared real-input stage-3 session and strict captured-transcript verifier.

QEMU and VirtualBox use the same command contract. Expected bytes are used
only for comparisons; the actual UART capture is never modified or generated.
The scenario proves immediate SPAWN acknowledgement, STOP persistence, three
real restarted worker exits, timer-backed idle, TTY editing and clean shutdown.
"""
import argparse
import importlib.util
import json
from pathlib import Path
from lapic_roster import cpu_roster
import re
import sys

HEX = rb"[0-9a-f]{16}"
ROOT_START = re.compile(rb"(?m)^AGENTOS MANAGER SESSION START PID=("+HEX+rb")\r\n")
ROOT_CREATED = re.compile(rb"(?m)^AGENTOS USER START PID=("+HEX+rb") CR3=("+HEX+rb")\r\n")
SHELL_START = re.compile(rb"(?m)^AGENTOS SHELL START PID=("+HEX+rb")\r\n")
SESSION_STOP = re.compile(rb"(?m)^AGENTOS MANAGER SESSION STOP PID=("+HEX+rb") "
                          rb"STATUS=0000000000000000 FRAMES=OK\r\n")
SESSION_STOP_EXTERNAL = re.compile(rb"(?m)^AGENTOS MANAGER SESSION STOP PID=("+HEX+rb") "
                                   rb"STATUS=0000000000000000\r\n")
EXIT = re.compile(rb"AGENTOS USER EXIT PID=("+HEX+rb") CR3=("+HEX+rb") STATUS=("+HEX+rb")\r\n")
KILL = re.compile(rb"AGENTOS USER KILL PID=("+HEX+rb") PARENT=("+HEX+rb") STATUS=0000000000000089\r\n")
KERNEL_EVENT = re.compile(rb"AGENTOS USER (?:EXIT PID="+HEX+rb" CR3="+HEX+rb" STATUS="+HEX+
                          rb"|KILL PID="+HEX+rb" PARENT="+HEX+rb" STATUS=0000000000000089)\r\n")
IDLE = re.compile(rb"AGENTOS RUNTIME IDLE MS=("+HEX+rb") TIMERS=("+HEX+rb") IDLE=("+HEX+rb")\r\n")
FAULT = re.compile(rb"AGENTOS USER FAULT PID=("+HEX+rb") PARENT=("+HEX+
                   rb") CR3=("+HEX+rb") VECTOR=("+HEX+rb") ERROR=("+HEX+
                   rb") ADDRESS=("+HEX+rb")\r\n")
READY = b"AGENTOS SHELL READY\r\nagentos> "
# Only the separate test harness sends these ordinary shell commands.
# Historical images included these ELFs in ordinary initramfs. The current
# archive contract keeps them in the separate signed foreground image only.
RUNTIME_PROGRAMS = (("run /svc_ok",0),("run /svc_fail",42),("run /fault",270))
MIGRATION_COMMAND = "run /migration-runner"
MIGRATION_INPUT = (MIGRATION_COMMAND+"\r").encode("ascii")
MIGRATION_MARKER = b"AGENTOS MIGRATION"
SUPERVISOR_COMMAND = "run /supervisor-runner"
SUPERVISOR_INPUT = (SUPERVISOR_COMMAND+"\r").encode("ascii")
PIPE_COMMAND = "run /pipe-runner"
PIPE_INPUT = (PIPE_COMMAND+"\r").encode("ascii")
MEMORY_COMMANDS = ("run /cow-runner", "run /demand-runner")
MEMORY_INPUT = b"".join((command+"\r").encode("ascii") for command in MEMORY_COMMANDS)
IPC_COMMAND = "run /ipc-runner"
IPC_INPUT = (IPC_COMMAND+"\r").encode("ascii")
IPC_MARKER = b"AGENTOS IPC TEST "
FAULT_COMMAND = "run /fault-runner"
FAULT_INPUT = (FAULT_COMMAND+"\r").encode("ascii")
OOM_COMMAND = "run /oom-runner"
OOM_INPUT = (OOM_COMMAND+"\r").encode("ascii")
OOM_MARKER = b"AGENTOS TEST OOM "
PAGE_OOM = b"AGENTOS PAGE OOM"
SMP_SOAK_INPUT = b"run /smp-soak\r"
SUPERVISOR_MISSING = b"run: spawn failed (-2)\r\nagentos> "
ADOPTION_COMMAND = "run /adoption-runner"
ADOPTION_INPUT = (ADOPTION_COMMAND+"\r").encode("ascii")
ADOPTION_BYTES = b"A\rB\rC\r"
ADOPTION_HISTORICAL="pid1-adoption-v1"
ADOPTION_COVERAGE="pid1-coverage-v2"


def adoption_bytes(cpus,contract):
    require(contract in (ADOPTION_HISTORICAL,ADOPTION_COVERAGE),"Unknown adoption contract")
    return ADOPTION_BYTES+(b"D\r" if contract==ADOPTION_COVERAGE and cpus>1 else b"")
ADOPTION_MARKER = b"AGENTOS ADOPTION TEST "
REAP_MARKER = b"AGENTOS MANAGER REAP "

def runtime_input():
    return b"".join((command+"\r").encode("ascii") for command,_ in RUNTIME_PROGRAMS)

def runtime_process_prefix(data, shell, shell_cr3, prior_pids, *, absent=False):
    """Consume exactly three real command intervals and their own kernel
    evidence. No missing/foreign/extra events are removed from the transcript.
    Normal exit, nonzero exit and fatal user #PF must return to the same shell.
    The root's actual shutdown and whole-session frame accounting remain
    mandatory in the outer verifier.
    """
    offset=0
    seen=set(prior_pids)
    records=[]
    for command,status in RUNTIME_PROGRAMS:
        echo=(command+"\r\n").encode("ascii")
        require(data.startswith(echo,offset),"Missing runtime command echo: "+command)
        offset+=len(echo)
        if absent:
            require(data.startswith(SUPERVISOR_MISSING,offset),
                    "Historical runtime fixture present in ordinary image: "+command)
            offset+=len(SUPERVISOR_MISSING)
            records.append({"command":command,"absent":True})
            continue
        if status==270:
            match=FAULT.match(data,offset)
            require(match is not None,"Missing actual user fault for foreground child")
            pid,parent,cr3,vector,error,address=(int(v,16) for v in match.groups())
            require(parent==shell and (vector,error,address)==(14,5,0x02000000),
                    "Wrong fault vector, address, privilege or shell ownership")
        else:
            match=EXIT.match(data,offset)
            require(match is not None,"Missing actual foreground child exit")
            pid,cr3,actual=(int(v,16) for v in match.groups())
            require(actual==status,"Wrong actual foreground exit status")
        require(pid>shell and pid not in seen and cr3>0 and cr3%4096==0 and cr3!=shell_cr3,
                "Foreign/reused child or non-private address space")
        seen.add(pid)
        offset=match.end()
        reply=f"exit status {status}\r\nagentos> ".encode("ascii")
        require(data.startswith(reply,offset),"Shell failed to collect actual child status")
        offset+=len(reply)
        records.append({"pid":pid,"cr3":cr3,"status":status})
    return offset,records


def supervisor_prefix(data, shell, shell_cr3, prior_pids, variant, apics, *, pipe=False, memory=None, ipc=False, fault=False):
    """Consume only a verified per-CPU foreground workload (or real ENOENT)."""
    require(variant in ("control", "test"), "Invalid supervisor image variant")
    require(memory in (None,"cow","demand") and sum((bool(memory),pipe,ipc,fault))<=1,"Invalid workload kind")
    command=("run /"+memory+"-runner" if memory else PIPE_COMMAND if pipe else IPC_COMMAND if ipc else FAULT_COMMAND if fault else SUPERVISOR_COMMAND)
    echo = (command+"\r\n").encode("ascii")
    require(data.startswith(echo), "Missing supervisor command echo")
    offset = len(echo)
    if variant == "control":
        require(data.startswith(SUPERVISOR_MISSING, offset),
                "Distribution did not reject the absent test runner")
        return offset+len(SUPERVISOR_MISSING), {"absent": True}, set()

    modules=[]
    filenames=("verify-supervisor.py","verify-supervisor-locality.py")
    if pipe:
        filenames+=("verify-pipe-transfer.py",)
    elif memory:
        filenames+=("verify-memory-workload.py",)
    elif ipc:
        filenames+=("verify-ipc-workload.py",)
    elif fault:
        filenames+=("verify-fault-workload.py",)
    for filename in filenames:
        spec=importlib.util.spec_from_file_location(filename,Path(__file__).with_name(filename))
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        modules.append(module)
    consumed,result,pids=modules[1].verify(data[offset:],shell,shell_cr3,prior_pids,apics,modules[0],require,
                                           pipe=modules[2] if pipe else None,
                                           memory=modules[2] if memory else None,memory_kind=memory,
                                           ipc=modules[2] if ipc else None,
                                           fault=modules[2] if fault else None)
    return offset+consumed,result,pids


def adoption_prefix(data, root, shell, shell_cr3, prior_pids, variant, apics, *, contract=ADOPTION_HISTORICAL):
    echo=(ADOPTION_COMMAND+"\r\n").encode("ascii")
    require(data.startswith(echo),"Missing ordinary adoption foreground command")
    if variant=="control":
        require(data.startswith(SUPERVISOR_MISSING,len(echo)),
                "Distribution did not reject the absent adoption client")
        return len(echo)+len(SUPERVISOR_MISSING),{"absent":True},set()
    require(variant=="test","Invalid adoption image variant")
    spec=importlib.util.spec_from_file_location("adoption_evidence",Path(__file__).with_name("verify-adoption.py"))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    consumed,result,pids=module.verify(data[len(echo):],root,shell,shell_cr3,prior_pids,apics,require,contract=contract)
    return len(echo)+consumed,result,pids


class VerificationError(ValueError):
    pass


def require(aCondition, aMessage):
    if not aCondition:
        raise VerificationError(aMessage)


def registry_text(aFlaky, aAttempts):
    return ("core: running (attempts=1)\r\n"+
            f"flaky: {aFlaky} (attempts={aAttempts})\r\n"+
            "shell: running (attempts=1)\r\n")


def literal(aText):
    # JSON plans are consumed by Python and .NET Regex in PowerShell. Make
    # control bytes explicit instead of Python's backslash + literal newline.
    return (re.escape(aText).replace("\\\r", r"\r").replace("\\\n", r"\n")
            .replace("\\\t", r"\t").replace("\x08", r"\x08"))


SERVICE_CLI_HISTORICAL="fixed-service-cli-v1"
SERVICE_CLI_NAMED="named-service-cli-v2"
SERVICE_CLI_ABSENT="optional-absent-cli-v3"
SERVICE_CLI_STAGED="optional-staged-cli-v3"
OPTIONAL_CLI=(SERVICE_CLI_ABSENT,SERVICE_CLI_STAGED)
SERVICE_CLI_MANAGED="managed-test-cli-v1"
SERVICE_CLI_CONTRACTS=(SERVICE_CLI_HISTORICAL,SERVICE_CLI_NAMED,*OPTIONAL_CLI,SERVICE_CLI_MANAGED)


def managed_cli(variant):
    require(variant in ("control","test"),"Unknown managed test image variant")
    return SERVICE_CLI_MANAGED if variant=="test" else SERVICE_CLI_ABSENT


def current_service_cli(variant):
    # Explicit scenario identity, never select a contract from guest text.
    require(variant in (None,"control","test"),"Unknown signed image variant")
    return SERVICE_CLI_STAGED if variant=="test" else SERVICE_CLI_ABSENT


def optional_registry(state,attempts):
    if state=="unavailable":
        return registry_text(state,attempts).replace("flaky:","optional:",1)
    return registry_text(state,attempts)


def optional_commands(present):
    # The same exact input is used in ordinary/control and staged sessions.
    # Only the presence established by the signed archive changes outcomes.
    absent="service: unavailable\r\n"
    def registry(state,attempts):
        return optional_registry(state,attempts) if present else absent
    def detail(state,attempts,result):
        return f"flaky: {state} (attempts={attempts}, last-result={result})\r\n" if present else absent
    initial=optional_registry("stopped" if present else "unavailable",0)
    failed=optional_registry("failed" if present else "unavailable",3 if present else 0)
    return [
        ("services",initial,0),
        ("service status shell","shell: running (attempts=1, last-result=none)\r\n",0),
        ("service status flaky",detail("stopped",0,"none"),0),
        ("service start flaky",registry("starting",1),0),
        ("service stop flaky",registry("stopped",0),0),
        ("services",initial,0),
        ("idle",None,0),
        ("services",initial,0),
        ("service start flaky",registry("starting",1),3 if present else 0),
        ("service status flaky",detail("failed",3,"42"),0),
        ("services",failed,0),
        ("service stop flaky",registry("stopped",0),0),
        ("service restart flaky",registry("starting",1),3 if present else 0),
        ("service status flaky",detail("failed",3,"42"),0),
        ("service stop flaky",registry("stopped",0),0),
        ("services",initial,0),
        ("service start unavailable-name",absent,0),
    ]


def steps(aPid, aKeyboard=False, *, aServiceCli=SERVICE_CLI_HISTORICAL,aSystemIdentity=False):
    require(aServiceCli in SERVICE_CLI_CONTRACTS,"Unknown service CLI contract")
    pServiceHelp = ("service start|stop|restart|status NAME\r\n" if aServiceCli!=SERVICE_CLI_HISTORICAL
                    else "service start|stop|restart core|flaky\r\n")
    pHelp = ("help       List commands\r\npid        Show process ID\r\n"
             "echo TEXT  Print text\r\ncat PATH   Read an initramfs file\r\n"
             "run PATH   Run a native program\r\n"
             "services   Show service registry\r\n"
             +pServiceHelp+
             "idle       Measure timer wakeups over 5 seconds\r\n"
             "exit       Close the shell\r\n")
    pCommands = [
        ("help",pHelp), ("pid",str(aPid)+"\r\n"),
        ("echo shell-ox\x08k","shell-ok\r\n"),
        ("cat /etc/os-release","NAME=AgentOS\r\nID=agentos\r\n") if aSystemIdentity else
        ("cat /stage","AgentOS stage 1\r\n"),
        ("cat /missing","cat: open failed (-2)\r\n"),
        ("run /missing","run: spawn failed (-2)\r\n"),
        ("no-such-command","error: unknown command or arguments; use help\r\n"),
        ("services",registry_text("failed",3)),
        ("service start flaky",registry_text("starting",1)),
        ("service stop flaky",registry_text("stopped",0)),
        ("idle",None),
        ("services",registry_text("stopped",0)),
        ("service restart flaky",registry_text("starting",1)),
        ("services",registry_text("failed",3)),
        ("service stop flaky",registry_text("stopped",0)),
        ("services",registry_text("stopped",0)),
    ]
    if aServiceCli==SERVICE_CLI_NAMED:
        # Exercise the actual named CLI, including a non-existing service,
        # after the boot cap. The historical command and exit evidence stays
        # byte-for-byte unchanged outside these explicit additions.
        pCommands[8:8]=[
            ("service status flaky","flaky: failed (attempts=3, last-result=42)\r\n"),
            ("service status shell","shell: running (attempts=1, last-result=none)\r\n"),
            ("service start unavailable-name","service: unavailable\r\n"),
        ]
    optional_wait={}
    if aServiceCli in OPTIONAL_CLI:
        current=optional_commands(aServiceCli==SERVICE_CLI_STAGED)
        pCommands=pCommands[:7]+[(command,reply) for command,reply,_ in current]
        optional_wait={7+i:wait for i,(_,_,wait) in enumerate(current)}
    if aServiceCli==SERVICE_CLI_MANAGED:
        completed=registry_text("completed",1).replace("flaky:","test:",1)
        stopped=registry_text("stopped",0).replace("flaky:","test:",1)
        pCommands=pCommands[:7]+[
            ("services",completed),
            ("service status shell","shell: running (attempts=1, last-result=none)\r\n"),
            ("service status test","test: completed (attempts=1, last-result=0)\r\n"),
            ("idle",None),
            ("services",completed),
            ("service stop test",stopped),
            ("service status test","test: stopped (attempts=0, last-result=0)\r\n"),
            ("services",stopped),
            ("service status flaky","service: unavailable\r\n"),
            ("service start unavailable-name","service: unavailable\r\n"),
        ]
    if aKeyboard:
        pCommands.append(("echo ps2-ox\x08k","ps2-ok\r\n"))
    pCommands.append(("exit","AGENTOS SHELL EXIT\r\n"))
    pSteps = []
    for pIndex,(pCommand,pReply) in enumerate(pCommands):
        pEcho = pCommand.replace("\x08", "\x08 \x08")+"\r\n"
        pReplyPattern = literal(pReply) if pReply is not None else IDLE.pattern.decode()
        pPattern = literal(pEcho)+pReplyPattern
        if pCommand != "exit": pPattern += literal("agentos> ")
        pSteps.append({
            "command":pCommand,"pattern":pPattern,
            "transport":"keyboard" if aKeyboard and pCommand in ("echo ps2-ox\x08k","exit") else "serial",
            "wait_exits":optional_wait.get(pIndex,0) if aServiceCli in OPTIONAL_CLI else (3 if pCommand=="service restart flaky" else 0),
            "screenshot":aKeyboard and pCommand=="echo ps2-ox\x08k",
        })
    return pSteps


def transmitted_input(aPid, aKeyboard=False, *, aServiceCli=SERVICE_CLI_HISTORICAL,aSystemIdentity=False):
    return b"".join((pStep["command"]+"\r").encode("ascii")
                    for pStep in steps(aPid,aKeyboard,aServiceCli=aServiceCli,aSystemIdentity=aSystemIdentity) if pStep["transport"]=="serial")


def without_kernel_events(aBytes):
    # Syscall diagnostics can occur between the echoed characters of a command.
    # Strip only complete, well-formed records for response matching. verify()
    # separately validates every such record and its ownership/status/order.
    return KERNEL_EVENT.sub(b"",aBytes)


def bootCpuRoster(aLog, aCpus, *, aBasicSmp=False):
    require(type(aCpus) is int and aCpus in ((4,8) if aBasicSmp else (1,2)), "Invalid configured CPU count")
    shell = SHELL_START.search(aLog)
    require(shell is not None, "Missing shell boundary for actual CPU roster")
    try:
        roster = cpu_roster(aLog[:shell.start()], allow_legacy=True)
    except ValueError as error:
        raise VerificationError(str(error)) from error
    ids = [cpu for _,cpu in roster]
    require(len(ids)==aCpus and all(0<=cpu<255 for cpu in ids),"Missing actual boot CPU roster")
    return set(ids)


def migration_prefix(data, shell, shell_cr3, prior_pids, variant, apics, *, vbox=False):
    echo = (MIGRATION_COMMAND+"\r\n").encode("ascii")
    require(data.startswith(echo),"Missing migration foreground command echo")
    if variant=="control":
        require(data[len(echo):].startswith(SUPERVISOR_MISSING),
                "Distribution did not reject the absent migration runner")
        return len(echo)+len(SUPERVISOR_MISSING), {"absent":True}, set()
    require(variant=="test", "Unknown migration image variant")
    spec=importlib.util.spec_from_file_location("foregroundMigration",Path(__file__).with_name("verify-migration.py"))
    verifier=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    try:
        consumed,result,pids=verifier.verify_foreground(data[len(echo):],shell,shell_cr3,prior_pids,apics,vbox=vbox)
    except verifier.VerificationError as error:
        raise VerificationError(f"Invalid foreground migration evidence: {error}") from error
    return len(echo)+consumed,result,pids


def timerCpuCount(aLog, aCpus, *, aMigrationStaged=False, aBasicSmp=False):
    if aBasicSmp:
        require(aMigrationStaged,"Basic SMP requires the current ordinary boot contract")
        return len(bootCpuRoster(aLog,aCpus,aBasicSmp=True))
    require(aCpus is None or type(aCpus) is int and aCpus in (1,2),
            "Invalid configured CPU count for runtime timing")
    if aMigrationStaged:
        return len(bootCpuRoster(aLog,aCpus))
    # Historical native-v1 captures measured one CPU. A command-line override
    # must not silently enlarge their budget. Native-v2 evidence includes the
    # complete migration prelude and must match the actual VM configuration.
    if b"AGENTOS MIGRATION" not in aLog:
        return 1
    require(aCpus is not None,"Native-v2 timing requires the configured CPU count")
    pSpec = importlib.util.spec_from_file_location(
        "sessionMigrationEvidence", Path(__file__).with_name("verify-migration.py"))
    pVerifier = importlib.util.module_from_spec(pSpec)
    pSpec.loader.exec_module(pVerifier)
    try:
        pMigration = pVerifier.verify(aLog.decode("ascii",errors="replace"),aCpus)
    except pVerifier.VerificationError as pError:
        raise VerificationError(f"Invalid migration evidence for runtime timing: {pError}") from pError
    return pMigration["cpus"]


def verify_idle(aBytes, aCpus=1, aClockMaintenanceMs=1000):
    require(aClockMaintenanceMs in (1000,10), "Unknown independently established clock maintenance budget")
    pMatches = list(IDLE.finditer(aBytes))
    require(len(pMatches)==1,"Expected exactly one runtime idle measurement")
    pMs,pTimers,pIdle = (int(pValue,16) for pValue in pMatches[0].groups())
    require(5000 <= pMs <= 15000,"Runtime idle did not cover the requested five-second sleep")
    require(1 <= pIdle <= pTimers and pTimers-pIdle <= 2,
            "Runtime idle counters do not describe blocked-queue timer interrupts")
    # Native-v2 counts aggregate all configured CPUs. Each blocked queue may
    # have its own one-second clock watchdog; retain the same per-CPU rate and
    # four global boundary IRQs. The former 10ms periodic policy still fails.
    # The independently established finite PIT fallback requires 10 ms
    # BSP maintenance; other CPUs retain the original sparse budget.
    # Ordinary callers, including VirtualBox, keep exactly the old bound.
    pBudget = ((pMs+aClockMaintenanceMs-1)//aClockMaintenanceMs) + ((pMs+999)//1000)*(aCpus-1)+4
    require(pTimers <= pBudget,
            "Runtime idle still has excessive periodic scheduler interrupts")
    return {"milliseconds":pMs,"timer_irqs":pTimers,"idle_timer_irqs":pIdle,
            "timer_cpu_count":aCpus}


def verify_optional_service_events(data, root, shell, shell_cr3, prior, present):
    # Every post-prefix EXIT/KILL must belong to an explicit service
    # invocation. The fixture reaches exit 42 only after genuine READY/ACK.
    if not present:
        require(not KERNEL_EVENT.search(data),"Absent optional service created or killed a process")
        return [],{"present":False,"started":[],"restarted":[],"early_terminated":[]}
    start=b"service start flaky\r\n"
    restart=b"service restart flaky\r\n"
    stop=b"service stop flaky\r\n"
    # Kernel records may interrupt an echoed command byte-for-byte. Find
    # boundaries in the exact clean transcript, then map them back into the
    # original capture without discarding any event or inventing a record.
    events=list(KERNEL_EVENT.finditer(data))
    clean=without_kernel_events(data)
    def raw_before(offset):
        raw=offset
        for event in events:
            if event.start()>=raw:
                break
            raw+=event.end()-event.start()
        return raw
    starts=[m.start() for m in re.finditer(re.escape(start),clean)]
    restarts=[m.start() for m in re.finditer(re.escape(restart),clean)]
    stops=[m.start() for m in re.finditer(re.escape(stop),clean)]
    require(len(starts)==2 and len(restarts)==1 and len(stops)==3 and
            starts[0]<stops[0]<starts[1]<stops[1]<restarts[0]<stops[2],
            "Missing explicit activation, stop, cap or rearm boundary")
    stopped=registry_text("stopped",0).encode()+b"agentos> "
    def after_stop(index):
        offset=clean.find(stopped,index+len(stop))
        require(offset>=0,"Missing confirmed STOP response")
        return offset+len(stopped)
    early_end,first_end,last_end=(after_stop(index) for index in stops)
    require(early_end<=starts[1] and first_end<=restarts[0] and last_end<=len(clean),
            "Invalid STOP response boundaries")
    early_begin=raw_before(starts[0]+len(start))
    first_begin=raw_before(starts[1]+len(start))
    restart_begin=raw_before(restarts[0]+len(restart))
    early_end=raw_before(early_end)
    first_stop=raw_before(stops[1])
    last_stop=raw_before(stops[2])
    early=data[early_begin:early_end]
    first=data[first_begin:first_stop]
    again=data[restart_begin:last_stop]
    early_exits=list(EXIT.finditer(early))
    early_kills=list(KILL.finditer(early))
    first_exits=list(EXIT.finditer(first))
    restart_exits=list(EXIT.finditer(again))
    require(1<=len(early_exits)+len(early_kills)<=3 and len(early_kills)<=1,
            "Early explicit START/STOP did not terminate a real child")
    require(len(first_exits)==len(restart_exits)==3 and not KILL.search(first) and not KILL.search(again),
            "START and RESTART must each produce three actual natural worker exits")
    require(not any(KERNEL_EVENT.search(data[a:b]) for a,b in (
        (0,early_begin),(early_end,first_begin),(first_stop,restart_begin),(last_stop,len(data)))),
        "Optional child activity before START, after STOP, or outside explicit invocation")
    seen=set(prior)|{root,shell}
    def evidence(matches):
        result=[]
        for match in matches:
            pid,cr3,status=(int(x,16) for x in match.groups())
            require(pid>shell and pid not in seen and cr3>0 and cr3%4096==0 and
                    cr3!=shell_cr3 and status==42,"Foreign, reused or malformed optional worker exit")
            seen.add(pid)
            result.append({"pid":pid,"cr3":cr3,"status":status})
        return result
    early_records=evidence(early_exits)
    for match in early_kills:
        pid,parent=int(match[1],16),int(match[2],16)
        require(pid>shell and pid not in seen and parent==root,"Foreign or reused optional STOP PID")
        seen.add(pid)
        early_records.append({"pid":pid,"status":137})
    first_records=evidence(first_exits)
    restart_records=evidence(restart_exits)
    return restart_exits,{
        "present":True,"early_terminated":early_records,
        "started":first_records,"restarted":restart_records}


def verify(aLog, aInput=None, aKeyboard=False, aCpus=None, *, aClockMaintenanceMs=1000,
           aRuntimeProcess=False, aSupervisorImage=None, aHistoricalBootMemory=False, aMigrationStaged=False,
           aFaultStaged=False, aOomLayout=None, aBasicSmp=False,aSmpSoak=False,aAdoptionContract=ADOPTION_HISTORICAL,aServiceCli=SERVICE_CLI_HISTORICAL,
           aManagedTest=None,aManagedAdoption=False,aManagedOomLayout=None,aStagedRuntimeFixtures=False,aSystemIdentity=False,aDirectPid1=False,aExternalFrames=False,aPassiveIdle=False,aTimedWake=False,aVBoxPreemption=False):
    require(not aPassiveIdle or aSmpSoak,"Passive idle requires its separate signed soak workload")
    require(not aTimedWake or aPassiveIdle,"Timed worker wake requires the explicit quiet-window contract")
    require(not aExternalFrames or aDirectPid1,"External frames require direct PID1")
    require(not aSystemIdentity or aInput is not None,"System identity evidence requires actual transmitted bytes")
    require(aManagedTest in (None,"control","test"),"Unknown managed test variant")
    require(not aManagedAdoption or aManagedTest=="test","Managed adoption requires explicit test session")
    require(aManagedOomLayout is None or (aManagedTest=="test" and aManagedAdoption),
            "Managed OOM requires the explicit adoption suite and linked pressure layout")
    if aManagedTest is not None:
        require(aInput is not None and aKeyboard and aCpus in (1,2) and
                aMigrationStaged and aFaultStaged and not aRuntimeProcess and
                aSupervisorImage is None and aOomLayout is None and
                not aHistoricalBootMemory and not aBasicSmp and not aSmpSoak and
                aServiceCli==managed_cli(aManagedTest),
                "Managed test requires its explicit separate signed session contract")
    else:
        require(aServiceCli!=SERVICE_CLI_MANAGED,"Managed CLI requires its signed image scenario")
    require(aAdoptionContract in (ADOPTION_HISTORICAL,ADOPTION_COVERAGE),"Unknown adoption contract")
    require(aServiceCli in SERVICE_CLI_CONTRACTS,"Unknown service CLI contract")
    if aServiceCli in OPTIONAL_CLI:
        require(aServiceCli==current_service_cli(aSupervisorImage),"Optional service CLI does not match signed image variant")
        require(aInput is not None,"Current optional service evidence requires actual transmitted bytes")
    require(not aSmpSoak or aBasicSmp,"SMP soak requires explicit 4/8 CPU session")
    if aBasicSmp:
        require(aCpus in (4,8) and aInput is not None and aKeyboard and aMigrationStaged and aFaultStaged and
                not aRuntimeProcess and aSupervisorImage is None and not aHistoricalBootMemory and aOomLayout is None,
                "Basic SMP requires the explicit ordinary full session without staged or historical workloads")
        require(aLog.endswith(b"[INFO] INTERACTIVE SHELL STOPPED\r\n"),
                "Basic SMP requires final structured shutdown completion")
    require(aOomLayout is None or (aFaultStaged and aSupervisorImage in ("control","test")),
            "OOM requires the explicit paired staged contract")
    if aOomLayout is None and aManagedOomLayout is None:
        require(OOM_MARKER not in aLog and PAGE_OOM not in aLog,"Unexpected runtime OOM evidence")
    require(not aFaultStaged or (aMigrationStaged and not aHistoricalBootMemory),
            "Mixed historical and staged syscall/fault contracts")
    require(not aStagedRuntimeFixtures or aRuntimeProcess,
            "Explicit staged runtime fixture contract requires runtime commands")
    require(aSupervisorImage is None or (aRuntimeProcess and aSupervisorImage in ("control","test")),
            "Supervisor image scenario requires the existing foreground regression")
    require(re.search(rb"AGENTOS PIPE (?!TEST )",aLog) is None,
            "Historical boot pipe transfer is not permitted in either signed image")
    pWorkloadMarkers=(b"AGENTOS SUPERVISOR",b"AGENTOS SERVICE ",b"AGENTOS TEST ",b"AGENTOS PIPE TEST ",ADOPTION_MARKER,IPC_MARKER)
    if aOomLayout is not None or aManagedOomLayout is not None:
        pWorkloadMarkers+=(PAGE_OOM,)
    if aMigrationStaged:
        require(not aHistoricalBootMemory,"Mixed historical and foreground migration contracts")
        pWorkloadMarkers+=(MIGRATION_MARKER,)
    if aHistoricalBootMemory:
        # Explicit historical receipt inspection only, after its independent
        # old boot-memory validators have run. Never selected by QEMU or the
        # current staged session verifier.
        require(not aRuntimeProcess and aSupervisorImage is None,"Mixed historical and staged evidence")
        historical_shell=SHELL_START.search(aLog)
        require(historical_shell is not None and not any(
            marker in aLog[historical_shell.start():] for marker in (b"AGENTOS COW ",b"AGENTOS DEMAND ")),
            "Historical memory evidence outside the boot interval")
    else:
        pWorkloadMarkers+=(b"AGENTOS COW ",b"AGENTOS DEMAND ")
        require(re.search(rb"AGENTOS IPC (?!TEST )",aLog) is None,
                "Historical boot IPC evidence is forbidden in current signed images")
    require(aLog.count(b"AGENTOS TEST RUNNER ")==
            (5+int(aFaultStaged))*int(aSupervisorImage=="test")+18*int(aManagedTest=="test"),
            "Unexpected runner invocation outside its authenticated interval")
    if aSupervisorImage!="test" and aManagedTest!="test":
        require(not any(marker in aLog for marker in pWorkloadMarkers
                        if not (aSmpSoak and (marker==b"AGENTOS TEST " or
                             (marker==ADOPTION_MARKER and aAdoptionContract==ADOPTION_COVERAGE)))),
                "Acceptance workload ran in the ordinary distribution")
    pTimerCpus = timerCpuCount(aLog,aCpus,aMigrationStaged=aMigrationStaged,aBasicSmp=aBasicSmp)
    pStopPattern=SESSION_STOP_EXTERNAL if aExternalFrames else SESSION_STOP
    pRoots,pChildren,pEnds = (list(pPattern.finditer(aLog)) for pPattern in
                              (ROOT_START,SHELL_START,pStopPattern))
    require(len(pRoots)==len(pChildren)==len(pEnds)==1 and aLog.count(b"AGENTOS MANAGER SESSION STOP")==1,
            "Expected one PID1 session, one shell and one orderly shutdown")
    pRoot,pShell = int(pRoots[0][1],16),int(pChildren[0][1],16)
    require(pRoot==1 and pShell>pRoot and int(pEnds[0][1],16)==pRoot and
            pRoots[0].end()<pChildren[0].start()<pEnds[0].start(),
            "Session identity or lifetime order mismatch")
    pDirectRootCr3=None
    if aDirectPid1:
        pCreated=list(ROOT_CREATED.finditer(aLog))
        require(aLog.count(b"AGENTOS USER START")==1 and len(pCreated)==1 and
                b"AGENTOS USER PARK" not in aLog and int(pCreated[0][1],16)==pRoot and
                pCreated[0].end()<=pRoots[0].start(),"Missing or mixed direct PID1 creation")
        pDirectRootCr3=int(pCreated[0][2],16)
        require(pDirectRootCr3>0 and pDirectRootCr3%4096==0,"Invalid created PID1 CR3")
    else:
        require(b"AGENTOS USER START" not in aLog,"Direct PID1 requires explicit replay contract")
    pCore = re.findall(rb"AGENTOS MANAGER START ROOT=0000000000000001 SERVICE=core  PID=("+
                       HEX+rb") ATTEMPT=00000001\r\n",aLog[pRoots[0].end():pChildren[0].start()])
    require(len(pCore)==1 and 1<int(pCore[0],16)<pShell,"Missing original ready core worker identity")
    pCorePid = int(pCore[0],16)
    pPhase = aLog[pChildren[0].end():pEnds[0].start()]
    pShellExits = [pMatch for pMatch in EXIT.finditer(pPhase) if int(pMatch[1],16)==pShell]
    require(len(pShellExits)==1 and int(pShellExits[0][3],16)==0 and
            int(pShellExits[0][2],16)>0 and int(pShellExits[0][2],16)%4096==0,
            "Managed shell did not exit normally from its address space")
    if aDirectPid1:
        require(pDirectRootCr3!=int(pShellExits[0][2],16),"PID1 and shell share a private address space")
    pInteractive = pPhase[:pShellExits[0].start()]
    require(pInteractive.startswith(READY),"Missing real initial shell prompt")
    pInteractive=pInteractive[len(READY):]
    pRuntimeRecords=[]
    pSupervisor=None
    pPipe=None
    pMemory={}
    pAdoption=None
    pIpc=None
    pFault=None
    pOom=None
    pMigration=None
    pSoak=None
    pPrefixPids=set()
    pManagedProof=None
    pManagedInput=b""
    pManagedRootCr3=None
    pVBoxProof=None
    pVBoxPids=set()
    if aVBoxPreemption:
        import vbox_stage3_preemption as vbox
        require(aRuntimeProcess and aSupervisorImage=="test" and aExternalFrames and aDirectPid1,
                "VirtualBox preemption requires a separate native workload session")
        try:
            consumed,pVBoxProof,pVBoxPids=vbox.verify_prefix(
                pInteractive,bootCpuRoster(aLog,aCpus),{pRoot,pCorePid,pShell},
                {pDirectRootCr3,int(pShellExits[0][2],16)})
        except ValueError as error:
            raise VerificationError(str(error)) from error
        require(aLog.count(vbox.PREFIX)==pInteractive[:consumed].count(vbox.PREFIX),
                "Scheduling evidence outside its authenticated foreground interval")
        pInteractive=pInteractive[consumed:]
    if aManagedTest is not None:
        if aDirectPid1:
            pManagedRootCr3=pDirectRootCr3
        else:
            pParks=re.findall(rb"(?m)^AGENTOS USER PARK PID=0000000000000001 CR3=("+
                              HEX+rb") STATUS=0000000000000000\r\n",
                              aLog[:pRoots[0].start()])
            require(len(pParks)==1,"Missing original PID1 CR3")
            pManagedRootCr3=int(pParks[0],16)
        pShellCr3=int(pShellExits[0][2],16)
        require(pManagedRootCr3>0 and pManagedRootCr3%4096==0 and
                pManagedRootCr3!=pShellCr3,"Invalid live PID1/shell CR3")
        pPrior={int(m[1],16) for m in re.finditer(
            rb"AGENTOS USER (?:EXIT|FAULT|PARK|KILL) PID=("+HEX+rb")",
            aLog[:pChildren[0].end()])}|{pRoot,pShell,pCorePid}
        pStart=pChildren[0].end()+len(READY)
        spec=importlib.util.spec_from_file_location("managed_test_evidence",
                 Path(__file__).with_name("verify-managed-test.py"))
        managed=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(managed)
        pManagedLog=b""
        try:
            if aManagedTest=="control":
                pConsumed,pManagedProof=managed.verify_absent(pInteractive)
                pManagedLog=pInteractive[:pConsumed]
                pInteractive=pInteractive[pConsumed:]
                pManagedInput=managed.absent_input()
            else:
                pConsumed,pManagedProof,pNewPids,pManagedInput=managed.verify_lifecycle(
                    pInteractive,pShell,pShellCr3,pPrior|pPrefixPids,
                    bootCpuRoster(aLog,aCpus),pManagedRootCr3,
                    suite="oom-v7" if aManagedOomLayout is not None else "adoption-v6" if aManagedAdoption else True,
                    oom_layout=aManagedOomLayout)
                pPrefixPids.update(pNewPids)
                pManagedLog=pInteractive[:pConsumed]
                pInteractive=pInteractive[pConsumed:]
        except managed.VerificationError as error:
            raise VerificationError(f"Invalid managed test evidence: {error}") from error
        require(aLog[pStart:pStart+len(pManagedLog)]==pManagedLog and
                all(aLog.count(marker)==pManagedLog.count(marker) for marker in pWorkloadMarkers),
                "Managed test evidence outside its exact authenticated interval")
        pManagedProof["interval_bytes"]=[pStart,pStart+len(pManagedLog)]
    if aSmpSoak:
        pPrior={int(m[1],16) for m in re.finditer(
            rb"AGENTOS USER (?:EXIT|FAULT|PARK|KILL) PID=("+HEX+rb")",
            aLog[:pChildren[0].end()])}
        pPrior.update({pRoot,pShell,pCorePid} | pVBoxPids)
        spec=importlib.util.spec_from_file_location("smp_soak",Path(__file__).with_name("verify-smp-soak.py"))
        verifier=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        try:
            pConsumed,pSoak,pNewPids=verifier.verify_prefix(
                pInteractive,pShell,int(pShellExits[0][2],16),pPrior,
                bootCpuRoster(aLog,aCpus,aBasicSmp=True),passive_idle=aPassiveIdle,timed_wake=aTimedWake)
        except verifier.VerificationError as e:
            raise VerificationError(f"Invalid sustained SMP evidence: {e}") from e
        pSoakLog=pInteractive[:pConsumed]
        pStart=pChildren[0].end()+len(READY)
        require(aLog[pStart:pStart+pConsumed]==pSoakLog,"SMP interval boundary differs from actual log")
        pSoak["interval_bytes"]=[pStart,pStart+pConsumed]
        pPrefixPids.update(pNewPids)
        pInteractive=pInteractive[pConsumed:]
        if aAdoptionContract==ADOPTION_COVERAGE:
            pConsumed,pAdoption,pNewPids=adoption_prefix(
                pInteractive,pRoot,pShell,int(pShellExits[0][2],16),
                pPrior | pPrefixPids,"test",set(bootCpuRoster(aLog,aCpus,aBasicSmp=True)),contract=aAdoptionContract)
            pSoakLog+=pInteractive[:pConsumed]
            pPrefixPids.update(pNewPids)
            pInteractive=pInteractive[pConsumed:]
        require(all(aLog.count(marker)==pSoakLog.count(marker) for marker in pWorkloadMarkers),
                "Acceptance evidence outside authenticated SMP interval")
    if aRuntimeProcess:
        # Account for every earlier actual PID, not just the current shell.
        pPrior={int(m[1],16) for m in re.finditer(
            rb"AGENTOS USER (?:EXIT|FAULT|PARK|KILL) PID=("+HEX+rb")",
            aLog[:pChildren[0].end()])}
        pPrior.update((pRoot,pShell,pCorePid))
        pConsumed,pRuntimeRecords=runtime_process_prefix(
            pInteractive,pShell,int(pShellExits[0][2],16),pPrior,
            absent=aStagedRuntimeFixtures and aSupervisorImage!="test")
        pInteractive=pInteractive[pConsumed:]
        pPrefixPids={r["pid"] for r in pRuntimeRecords if "pid" in r}
        if aSupervisorImage is not None:
            pApicList=bootCpuRoster(aLog,aCpus)
            pMigrationLog=b""
            if aMigrationStaged:
                pConsumed,pMigration,pNewPids=migration_prefix(
                    pInteractive,pShell,int(pShellExits[0][2],16),
                    pPrior | pPrefixPids,aSupervisorImage,bootCpuRoster(aLog,aCpus),vbox=aVBoxPreemption)
                pMigrationLog=pInteractive[:pConsumed]
                pPrefixPids.update(pNewPids)
                pInteractive=pInteractive[pConsumed:]
            pConsumed,pSupervisor,pNewPids=supervisor_prefix(
                pInteractive,pShell,int(pShellExits[0][2],16),
                pPrior | pPrefixPids,aSupervisorImage,set(pApicList))
            pSupervisorLog=pInteractive[:pConsumed]
            pPrefixPids.update(pNewPids)
            pInteractive=pInteractive[pConsumed:]
            pConsumed,pPipe,pNewPids=supervisor_prefix(
                pInteractive,pShell,int(pShellExits[0][2],16),
                pPrior | pPrefixPids,aSupervisorImage,set(pApicList),pipe=True)
            pWorkloadLog=pMigrationLog+pSupervisorLog+pInteractive[:pConsumed]
            pPrefixPids.update(pNewPids)
            pInteractive=pInteractive[pConsumed:]
            for kind in ("cow","demand"):
                pConsumed,pMemory[kind],pNewPids=supervisor_prefix(
                    pInteractive,pShell,int(pShellExits[0][2],16),
                    pPrior | pPrefixPids,aSupervisorImage,set(pApicList),memory=kind)
                pWorkloadLog+=pInteractive[:pConsumed]
                pPrefixPids.update(pNewPids)
                pInteractive=pInteractive[pConsumed:]
            pConsumed,pIpc,pNewPids=supervisor_prefix(
                pInteractive,pShell,int(pShellExits[0][2],16),
                pPrior | pPrefixPids,aSupervisorImage,set(pApicList),ipc=True)
            pWorkloadLog+=pInteractive[:pConsumed]
            pPrefixPids.update(pNewPids)
            pInteractive=pInteractive[pConsumed:]
            if aFaultStaged:
                pConsumed,pFault,pNewPids=supervisor_prefix(
                    pInteractive,pShell,int(pShellExits[0][2],16),
                    pPrior | pPrefixPids,aSupervisorImage,bootCpuRoster(aLog,aCpus),fault=True)
                pWorkloadLog+=pInteractive[:pConsumed]
                pPrefixPids.update(pNewPids)
                pInteractive=pInteractive[pConsumed:]
            if aOomLayout is not None:
                spec=importlib.util.spec_from_file_location("oom_evidence",Path(__file__).with_name("verify-oom-workload.py"))
                verifier=importlib.util.module_from_spec(spec)
                spec.loader.exec_module(verifier)
                try:
                    pConsumed,pOom,pNewPids=verifier.verify_prefix(
                        pInteractive,pShell,int(pShellExits[0][2],16),pPrior | pPrefixPids,
                        aSupervisorImage,bootCpuRoster(aLog,aCpus),aOomLayout)
                except verifier.VerificationError as e:
                    raise VerificationError(f"Invalid bounded demand OOM evidence: {e}") from e
                pWorkloadLog+=pInteractive[:pConsumed]
                pPrefixPids.update(pNewPids)
                pInteractive=pInteractive[pConsumed:]
            pConsumed,pAdoption,pNewPids=adoption_prefix(
                pInteractive,pRoot,pShell,int(pShellExits[0][2],16),
                pPrior | pPrefixPids,aSupervisorImage,set(pApicList),contract=aAdoptionContract)
            pWorkloadLog+=pInteractive[:pConsumed]
            pPrefixPids.update(pNewPids)
            pInteractive=pInteractive[pConsumed:]
            require(all(aLog.count(marker)==pWorkloadLog.count(marker) for marker in pWorkloadMarkers),
                    "Test evidence outside its authenticated foreground interval")
    pManagedReaps=sum(len(i["workloads"]["adopt"]["normal_collections"])
                      for i in pManagedProof["invocations"]) if aManagedAdoption else 0
    require(aLog.count(REAP_MARKER)==pManagedReaps+
            (len(pAdoption["normal_collections"])+1 if pAdoption and not pAdoption["absent"] else 0),
            "Missing, duplicated or out-of-scenario unmanaged collection")
    pClean = without_kernel_events(pInteractive)
    pExpected = b"".join(
        pStep["pattern"].encode("ascii") for pStep in steps(pShell,aKeyboard,aServiceCli=aServiceCli,aSystemIdentity=aSystemIdentity))
    require(re.fullmatch(pExpected,pClean) is not None,
            "Incorrect extended command echo/response/state sequence")
    pIdle = verify_idle(pClean,pTimerCpus,aClockMaintenanceMs)
    if aRuntimeProcess:
        require(aInput is not None,"Separate process regression requires actual transmitted bytes")
    if aInput is not None:
        pPrefix=(SMP_SOAK_INPUT if aSmpSoak else runtime_input() if aRuntimeProcess else b"")
        if aVBoxPreemption:
            pPrefix=vbox.INPUT+pPrefix
        if aSmpSoak and aAdoptionContract==ADOPTION_COVERAGE:
            pPrefix+=ADOPTION_INPUT+adoption_bytes(aCpus,aAdoptionContract)
        if aSupervisorImage is not None:
            if aMigrationStaged:
                pPrefix+=MIGRATION_INPUT
            pPrefix+=SUPERVISOR_INPUT+PIPE_INPUT+MEMORY_INPUT+IPC_INPUT
            if aFaultStaged:
                pPrefix+=FAULT_INPUT
            if aOomLayout is not None:
                pPrefix+=OOM_INPUT
            pPrefix+=ADOPTION_INPUT
            if aSupervisorImage=="test":
                pPrefix+=adoption_bytes(aCpus,aAdoptionContract)
        require(aInput==pManagedInput+pPrefix+transmitted_input(pShell,aKeyboard,aServiceCli=aServiceCli,aSystemIdentity=aSystemIdentity),"Captured transmitted UART bytes differ from scenario")
    if aServiceCli==SERVICE_CLI_MANAGED:
        require(not KERNEL_EVENT.search(pInteractive),"Unexpected process activity after managed completion")
        pExits=[]
    elif aServiceCli in OPTIONAL_CLI:
        pExits, pOptionalProof=verify_optional_service_events(pInteractive,pRoot,pShell,
                                                             int(pShellExits[0][2],16),pPrefixPids,
                                                             aServiceCli==SERVICE_CLI_STAGED)
    else:
        pRestart = pInteractive.find(b"service restart flaky\r\n")
        require(pRestart>=0,"No explicit service RESTART command")
        pAfterRestart = pInteractive[pRestart:]
        pExits = list(EXIT.finditer(pAfterRestart))
        require(len(pExits)==3,"Restart did not produce exactly three real worker exits")
        pSeen = set(pPrefixPids)
        for pMatch in EXIT.finditer(pInteractive):
            pPid,pCr3,pStatus = (int(pValue,16) for pValue in pMatch.groups())
            require(pPid>pShell and pPid not in pSeen and pCr3>0 and pCr3%4096==0 and pStatus==42,
                    "Foreign, duplicate or malformed restarted worker exit")
            pSeen.add(pPid)
        pKilled = set()
        for pMatch in KILL.finditer(pInteractive):
            pPid,pParent = int(pMatch[1],16),int(pMatch[2],16)
            require(pPid>pShell and pParent==pRoot and pPid not in pSeen and pPid not in pKilled,
                    "Service STOP killed a foreign or already-reaped process")
            pKilled.add(pPid)
        require(pKilled or len(pSeen)-len(pPrefixPids)>3,
                "Initial START/STOP has no actual worker termination evidence")
    pTail = pPhase[pShellExits[0].end():]
    pShutdown = (f"AGENTOS MANAGER SHUTD ROOT={pRoot:016x} COUNT=00000003\r\n"
                 f"AGENTOS USER KILL PID={pCorePid:016x} PARENT={pRoot:016x} STATUS=0000000000000089\r\n")
    if pAdoption and not pAdoption["absent"]:
        child=pAdoption["shutdown_pid"]
        pShutdown+=(f"AGENTOS USER KILL PID={child:016x} PARENT={pRoot:016x} STATUS=0000000000000089\r\n"
                    f"AGENTOS MANAGER REAP ROOT={pRoot:016x} PID={child:016x} STATUS=0000000000000089\r\n")
        pAdoption["shutdown_collection"]={"pid":child,"status":137}
    pShutdown=(pShutdown+f"AGENTOS MANAGER ENDED ROOT={pRoot:016x} COUNT=00000003\r\n").encode()
    require(pTail.startswith(pShutdown),"Remaining core was not stopped in ordered manager shutdown")
    pExit = EXIT.fullmatch(pTail[len(pShutdown):])
    require(pExit is not None and int(pExit[1],16)==pRoot and int(pExit[2],16)>0 and
            int(pExit[2],16)%4096==0 and int(pExit[3],16)==0,"PID1 did not exit cleanly")
    if aDirectPid1:
        require(int(pExit[2],16)==pDirectRootCr3,"PID1 did not exit from its created address space")
    if aManagedTest is not None:
        require(int(pExit[2],16)==pManagedRootCr3,
                "PID1 did not exit from its original address space")
    if aServiceCli in OPTIONAL_CLI:
        require(int(pExit[2],16) not in {record["cr3"] for group in ("early_terminated","started","restarted")
                    for record in pOptionalProof[group] if "cr3" in record},
                "Optional worker reused the live PID1 address space")
    if aSmpSoak:
        require(int(pExit[2],16) not in ({pSoak["root_cr3"]}|set(pSoak["worker_cr3"].values())),
                "SMP worker or foreground address space aliased the live PID1")
    if aSupervisorImage=="test":
        if aOomLayout is not None:
            require(int(pExit[2],16) not in {pOom[k] for k in ("root_cr3","pressure_cr3","survivor_cr3")},
                    "OOM client aliased the live PID1")
        if aFaultStaged:
            roots={pFault["runner_cr3"]}
            for interval in pFault["intervals"]+pFault["rejected"]:
                roots.update(interval[k] for k in ("parent_cr3","child_cr3") if k in interval)
                if "peer" in interval:
                    roots.add(interval["peer"]["cr3"])
            require(int(pExit[2],16) not in roots,
                    "Foreground syscall/fault address space aliased the live PID1")
        if aMigrationStaged:
            require(int(pExit[2],16) not in ({pMigration["cr3"]} | {x["cr3"] for x in pMigration["worker_exits"]}),
                    "Foreground migration aliased the live PID1 address space")
    if pAdoption and not pAdoption["absent"]:
        require(int(pExit[2],16) not in {x["cr3"] for x in pAdoption["natural_exits"]},
                "Adoption descendant aliased the living PID1 address space")
    if b"AGENTOS LAPIC " in aLog:
        spec=importlib.util.spec_from_file_location("localApic",Path(__file__).with_name("verify-local-apic.py"))
        verifier=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        try:
            verifier.verify(aLog,bootCpuRoster(aLog,aCpus,aBasicSmp=aBasicSmp),session=True,external_frames=aExternalFrames)
        except ValueError as error:
            raise VerificationError(str(error)) from error
    else:
        # Preserve exact historical transcript contracts (before APIC accounting).
        require(aLog[pEnds[0].end():] in (b"[INFO] INTERACTIVE SHELL STOPPED\r\n",b""),
                "Unexpected data after kernel session completion")
    result={"root_pid":pRoot,"shell_pid":pShell,"core_pid":pCorePid,
            "restarted_pids":sorted(int(pMatch[1],16) for pMatch in pExits),"idle":pIdle}
    if aVBoxPreemption:
        result["vbox_preemption"]=pVBoxProof
    if aDirectPid1:
        result["pid1_contract"]="pid1-direct-v3"
    if aSystemIdentity:
        result["system_identity_contract"]="os-release-v1"
    if aServiceCli!=SERVICE_CLI_HISTORICAL:
        result["service_cli_contract"]=aServiceCli
    if aServiceCli in OPTIONAL_CLI:
        result["optional_service"]=pOptionalProof
    if aManagedTest is not None:
        result["managed_test"]=pManagedProof
    if aSmpSoak:
        result["runtime_smp_soak"]=pSoak
        if aAdoptionContract==ADOPTION_COVERAGE:
            result["runtime_adoption"]=pAdoption
    if aRuntimeProcess:
        result["runtime_process_regression"]=pRuntimeRecords
    if aSupervisorImage is not None:
        result["runtime_supervisor"]=pSupervisor
        result["runtime_pipe"]=pPipe
        result["runtime_cow"]=pMemory["cow"]
        result["runtime_demand"]=pMemory["demand"]
        result["runtime_adoption"]=pAdoption
        result["runtime_ipc"]=pIpc
        if aOomLayout is not None:
            result["runtime_oom"]=pOom
        if aFaultStaged:
            result["runtime_fault"]=pFault
        if aMigrationStaged:
            result["runtime_migration"]=pMigration
    return result


def main():
    pParser = argparse.ArgumentParser(description=__doc__)
    pParser.add_argument("--log",type=Path)
    pParser.add_argument("--input",type=Path)
    pParser.add_argument("--keyboard",action="store_true")
    pParser.add_argument("--cpus",type=int,choices=(1,2))
    pParser.add_argument("--plan-pid",type=int)
    pParser.add_argument("--runtime-process-regression",action="store_true")
    pParser.add_argument("--direct-pid1",action="store_true",help="Explicit PID1 creation without historical park")
    pParser.add_argument("--system-identity",action="store_true",help="Explicit OS identity file contract (no historical /stage)")
    pParser.add_argument("--staged-runtime-fixtures",action="store_true",
                         help="Explicit current archive contract, runtime fixtures absent from ordinary image")
    pParser.add_argument("--supervisor-image",choices=("control","test"))
    pParser.add_argument("--managed-adoption",action="store_true",help="Explicit managed adoption transcript")
    pParser.add_argument("--managed-oom-pressure-elf",type=Path,
                         help="Explicit v7 replay with layout from the separately linked pressure ELF")
    pParser.add_argument("--managed-test",choices=("control","test"),
                         help="Replay the separate signed managed pipe service session")
    pParser.add_argument("--migration-staged",action="store_true",help="Use the explicit foreground migration contract")
    pParser.add_argument("--fault-staged",action="store_true",help="Require the separate syscall/fault locality workload")
    pParser.add_argument("--adoption-contract",choices=(ADOPTION_HISTORICAL,ADOPTION_COVERAGE),default=ADOPTION_HISTORICAL)
    pParser.add_argument("--service-cli",choices=SERVICE_CLI_CONTRACTS,default=SERVICE_CLI_HISTORICAL)
    pArgs = pParser.parse_args()
    if pArgs.plan_pid is not None:
        require(not pArgs.runtime_process_regression and pArgs.supervisor_image is None and
                pArgs.managed_test is None,"Separate process regression uses the QEMU test driver")
        require(pArgs.plan_pid>1,"Invalid shell PID for input plan")
        print(json.dumps({"steps":steps(pArgs.plan_pid,pArgs.keyboard,aServiceCli=pArgs.service_cli,aSystemIdentity=pArgs.system_identity),
                          "kernel_event_pattern":KERNEL_EVENT.pattern.decode(),
                          "worker_exit_pattern":EXIT.pattern.decode(),
                          "stop_pattern":SESSION_STOP.pattern.decode()}))
        return 0
    if pArgs.log is None:
        pParser.error("--log or --plan-pid is required")
    try:
        pManagedLayout=None
        if pArgs.managed_oom_pressure_elf is not None:
            spec=importlib.util.spec_from_file_location("oom_layout_evidence",
                       Path(__file__).with_name("verify-oom-workload.py"))
            oom=importlib.util.module_from_spec(spec)
            spec.loader.exec_module(oom)
            try:
                pManagedLayout=oom.verify_layout(pArgs.managed_oom_pressure_elf.read_bytes())
            except oom.VerificationError as error:
                raise VerificationError(f"Invalid managed pressure ELF: {error}") from error
        pResult = verify(pArgs.log.read_bytes(),pArgs.input.read_bytes() if pArgs.input else None,
                         pArgs.keyboard,pArgs.cpus,aRuntimeProcess=pArgs.runtime_process_regression,
                         aSupervisorImage=pArgs.supervisor_image,aMigrationStaged=pArgs.migration_staged,
                         aFaultStaged=pArgs.fault_staged,aAdoptionContract=pArgs.adoption_contract,
                         aServiceCli=pArgs.service_cli,aManagedTest=pArgs.managed_test,
                         aManagedAdoption=pArgs.managed_adoption or pManagedLayout is not None,
                         aManagedOomLayout=pManagedLayout,aStagedRuntimeFixtures=pArgs.staged_runtime_fixtures,
                         aSystemIdentity=pArgs.system_identity,aDirectPid1=pArgs.direct_pid1)
    except (OSError,VerificationError) as pError:
        print(f"Stage-3 interactive verification failed: {pError}",file=sys.stderr)
        return 1
    print("Stage-3 service control, runtime idle, TTY and cleanup verified: "+json.dumps(pResult,sort_keys=True))
    return 0


if __name__=="__main__":sys.exit(main())
