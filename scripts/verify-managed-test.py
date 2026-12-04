"""Strict host-side verification of managed pipe and bounded scope invocations.

Consumes actual COM1 bytes after an established authenticated shell prompt.
The caller must separately verify signed image identity, boot, exact sent
commands and frame-clean shutdown; this is not a complete session verifier.
No synthetic shell wait reply, rewritten workload or production test hook.
"""
import importlib.util
from pathlib import Path
import re


class VerificationError(ValueError):
    pass


def require(value, message):
    if not value:
        raise VerificationError(message)


def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HEX=rb"[0-9a-f]{16}"
SUMMARY_EXIT=re.compile(
    rb"(?m)^AGENTOS TEST SERVICE PIPE PID=("+HEX+rb") CHILD=("+HEX+
    rb") PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000"
    rb" DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
    rb"AGENTOS USER EXIT PID=("+HEX+rb") CR3=("+HEX+
    rb") STATUS=0000000000000000\r\n")
CLIENT_SUMMARY=re.compile(
    rb"(?m)^AGENTOS TEST SERVICE (PIPE|COW|DEMAND|IPC|FAULT|SUP|MIG|OOM|ADOPT) PID=("+HEX+rb") CHILD=("+HEX+
    rb") PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000"
    rb" DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n")
SUITE_EXIT=re.compile(
    rb"(?m)^AGENTOS TEST SERVICE MIG PID=("+HEX+rb") CHILD=("+HEX+
    rb") PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000"
    rb" DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
    rb"AGENTOS USER EXIT PID=("+HEX+rb") CR3=("+HEX+
    rb") STATUS=0000000000000000\r\n")
# Explicit v6/v7 native suites, preserving the old migration-only receipt.
# PID1 can publish a collection log after the runner has observed ESRCH.
REAP_LINE=rb"AGENTOS MANAGER REAP ROOT="+HEX+rb" PID="+HEX+rb" STATUS="+HEX+rb"\r\n"
ADOPT_SUITE_EXIT=re.compile(
    rb"(?m)^AGENTOS TEST SERVICE ADOPT PID=("+HEX+rb") CHILD=("+HEX+
    rb") PHASE=00 STATUS=0000000000000000 COLLECTED=1 REAP=0000000000000000"
    rb" DIRECT_EMPTY=1 CLEANUP=0000000000000000 RESULT=PASS\r\n"
    rb"((?:"+REAP_LINE+rb")*)"
    rb"AGENTOS USER EXIT PID=("+HEX+rb") CR3=("+HEX+
    rb") STATUS=0000000000000000\r\n")
TRAILING_REAPS=re.compile(rb"(?:"+REAP_LINE+rb")*")


def adoption_finished(data):
    # Driver waits only for existing records; never supplies adoption input.
    match=ADOPT_SUITE_EXIT.search(data)
    live=SCOPE_LIVE.search(data)
    if not match or not live:
        return False
    cpus=int(live[5],16)
    return cpus in (1,2) and len(re.findall(rb"(?m)^"+REAP_LINE,data))==3+(cpus+2 if cpus>1 else 0)


PROMPT=b"agentos> "
STATUS=b"service status test\r\n"
COMPLETE=b"test: completed (attempts=1, last-result=0)\r\n"+PROMPT
RUNNING=b"test: running (attempts=1, last-result=none)\r\n"+PROMPT
STOPPED=b"test: stopped (attempts=0, last-result=none)\r\n"+PROMPT
ABSENT=b"service: unavailable\r\n"+PROMPT
MAX_STATUS_QUERIES=64


def registry(state):
    return (b"core: running (attempts=1)\r\n"+state+
            b"shell: running (attempts=1)\r\n"+PROMPT)


SCOPE_LIVE=re.compile(
    rb"AGENTOS TEST SCOPE LIVE SERVICE=("+HEX+rb") CHILD=("+HEX+rb") GRANDCHILD=("+HEX+
    rb") APIC=("+HEX+rb") CPUS=("+HEX+rb") MS=("+HEX+rb") UNTIL=("+HEX+rb")\r\n")
SCOPE_REAP=re.compile(
    rb"AGENTOS TEST SCOPE REAP CHILD=("+HEX+rb") GRANDCHILD=("+HEX+
    rb") STATUS=0000000000000000 SECOND=fffffffffffffff6 DIRECT=fffffffffffffff6 MS=("+HEX+rb")\r\n")
SCOPE_EXIT=re.compile(rb"AGENTOS USER EXIT PID=("+HEX+rb") CR3=("+HEX+rb") STATUS=0000000000000000\r\n")
STOPPED_KILLED=b"test: stopped (attempts=0, last-result=137)\r\n"+PROMPT


def starting():
    return registry(b"test: starting (attempts=1)\r\n")


def stopped():
    return registry(b"test: stopped (attempts=0)\r\n")


def activate(data, initial, command):
    require(command in ("start","restart"),"Invalid managed activation")
    prefix=STATUS+initial+("service "+command+" test\r\n").encode()+starting()
    require(data.startswith(prefix),"Missing explicit activation from the expected service state")
    return len(prefix)


def scope_live(data,offset,prior,apics):
    match=SCOPE_LIVE.match(data,offset)
    require(match is not None,"Missing actual live fork/wait scope")
    service,child,grand,apic,cpus,ms,until=(int(x,16) for x in match.groups())
    require(service>max(set(prior)|{1}) and service<child<grand and
            apic in apics and cpus==len(apics) and 1000<=until-ms<=2500,
            "Foreign scope PID, CPU, or invalid bounded wait")
    return match.end(),{"service_pid":service,"child_pid":child,"grandchild_pid":grand,
                        "apic":apic,"sample_ms":ms,"until_ms":until}


def scope_natural(data,offset,prior,apics,live_roots):
    offset,proof=scope_live(data,offset,prior,apics)
    grand=SCOPE_EXIT.match(data,offset)
    require(grand is not None,"Missing actual grandchild exit")
    reap=SCOPE_REAP.match(data,grand.end())
    require(reap is not None,"Missing actual grandchild collection")
    child=SCOPE_EXIT.match(data,reap.end())
    require(child is not None,"Missing actual direct child exit")
    grand_pid,grand_cr3=(int(x,16) for x in grand.groups())
    child_pid,child_cr3=(int(x,16) for x in child.groups())
    reaper,collected,ms=(int(x,16) for x in reap.groups())
    require(grand_pid==proof["grandchild_pid"]==collected and
            child_pid==proof["child_pid"]==reaper and
            proof["until_ms"]<=ms<=proof["until_ms"]+5000 and
            grand_cr3!=child_cr3 and all(x>0 and x%4096==0 and x not in live_roots
                                         for x in (grand_cr3,child_cr3)),
            "Foreign child, early completion or alias of live address space")
    proof.update(child_cr3=child_cr3,grandchild_cr3=grand_cr3,collected_ms=ms)
    return child.end(),proof


def cancellation_reply(data,service,action):
    """Consume real KILL request and authenticated command response.
    The kernel logs the leader request, not each detached descendant.
    No synthetic KILLs or other rewritten guest evidence."""
    require(action in ("stop","restart"),"Invalid scope cancellation command")
    echo=("service "+action+" test\r\n").encode()
    reply=stopped() if action=="stop" else starting()
    kill=(f"AGENTOS USER KILL PID={service:016x} PARENT=0000000000000001"
          " STATUS=0000000000000089\r\n").encode()
    length=len(echo)+len(kill)+len(reply)
    view=data[:length]
    at=view.find(kill)
    require(len(view)==length and at>=len(echo) and
            view[:at]+view[at+len(kill):]==echo+reply,
            "Missing or foreign actual cancellation and manager reply")
    return length


def verify_cancel(data,prior,apics,initial,action):
    offset=activate(data,initial,"start")
    offset,proof=scope_live(data,offset,prior,apics)
    require(data.startswith(STATUS+RUNNING,offset),
            "Cancellation did not target a running invocation")
    offset+=len(STATUS+RUNNING)
    offset+=cancellation_reply(data[offset:],proof["service_pid"],action)
    proof.update(action=action,leader_kill_requested=True,
                 manager_state="stopped" if action=="stop" else "starting")
    return offset,proof,{proof[k] for k in ("service_pid","child_pid","grandchild_pid")}


def cancel_input(action):
    require(action in ("stop","restart"),"Invalid cancellation input")
    return (b"service status test\rservice start test\rservice status test\r"+
            ("service "+action+" test\r").encode())


def absent_steps():
    listing=registry(b"optional: unavailable (attempts=0)\r\n")
    return [(b"services\r",listing),
            *((cmd+b"\r",ABSENT) for cmd in
              (b"service status test",b"service start test",b"service stop test",
               b"service restart test",b"service status test")),
            (b"services\r",listing)]


def absent_input():
    return b"".join(cmd for cmd,_ in absent_steps())


def natural_input(command, queries):
    require(command in ("start","restart") and 1<=queries<=MAX_STATUS_QUERIES,
            "Invalid managed invocation input plan")
    return (b"service status test\r"+("service "+command+" test\r").encode("ascii")+
            b"service status test\r"*queries)


def verify_absent(data):
    """Consume the ordinary-image control commands, without hiding events."""
    expected=b"".join(cmd+b"\n"+reply for cmd,reply in absent_steps())
    require(data.startswith(expected),"Ordinary image did not reject the absent managed test")
    return len(expected),{"present":False}


def verify_natural(data, shell, shell_cr3, prior_pids, apics, *,
                   command="start", initially_completed=False, manager_cr3=None,
                   scope=False, already_started=False,suite=False,oom_layout=None):
    """Consume a successful invocation through the actual manager result.

    The raw prefix starts with the explicit STATUS/START (or RESTART after
    completion) commands. READY is not inferred from the START reply:
    test-service checks the real authenticated READY/ACK before spawning
    the runner, and PID1 only reaches COMPLETED after its actual collection.
    This strict contiguous workload contract does not cover interrupted
    invocations or arbitrary interleaving with other shell input.
    """
    require(command in ("start","restart") and
            (command=="start" or initially_completed),
            "Invalid natural invocation command")
    require(shell>1 and shell_cr3>0 and shell_cr3%4096==0,
            "Invalid authenticated shell identity")
    require(manager_cr3 is None or (manager_cr3>0 and manager_cr3%4096==0 and
            manager_cr3!=shell_cr3),"Invalid live PID1 address space")
    live_roots=(shell_cr3,) if manager_cr3 is None else (shell_cr3,manager_cr3)
    seen=set(prior_pids)|{1,shell}
    require(not already_started or (scope and command=="restart" and initially_completed),
            "Unverified already-started invocation")
    offset=0 if already_started else activate(data,COMPLETE if initially_completed else STOPPED,command)
    scope_proof=None
    if scope:
        offset,scope_proof=scope_natural(data,offset,seen,set(apics),live_roots)
        seen.update(scope_proof[k] for k in ("child_pid","grandchild_pid"))
    # Derive the live service identity from the independently logged actual
    # exit, then verify that the raw runner evidence belongs to that parent.
    # The summary and exit must immediately follow the consumed workload.
    require(suite in (False,True,"adoption-v6","oom-v7"),"Unknown native suite contract")
    pressure=suite=="oom-v7"
    require((oom_layout is not None)==pressure and (not pressure or (scope and manager_cr3 is not None)),
            "Managed OOM requires the actual linked layout and live service/PID1 context")
    adoption=suite in ("adoption-v6","oom-v7")
    summaries=list((ADOPT_SUITE_EXIT if adoption else SUITE_EXIT if suite else SUMMARY_EXIT).finditer(data,offset))
    # Only the first invocation can belong to this prefix. Its exact
    # placement and identity are checked below; a later invocation remains
    # unconsumed for the outer session verifier.
    require(summaries,"Missing successful managed-service summary and actual exit")
    summary=summaries[0]
    if adoption:
        service,child,exited,service_cr3=(int(summary[i],16) for i in (1,2,4,5))
    else:
        service,child,exited,service_cr3=(int(v,16) for v in summary.groups())
    if scope_proof is not None:
        require(service==scope_proof["service_pid"] and child>max(seen) and
                service_cr3 not in (scope_proof["child_cr3"],scope_proof["grandchild_cr3"]),
                "Pipe runner does not follow the actual completed native scope probe")
    else:
        require(service>max(seen),"Foreign/reused service PID")
    require(exited==service and child>service and
            service_cr3>0 and service_cr3%4096==0 and service_cr3 not in live_roots,
            "Foreign/reused service PID or invalid service address space")
    seen.add(service)
    locality=load("verify-supervisor-locality.py")
    pipe=load("verify-pipe-transfer.py")
    supervisor=load("verify-supervisor.py")
    workloads={}
    pids=set()
    if suite:
        memory=load("verify-memory-workload.py")
        ipc=load("verify-ipc-workload.py")
        fault=load("verify-fault-workload.py")
        migration=load("verify-migration.py")
        kinds=("pipe","cow","demand","ipc","fault","sup","mig")
        if pressure:
            kinds+=("oom",)
        for kind in kinds:
            item=CLIENT_SUMMARY.search(data,offset)
            require(item is not None and item.start()<=summary.start() and
                    item[1].decode("ascii").lower()==kind and int(item[2],16)==service,
                    "Missing, reordered or foreign native client result: "+kind)
            runner=int(item[3],16)
            require(runner>max(seen|pids),"Reused managed client runner PID")
            if kind=="mig":
                try:
                    consumed,proof,new=migration.verify_foreground(
                        data[offset:item.start()],service,service_cr3,seen|pids,set(apics),
                        managed=True,additional_live_cr3=live_roots)
                except migration.VerificationError as error:
                    raise VerificationError(f"Invalid managed migration evidence: {error}") from error
            elif kind=="oom":
                oom=load("verify-oom-workload.py")
                try:
                    consumed,proof,new=oom.verify_prefix(
                        data[offset:item.start()],service,service_cr3,seen|pids,"test",
                        set(apics),oom_layout,managed=True,additional_live_cr3=live_roots)
                except oom.VerificationError as error:
                    raise VerificationError(f"Invalid managed OOM evidence: {error}") from error
                proof.update({"contract":"bounded-demand-oom-v1",
                              "runner_pid":proof["root_pid"],"service_pid":proof["parent_pid"]})
            else:
                consumed,proof,new=locality.verify(
                    data[offset:item.start()],service,service_cr3,seen|pids,set(apics),
                    supervisor,require,pipe=pipe if kind=="pipe" else None,
                    memory=memory if kind in ("cow","demand") else None,
                    memory_kind=kind if kind in ("cow","demand") else None,
                    ipc=ipc if kind=="ipc" else None,
                    fault=fault if kind=="fault" else None,
                    managed_pipe=kind=="pipe",managed_memory=kind in ("cow","demand"),
                    managed_ipc=kind=="ipc",managed_fault=kind=="fault",
                    managed_supervisor=kind=="sup",
                    additional_live_cr3=live_roots)
            require(offset+consumed==item.start() and proof["runner_pid"]==runner and
                    proof["service_pid"]==service and runner in new,
                    "Missing actual native client exit and collection: "+kind)
            pids.update(new)
            workloads[kind]=proof
            offset=item.end()
        last=CLIENT_SUMMARY.match(data,summary.start())
        if adoption:
            require(last is not None and last[1]==b"ADOPT" and int(last[3],16)==child,
                    "Final service exit does not belong to adoption result")
            tail=TRAILING_REAPS.match(data,summary.end())
            verifier=load("verify-adoption.py")
            proof,new=verifier.verify_managed(data[offset:summary.start()],service,service_cr3,
                    seen|pids,set(apics),require,additional_live_cr3=live_roots,
                    late_reaps=summary[3]+tail[0])
            require(proof["runner_pid"]==child and child in new,
                    "Foreign or incomplete managed adoption runner")
            workloads["adopt"]=proof
            pids.update(new)
        else:
            require(last is not None and child==workloads["mig"]["runner_pid"] and offset==last.end(),
                    "Final service exit does not belong to final migration result")
        workload=workloads["pipe"]
    else:
        consumed,workload,pids=locality.verify(
            data[offset:summary.start()],service,service_cr3,seen,set(apics),
            supervisor,require,pipe=pipe,managed_pipe=True,
            additional_live_cr3=live_roots)
        require(offset+consumed==summary.start() and workload["runner_pid"]==child and
                workload["service_pid"]==service and child in pids,
                "Missing actual runner collection or foreign managed summary")
    offset=tail.end() if adoption else summary.end()
    # A published leader EXIT need not mean PID1 has collected its scope.
    # Only an actual authenticated registry result establishes COMPLETED.
    for query in range(1,MAX_STATUS_QUERIES+1):
        require(data.startswith(STATUS,offset),"Missing post-exit manager status query")
        offset+=len(STATUS)
        if data.startswith(COMPLETE,offset):
            offset+=len(COMPLETE)
            proof={"present":True,"service_pid":service,
                "service_cr3":service_cr3,"runner_pid":workload["runner_pid"],
                "service_status":0,"manager_state":"completed",
                "status_queries":query,"workload":workload}
            if suite:
                proof["workloads"]=workloads
            members={service}
            if scope_proof is not None:
                proof["scope"]=scope_proof
                members.update(scope_proof[k] for k in ("child_pid","grandchild_pid"))
            return offset,proof,pids|members
        require(data.startswith(RUNNING,offset),
                "Manager did not report the actual successful collection")
        offset+=len(RUNNING)
    raise VerificationError("Managed service completion was not observed within query budget")


def verify_lifecycle(data,shell,shell_cr3,prior,apics,manager_cr3,*,suite=False,oom_layout=None):
    """Current signed service contract: two natural runs, STOP while live,
    START from the collected 137 result, RESTART while live, then a third
    full natural run with distinct PIDs. Consume exactly the raw prefix."""
    offset=0
    seen=set(prior)|{1,shell}
    members=set()
    sent=b""
    proof={"present":True,"invocations":[],"cancellations":[]}
    for command in ("start","restart"):
        n,item,pids=verify_natural(data[offset:],shell,shell_cr3,seen|members,apics,
            command=command,initially_completed=command=="restart",manager_cr3=manager_cr3,scope=True,suite=suite,
            oom_layout=oom_layout)
        offset+=n
        members.update(pids)
        proof["invocations"].append(item)
        sent+=natural_input(command,item["status_queries"])
    for action,initial in (("stop",COMPLETE),("restart",STOPPED_KILLED)):
        n,item,pids=verify_cancel(data[offset:],seen|members,set(apics),initial,action)
        offset+=n
        members.update(pids)
        proof["cancellations"].append(item)
        sent+=cancel_input(action)
    n,item,pids=verify_natural(data[offset:],shell,shell_cr3,seen|members,apics,
        command="restart",initially_completed=True,manager_cr3=manager_cr3,
        scope=True,already_started=True,suite=suite,oom_layout=oom_layout)
    offset+=n
    members.update(pids)
    proof["invocations"].append(item)
    sent+=b"service status test\r"*item["status_queries"]
    return offset,proof,members,sent
