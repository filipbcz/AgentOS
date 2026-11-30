"""Strict host-side verification of the first managed pipe service invocation.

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
                   command="start", initially_completed=False, manager_cr3=None):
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
    expected=(STATUS+(COMPLETE if initially_completed else STOPPED)+
              ("service "+command+" test\r\n").encode("ascii")+
              registry(b"test: starting (attempts=1)\r\n"))
    require(data.startswith(expected),"Missing explicit activation from the expected service state")
    offset=len(expected)
    # Derive the live service identity from the independently logged actual
    # exit, then verify that the raw runner evidence belongs to that parent.
    # The summary and exit must immediately follow the consumed workload.
    summaries=list(SUMMARY_EXIT.finditer(data,offset))
    # Only the first invocation can belong to this prefix. Its exact
    # placement and identity are checked below; a later invocation remains
    # unconsumed for the outer session verifier.
    require(summaries,"Missing successful managed-service summary and actual exit")
    summary=summaries[0]
    service,child,exited,service_cr3=(int(v,16) for v in summary.groups())
    require(service>max(seen) and exited==service and child>service and
            service_cr3>0 and service_cr3%4096==0 and service_cr3 not in live_roots,
            "Foreign/reused service PID or invalid service address space")
    seen.add(service)
    locality=load("verify-supervisor-locality.py")
    pipe=load("verify-pipe-transfer.py")
    supervisor=load("verify-supervisor.py")
    consumed,workload,pids=locality.verify(
        data[offset:summary.start()],service,service_cr3,seen,set(apics),
        supervisor,require,pipe=pipe,managed_pipe=True,
        additional_live_cr3=live_roots)
    require(offset+consumed==summary.start() and workload["runner_pid"]==child and
            workload["service_pid"]==service and child in pids,
            "Missing actual runner collection or foreign managed summary")
    offset=summary.end()
    # A published leader EXIT need not mean PID1 has collected its scope.
    # Only an actual authenticated registry result establishes COMPLETED.
    for query in range(1,MAX_STATUS_QUERIES+1):
        require(data.startswith(STATUS,offset),"Missing post-exit manager status query")
        offset+=len(STATUS)
        if data.startswith(COMPLETE,offset):
            offset+=len(COMPLETE)
            return offset,{"present":True,"service_pid":service,
                "service_cr3":service_cr3,"runner_pid":child,
                "service_status":0,"manager_state":"completed",
                "status_queries":query,"workload":workload},pids|{service}
        require(data.startswith(RUNNING,offset),
                "Manager did not report the actual successful collection")
        offset+=len(RUNNING)
    raise VerificationError("Managed service completion was not observed within query budget")
