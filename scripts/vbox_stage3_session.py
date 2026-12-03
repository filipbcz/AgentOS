"""Drive and replay a separate native stage-3 session in VirtualBox."""
import argparse
import importlib.util
import json
from pathlib import Path
import re

from vbox_stage3_preemption import INPUT


def load_session():
    spec = importlib.util.spec_from_file_location("stage3_session", Path(__file__).with_name("verify-stage3-session.py"))
    session = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(session)
    return session


def commands(session, pid, cpus, keyboard, staged):
    steps = []
    def add(command, reply, seconds=30):
        steps.append(dict(command=command, pattern=reply, transport="serial",
                          wait_exits=0, screenshot=False, seconds=seconds))
    if staged:
        add(INPUT[:-1].decode(), r"exit status 0\r\nagentos> ", 90)
        for command, status in session.RUNTIME_PROGRAMS:
            add(command, rf"exit status {status}\r\nagentos> ")
        for command in (session.MIGRATION_COMMAND, session.SUPERVISOR_COMMAND,
                        session.PIPE_COMMAND, *session.MEMORY_COMMANDS,
                        session.IPC_COMMAND, session.FAULT_COMMAND):
            add(command, r"exit status 0\r\nagentos> ", 90)
        add(session.ADOPTION_COMMAND, r"AGENTOS ADOPTION TEST WAIT STEP=0000000000000001 PID=([0-9a-f]{16})\r\n",
            30)
        for command, stage in (("A",2),("B",3),("C",4)) + ((("D",5),) if cpus == 2 else ()):
            if stage == 4 and cpus == 1 or stage == 5:
                add(command, r"exit status 0\r\nagentos> ", 45)
            else:
                add(command, rf"AGENTOS ADOPTION TEST WAIT STEP={stage:016x} PID=([0-9a-f]{{16}})\r\n",45)
        for step in steps:
            if "AGENTOS ADOPTION TEST WAIT STEP" in step["pattern"]:
                step["adoption_gate"] = True
    steps += session.steps(pid, keyboard, aServiceCli=session.current_service_cli("test" if staged else None),
                           aSystemIdentity=True)
    return dict(steps=steps, kernel_event_pattern=session.KERNEL_EVENT.pattern.decode(),
                worker_exit_pattern=session.EXIT.pattern.decode(),
                stop_pattern=session.SESSION_STOP_EXTERNAL.pattern.decode())


def replay(log, tx, cpus, keyboard, staged):
    session = load_session()
    return session.verify(log,tx,keyboard,cpus,aRuntimeProcess=staged,
                          aSupervisorImage="test" if staged else None,aMigrationStaged=True,aFaultStaged=True,
                          aAdoptionContract=session.ADOPTION_COVERAGE,
                          aServiceCli=session.current_service_cli("test" if staged else None),
                          aSystemIdentity=True,aDirectPid1=True,aExternalFrames=True,aVBoxPreemption=staged)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpus", required=True, choices=(1,2), type=int)
    parser.add_argument("--keyboard", action="store_true")
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--plan-pid", type=int)
    parser.add_argument("--directory", type=Path)
    args = parser.parse_args()
    if args.plan_pid:
        result = commands(load_session(),args.plan_pid,args.cpus,args.keyboard,args.staged)
    elif args.directory:
        result = replay((args.directory / "serial-com1.log").read_bytes(),
                        (args.directory / "com1-input.bin").read_bytes(),
                        args.cpus,args.keyboard,args.staged)
    else:
        parser.error("--plan-pid or --directory is required")
    print(json.dumps(result,sort_keys=True))
