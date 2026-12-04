"""Synthetic rejection tests; fixtures are never recorded as guest evidence."""
import ast
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
pSpec = importlib.util.spec_from_file_location("stage3Session", ROOT / "scripts/verify-stage3-session.py")
v = importlib.util.module_from_spec(pSpec)
pSpec.loader.exec_module(v)

HELP = ("help       List commands\r\npid        Show process ID\r\n"
        "echo TEXT  Print text\r\ncat PATH   Read an initramfs file\r\n"
        "run PATH   Run a native program\r\n"
        "services   Show service registry\r\n"
        "service start|stop|restart core|flaky\r\n"
        "idle       Measure timer wakeups over 5 seconds\r\n"
        "exit       Close the shell\r\n")

NAMED_HELP = HELP.replace("service start|stop|restart core|flaky\r\n",
                          "service start|stop|restart|status NAME\r\n", 1)


def registry(aState, aCount):
    return ("core: running (attempts=1)\r\n" +
            f"flaky: {aState} (attempts={aCount})\r\n" +
            "shell: running (attempts=1)\r\n")


def worker_exit(aPid):
    return f"AGENTOS USER EXIT PID={aPid:016x} CR3=0000000000200000 STATUS=000000000000002a\r\n"


def transcript(aKeyboard=False):
    pCommands = [
        ("help", HELP), ("pid", "9\r\n"),
        ("echo shell-ox\b \bk", "shell-ok\r\n"),
        ("cat /stage", "AgentOS stage 1\r\n"),
        ("cat /missing", "cat: open failed (-2)\r\n"),
        ("run /missing","run: spawn failed (-2)\r\n"),
        ("no-such-command", "error: unknown command or arguments; use help\r\n"),
        ("services", registry("failed", 3)),
        ("service start flaky", registry("starting", 1)),
        ("service stop flaky", "AGENTOS USER KILL PID=000000000000000a PARENT=0000000000000001 STATUS=0000000000000089\r\n" + registry("stopped", 0)),
        ("idle", "AGENTOS RUNTIME IDLE MS=0000000000001388 TIMERS=0000000000000005 IDLE=0000000000000005\r\n"),
        ("services", registry("stopped", 0)),
        ("service restart flaky", registry("starting", 1)),
        ("services", registry("failed", 3)),
        ("service stop flaky", registry("stopped", 0)),
        ("services", registry("stopped", 0)),
    ]
    if aKeyboard:
        pCommands.append(("echo ps2-ox\b \bk", "ps2-ok\r\n"))
    pText = ("AGENTOS MANAGER SESSION START PID=0000000000000001\r\n"
             "AGENTOS MANAGER START ROOT=0000000000000001 SERVICE=core  PID=0000000000000002 ATTEMPT=00000001\r\n"
             "AGENTOS SHELL START PID=0000000000000009\r\n"
             "AGENTOS SHELL READY\r\nagentos> ")
    for pCommand, pReply in pCommands:
        pText += pCommand + "\r\n" + pReply + "agentos> "
        if pCommand == "service restart flaky":
            pText += "".join(worker_exit(pPid) for pPid in (11, 12, 13))
    pText += ("exit\r\nAGENTOS SHELL EXIT\r\n"
              "AGENTOS USER EXIT PID=0000000000000009 CR3=0000000000300000 STATUS=0000000000000000\r\n"
              "AGENTOS MANAGER SHUTD ROOT=0000000000000001 COUNT=00000003\r\n"
              "AGENTOS USER KILL PID=0000000000000002 PARENT=0000000000000001 STATUS=0000000000000089\r\n"
              "AGENTOS MANAGER ENDED ROOT=0000000000000001 COUNT=00000003\r\n"
              "AGENTOS USER EXIT PID=0000000000000001 CR3=0000000000400000 STATUS=0000000000000000\r\n"
              "AGENTOS MANAGER SESSION STOP PID=0000000000000001 STATUS=0000000000000000 FRAMES=OK\r\n"
              "[INFO] INTERACTIVE SHELL STOPPED\r\n")
    return pText.encode("ascii")


def migrationTranscript(aCpus=2, aKeyboard=False, aTimers=11):
    pSpec = importlib.util.spec_from_file_location(
        "sessionMigrationFixture", ROOT / "scripts/test-verify-migration.py")
    pFixture = importlib.util.module_from_spec(pSpec)
    pSpec.loader.exec_module(pFixture)
    pBoot = pFixture.scenario(aCpus).encode("ascii")
    pBoot = pBoot[:pBoot.index(b"AGENTOS SHELL START")]
    pSession = transcript(aKeyboard)
    pSession = pSession[pSession.index(b"AGENTOS SHELL START"):]
    for pOld,pNew in ((2,101),(9,105),(10,106),(11,107),(12,108),(13,109)):
        pSession = pSession.replace(f"PID={pOld:016x}".encode(),f"PID={pNew:016x}".encode())
    pSession = pSession.replace(b"pid\r\n9\r\n",b"pid\r\n105\r\n")
    for pField in (b"TIMERS",b"IDLE"):
        pSession = re.sub(pField+rb"=[0-9a-f]{16}",pField+f"={aTimers:016x}".encode(),pSession)
    return pBoot+pSession


class SessionTests(unittest.TestCase):
    def rejected(self, aLog, aInput=None, aKeyboard=False, aCpus=None):
        with self.assertRaises(v.VerificationError):
            v.verify(aLog, aInput, aKeyboard, aCpus)

    def test_full_serial_and_ps2_sessions(self):
        for pKeyboard in (False, True):
            pResult = v.verify(transcript(pKeyboard), v.transmitted_input(9, pKeyboard), pKeyboard)
            self.assertEqual(pResult["restarted_pids"], [11, 12, 13])
            self.assertEqual(pResult["idle"]["timer_irqs"], 5)

    def test_signed_system_identity_session_is_explicit(self):
        for keyboard in (False, True):
            old=transcript(keyboard)
            old_input=v.transmitted_input(9,keyboard)
            current=old.replace(b"cat /stage\r\nAgentOS stage 1\r\n",
                                b"cat /etc/os-release\r\nNAME=AgentOS\r\nID=agentos\r\n",1)
            sent=old_input.replace(b"cat /stage\r",b"cat /etc/os-release\r",1)
            self.assertEqual(v.transmitted_input(9,keyboard,aSystemIdentity=True),sent)
            result=v.verify(current,sent,keyboard,aSystemIdentity=True)
            self.assertEqual(result["system_identity_contract"],"os-release-v1")
            self.assertNotIn("system_identity_contract",v.verify(old,old_input,keyboard))
            for bad,bad_input in ((old,old_input),(current,old_input),(current,None),
                                  (current.replace(b"ID=agentos",b"ID=wrong"),sent),
                                  (current.replace(b"NAME=AgentOS\r\n",b""),sent),
                                  (current.replace(b"cat /etc/os-release",b"cat /stage",1),sent)):
                with self.assertRaises(v.VerificationError):
                    v.verify(bad,bad_input,keyboard,aSystemIdentity=True)
            with self.assertRaises(v.VerificationError):
                v.verify(current,sent,keyboard)

    def test_direct_pid1_session_requires_original_private_address_space(self):
        for keyboard in (False,True):
            old=transcript(keyboard)
            sent=v.transmitted_input(9,keyboard)
            created=b"AGENTOS USER START PID=0000000000000001 CR3=0000000000400000\r\n"
            current=created+old
            result=v.verify(current,sent,keyboard,aDirectPid1=True)
            self.assertEqual(result["pid1_contract"],"pid1-direct-v3")
            for bad in (old,created*2+old,old+created,
                        current.replace(created,created.replace(b"00400000",b"00300000")),
                        current.replace(created,created.replace(b"PID=0000000000000001",b"PID=0000000000000002")),
                        created+b"AGENTOS USER PARK PID=0000000000000001 CR3=0000000000400000 STATUS=0000000000000000\r\n"+old):
                with self.assertRaises(v.VerificationError):
                    v.verify(bad,sent,keyboard,aDirectPid1=True)
            with self.assertRaises(v.VerificationError):
                v.verify(current,sent,keyboard)

    def test_external_frames_lifecycle_does_not_accept_historical_marker(self):
        for keyboard in (False,True):
            created=b"AGENTOS USER START PID=0000000000000001 CR3=0000000000400000\r\n"
            old=created+transcript(keyboard)
            current=old.replace(b" FRAMES=OK",b"")
            sent=v.transmitted_input(9,keyboard)
            self.assertEqual(v.verify(current,sent,keyboard,aDirectPid1=True,aExternalFrames=True)["root_pid"],1)
            for bad in (old,current.replace(b"STATUS=0000000000000000\r\n[INFO] INTERACTIVE",b"STATUS=0000000000000001\r\n[INFO] INTERACTIVE")):
                with self.assertRaises(v.VerificationError):
                    v.verify(bad,sent,keyboard,aDirectPid1=True,aExternalFrames=True)
            with self.assertRaises(v.VerificationError):
                v.verify(current,sent,keyboard,aDirectPid1=True)
            with self.assertRaises(v.VerificationError):
                v.verify(current,sent,keyboard,aExternalFrames=True)

    def test_named_cli_contract_is_explicit_and_checks_results(self):
        old=transcript()
        new=old.replace(b"service start|stop|restart core|flaky\r\n",
                        b"service start|stop|restart|status NAME\r\n",1)
        new=new.replace(b"service start flaky\r\n",
            b"service status flaky\r\nflaky: failed (attempts=3, last-result=42)\r\nagentos> "
            b"service status shell\r\nshell: running (attempts=1, last-result=none)\r\nagentos> "
            b"service start unavailable-name\r\nservice: unavailable\r\nagentos> "
            b"service start flaky\r\n",1)
        sent=v.transmitted_input(9,aServiceCli=v.SERVICE_CLI_NAMED)
        proof=v.verify(new,sent,aServiceCli=v.SERVICE_CLI_NAMED)
        self.assertEqual(proof["service_cli_contract"],v.SERVICE_CLI_NAMED)
        self.assertEqual(proof["restarted_pids"],[11,12,13])
        self.rejected(new,sent)
        for bad in (old,new.replace(b"last-result=42",b"last-result=0"),
                    new.replace(b"last-result=none",b"last-result=0"),
                    new.replace(b"service: unavailable\r\n",b"service: already running\r\n")):
            with self.assertRaises(v.VerificationError):
                v.verify(bad,sent,aServiceCli=v.SERVICE_CLI_NAMED)
        with self.assertRaises(v.VerificationError):
            v.verify(new,v.transmitted_input(9),aServiceCli=v.SERVICE_CLI_NAMED)

    def test_optional_service_commands_and_real_exit_intervals(self):
        absent=v.steps(9,aServiceCli=v.SERVICE_CLI_ABSENT)
        staged=v.steps(9,aServiceCli=v.SERVICE_CLI_STAGED)
        self.assertEqual([s["command"] for s in absent],[s["command"] for s in staged])
        self.assertEqual(v.transmitted_input(9,aServiceCli=v.SERVICE_CLI_ABSENT),
                         v.transmitted_input(9,aServiceCli=v.SERVICE_CLI_STAGED))
        self.assertEqual(sum(s["wait_exits"] for s in absent),0)
        self.assertEqual(sum(s["wait_exits"] for s in staged),6)
        stopped=registry("stopped",0).encode()+b"agentos> "
        start=b"service start flaky\r\n"
        stop=b"service stop flaky\r\n"
        restart=b"service restart flaky\r\n"
        starting=registry("starting",1).encode()+b"agentos> "
        failed=(b"service status flaky\r\n"
                b"flaky: failed (attempts=3, last-result=42)\r\nagentos> ")
        # Keep the real command/reply boundaries. Without visible STARTING
        # and status replies, stripping kernel records collapses the end of
        # START and the beginning of STOP to the same clean byte offset.
        early=(start+starting+stop+
               b"AGENTOS USER KILL PID=000000000000000a PARENT=0000000000000001 STATUS=0000000000000089\r\n"+
               stopped)
        first=start+starting+b"".join(worker_exit(pid).encode() for pid in (11,12,13))+failed+stop+stopped
        again=restart+starting+b"".join(worker_exit(pid).encode() for pid in (14,15,16))+failed+stop+stopped
        data=early+b"idle\r\n"+first+again
        exits,proof=v.verify_optional_service_events(data,1,9,0x300000,set(),True)
        self.assertEqual([r["pid"] for r in proof["started"]],[11,12,13])
        self.assertEqual([r["pid"] for r in proof["restarted"]],[14,15,16])
        self.assertEqual(len(exits),3)
        # A kernel record exactly after the completed START echo or amid
        # its response must still be attributed to that invocation.
        for offset in (0,7):
            at_echo_end=first.replace(start+starting+worker_exit(11).encode(),
                start+starting[:offset]+worker_exit(11).encode()+starting[offset:],1)
            altered=data.replace(first,at_echo_end,1)
            self.assertEqual(v.verify_optional_service_events(altered,1,9,0x300000,set(),True)[1],proof)
        # Real kernel diagnostics may interrupt the terminal's echo.
        record=worker_exit(10).encode()
        interleaved=data.replace(
            stop+b"AGENTOS USER KILL PID=000000000000000a PARENT=0000000000000001 STATUS=0000000000000089\r\n",
            b"service st"+record+b"op flaky\r\n",1)
        self.assertEqual(v.verify_optional_service_events(interleaved,1,9,0x300000,set(),True)[1]["early_terminated"],
                         [{"pid":10,"cr3":0x200000,"status":42}])
        for bad in (data.replace(start,b"service st"+worker_exit(17).encode()+b"art flaky\r\n",1),data.replace(worker_exit(12).encode(),b""),
                    data.replace(worker_exit(14).encode(),worker_exit(11).encode()),
                    data.replace(worker_exit(14).encode(),worker_exit(14).replace("002a","0000").encode()),
                    data.replace(b"idle\r\n",worker_exit(17).encode()+b"idle\r\n"),
                    data+worker_exit(17).encode()):
            with self.assertRaises(v.VerificationError):
                v.verify_optional_service_events(bad,1,9,0x300000,set(),True)
        self.assertFalse(v.verify_optional_service_events(b"service: unavailable\r\n",1,9,0x300000,set(),False)[1]["present"])
        with self.assertRaises(v.VerificationError):
            v.verify_optional_service_events(data,1,9,0x300000,set(),False)
        with self.assertRaises(v.VerificationError):
            v.verify_optional_service_events(data,1,9,0x200000,set(),True)
        # A trace with no visible replies cannot establish distinct command
        # intervals. The original failing fixture must remain rejected.
        incomplete=(early.replace(starting,b"",1)+b"idle\r\n"+
                    first.replace(starting,b"",1).replace(failed,b"",1)+
                    again.replace(starting,b"",1).replace(failed,b"",1))
        with self.assertRaisesRegex(v.VerificationError,"START and RESTART must each produce three actual natural worker exits"):
            v.verify_optional_service_events(incomplete,1,9,0x300000,set(),True)

    def test_complete_ordinary_session_rejects_absent_optional_activity(self):
        original=transcript()
        start=original.index(b"services\r\ncore: running")
        end=original.index(b"exit\r\nAGENTOS SHELL EXIT")
        initial=registry("unavailable",0).replace("flaky:","optional:",1)
        unavailable="service: unavailable\r\n"
        replies=[
            ("services",initial),
            ("service status shell","shell: running (attempts=1, last-result=none)\r\n"),
            ("service status flaky",unavailable),
            ("service start flaky",unavailable),("service stop flaky",unavailable),
            ("services",initial),
            ("idle","AGENTOS RUNTIME IDLE MS=0000000000001388 TIMERS=0000000000000005 IDLE=0000000000000005\r\n"),
            ("services",initial),
            ("service start flaky",unavailable),("service status flaky",unavailable),
            ("services",initial),("service stop flaky",unavailable),
            ("service restart flaky",unavailable),("service status flaky",unavailable),
            ("service stop flaky",unavailable),("services",initial),
            ("service start unavailable-name",unavailable),
        ]
        middle="".join(cmd+"\r\n"+reply+"agentos> " for cmd,reply in replies).encode()
        current=(original[:start]+middle+original[end:]).replace(HELP.encode(),NAMED_HELP.encode(),1)
        sent=b"help\rpid\recho shell-ox\x08k\rcat /stage\rcat /missing\rrun /missing\rno-such-command\r"+b"".join((cmd+"\r").encode() for cmd,_ in replies)+b"exit\r"
        proof=v.verify(current,sent,aServiceCli=v.SERVICE_CLI_ABSENT)
        self.assertFalse(proof["optional_service"]["present"])
        self.assertEqual(proof["restarted_pids"],[])
        for bad,actual in ((current.replace(b"idle\r\n",worker_exit(10).encode()+b"idle\r\n",1),sent),
                           (current.replace(b"optional: unavailable",b"flaky: stopped",1),sent),
                           (current,sent.replace(b"service stop flaky\r",b"",1)),
                           (current,None)):
            with self.assertRaises(v.VerificationError):
                v.verify(bad,actual,aServiceCli=v.SERVICE_CLI_ABSENT)

    def test_staged_runtime_fixtures_are_absent_in_ordinary_image(self):
        absent=b"".join((command+"\r\n").encode()+b"run: spawn failed (-2)\r\nagentos> "
                        for command,_ in v.RUNTIME_PROGRAMS)
        log=transcript().replace(v.READY,v.READY+absent,1)
        sent=v.runtime_input()+v.transmitted_input(9)
        proof=v.verify(log,sent,aRuntimeProcess=True,aStagedRuntimeFixtures=True)
        self.assertEqual(proof["runtime_process_regression"],
                         [{"command":command,"absent":True} for command,_ in v.RUNTIME_PROGRAMS])
        for bad in (log.replace(b"spawn failed (-2)",b"spawn failed (-12)",1),
                    log.replace(b"run: spawn failed (-2)\r\n",
                        b"AGENTOS USER EXIT PID=0000000000000020 CR3=0000000000500000 STATUS=0000000000000000\r\n"
                        b"exit status 0\r\n",1),
                    log.replace(absent,b"",1)):
            with self.assertRaises(v.VerificationError):
                v.verify(bad,sent,aRuntimeProcess=True,aStagedRuntimeFixtures=True)
        with self.assertRaises(v.VerificationError):
            v.verify(log,sent,aRuntimeProcess=True)

    def test_separate_runtime_programs_require_actual_exit_fault_and_same_shell(self):
        # This fixture intentionally uses disjoint PIDs from subsequent
        # service restart events. The real QEMU driver obtains all bytes.
        prefix=(b"run /svc_ok\r\n"
                b"AGENTOS USER EXIT PID=0000000000000010 CR3=0000000000500000 STATUS=0000000000000000\r\n"
                b"exit status 0\r\nagentos> "
                b"run /svc_fail\r\n"
                b"AGENTOS USER EXIT PID=0000000000000011 CR3=0000000000500000 STATUS=000000000000002a\r\n"
                b"exit status 42\r\nagentos> "
                b"run /fault\r\n"
                b"AGENTOS USER FAULT PID=0000000000000012 PARENT=0000000000000009 CR3=0000000000500000 VECTOR=000000000000000e ERROR=0000000000000005 ADDRESS=0000000002000000\r\n"
                b"exit status 270\r\nagentos> ")
        log=transcript().replace(v.READY,v.READY+prefix,1)
        sent=v.runtime_input()+v.transmitted_input(9)
        result=v.verify(log,sent,aRuntimeProcess=True)
        self.assertEqual([r["status"] for r in result["runtime_process_regression"]],[0,42,270])
        self.assertEqual(result["restarted_pids"],[11,12,13])
        for old,new in (
            (b"VECTOR=000000000000000e",b"VECTOR=000000000000000d"),
            (b"ERROR=0000000000000005",b"ERROR=0000000000000004"),
            (b"ADDRESS=0000000002000000",b"ADDRESS=0000000002001000"),
            (b"PARENT=0000000000000009",b"PARENT=0000000000000001"),
            (b"CR3=0000000000500000",b"CR3=0000000000300000"),
            (b"STATUS=000000000000002a",b"STATUS=0000000000000000"),
            (b"PID=0000000000000012",b"PID=0000000000000011"),
            (b"PID=0000000000000012",b"PID=000000000000000b"),
            (b"exit status 270",b"exit status 0"),
        ):
            with self.subTest(old=old,new=new):
                with self.assertRaises(v.VerificationError):
                    v.verify(log.replace(old,new,1),sent,aRuntimeProcess=True)
        missing=log.replace(next(line for line in prefix.splitlines(keepends=True)
                            if line.startswith(b"AGENTOS USER FAULT")),b"",1)
        for invalid,input_bytes in ((missing,sent),(log,None),(log,sent[1:]),
                                    (transcript(),sent)):
            with self.assertRaises(v.VerificationError):
                v.verify(invalid,input_bytes,aRuntimeProcess=True)
        # Normal transcript verification is still exact; a new scenario
        # cannot silently replace or satisfy the original one.
        with self.assertRaises(v.VerificationError):
            v.verify(log,sent)

    def test_each_response_event_and_input_is_required(self):
        pText = transcript()
        for pLine in pText.splitlines(keepends=True):
            if pLine.startswith(b"[INFO] "):
                # The independent BOOT.LOG sink verifier owns optional
                # structured output; native session evidence is mandatory.
                continue
            with self.subTest(line=pLine):
                self.rejected(pText.replace(pLine, b"", 1))
        self.rejected(pText, v.transmitted_input(9).replace(b"\x08", b""))
        self.rejected(transcript(True), v.transmitted_input(9), True)

    def test_no_fake_delayed_or_foreign_service_control(self):
        pText = transcript()
        for pOld, pNew in (
            (b"flaky: starting (attempts=1)", b"flaky: down (attempts=0)"),
            (b"flaky: stopped (attempts=0)", b"flaky: running (attempts=1)"),
            (b"CR3=0000000000200000", b"CR3=0000000000200001"),
            (b"STATUS=000000000000002a", b"STATUS=0000000000000000"),
            (b"USER EXIT PID=000000000000000b", b"USER EXIT PID=0000000000000002"),
            (b"USER KILL PID=000000000000000a", b"USER KILL PID=0000000000000009"),
            (b"FRAMES=OK", b"FRAMES=LEAK"),
        ):
            with self.subTest(old=pOld):
                self.rejected(pText.replace(pOld, pNew, 1))
        self.rejected(pText.replace(worker_exit(11).encode(), worker_exit(12).encode()))

    def test_runtime_tickless_requires_elapsed_time_and_actual_idle_interrupts(self):
        pText = transcript()
        for pField, pValue in ((b"MS", 4999), (b"MS", 15001), (b"TIMERS", 500),
                               (b"TIMERS", 0), (b"IDLE", 0), (b"IDLE", 6), (b"IDLE", 1)):
            pChanged = re.sub(pField + rb"=[0-9a-f]{16}", pField + f"={pValue:016x}".encode(), pText)
            self.rejected(pChanged)

    def testNativeV2IdleKeepsOneWatchdogPerConfiguredCpu(self):
        for pKeyboard in (False,True):
            pResult = v.verify(migrationTranscript(2,pKeyboard),v.transmitted_input(105,pKeyboard),
                               pKeyboard,2)
            self.assertEqual(pResult["idle"]["timer_irqs"],11)
            self.assertEqual(pResult["idle"]["timer_cpu_count"],2)
        self.rejected(migrationTranscript(1,aTimers=11),aCpus=1)
        self.rejected(migrationTranscript(2,aTimers=500),aCpus=2)
        pTooBusy = migrationTranscript().replace(b"IDLE=000000000000000b",b"IDLE=0000000000000008")
        self.rejected(pTooBusy,aCpus=2)

    def testNativeV2CpuBudgetRequiresMatchingCompleteMigrationEvidence(self):
        pLog = migrationTranscript()
        self.rejected(pLog)
        self.rejected(pLog,aCpus=1)
        for pCpus in (0,3,True,"2"):
            self.rejected(pLog,aCpus=pCpus)
        pMove = next(pLine for pLine in pLog.splitlines(keepends=True)
                     if pLine.startswith(b"AGENTOS MIGRATION MOVED"))
        self.rejected(pLog.replace(pMove,b"",1),aCpus=2)
        self.rejected(pLog.replace(b"CPUS=0000000000000002",b"CPUS=0000000000000001",1),aCpus=2)
        pForged = migrationTranscript(1).replace(b"CPUS=0000000000000001",b"CPUS=0000000000000002")
        self.rejected(pForged,aCpus=2)

    def testHistoricalCpuLocalTimingNeverInheritsAggregateBudget(self):
        pLog = transcript().replace(b"TIMERS=0000000000000005 IDLE=0000000000000005",
                                    b"TIMERS=000000000000000b IDLE=000000000000000b")
        self.rejected(pLog,aCpus=2)
        self.assertEqual(v.verify(transcript(),aCpus=2)["idle"]["timer_cpu_count"],1)

    def test_complete_kernel_events_can_interrupt_echo_but_not_invent_output(self):
        pText = transcript()
        pRecord = b"AGENTOS USER KILL PID=000000000000000a PARENT=0000000000000001 STATUS=0000000000000089\r\n"
        pText = pText.replace(pRecord, b"").replace(b"service stop flaky", b"service st" + pRecord + b"op flaky", 1)
        v.verify(pText)
        self.rejected(pText.replace(b"\r\nshell-ok\r\n", b"\r\n"))
        self.rejected(pText.replace(pRecord, pRecord.replace(b"STATUS=", b"STATUS=!")))

    def test_help_plan_comes_from_current_shell_producer(self):
        pSource = (ROOT / "user/shell.c").read_text()
        pMatch = re.search(r'pOk = writeText\(("help       List commands.*?"\s*)\);', pSource, re.S)
        self.assertIsNotNone(pMatch)
        pText = "".join(ast.literal_eval(pLiteral) for pLiteral in re.findall(r'"(?:\\.|[^"\\])*"', pMatch[1]))
        # The current shell is a named CLI producer. The legacy HELP fixture
        # remains independent evidence for explicitly historical sessions.
        self.assertEqual(pText, NAMED_HELP)
        current = v.steps(9, aServiceCli=v.SERVICE_CLI_NAMED)[0]["pattern"]
        historical = v.steps(9, aServiceCli=v.SERVICE_CLI_HISTORICAL)[0]["pattern"]
        self.assertIsNotNone(re.fullmatch(current, "help\r\n" + pText + "agentos> "))
        self.assertIsNotNone(re.fullmatch(historical, "help\r\n" + HELP + "agentos> "))
        self.assertIsNone(re.fullmatch(historical, "help\r\n" + pText + "agentos> "))
        self.assertIsNone(re.fullmatch(current, "help\r\n" + HELP + "agentos> "))

    def test_json_plan_is_portable_and_declares_exact_kernel_event_contract(self):
        for pContract, pExtra in (
            (v.SERVICE_CLI_HISTORICAL, []),
            (v.SERVICE_CLI_HISTORICAL, ["--service-cli", v.SERVICE_CLI_HISTORICAL]),
            (v.SERVICE_CLI_NAMED, ["--service-cli", v.SERVICE_CLI_NAMED]),
        ):
            with self.subTest(contract=pContract, explicit=bool(pExtra)):
                pRun = subprocess.run([sys.executable, str(ROOT / "scripts/verify-stage3-session.py"),
                                       "--plan-pid", "9", "--keyboard", *pExtra],
                                      check=True, capture_output=True)
                pPlan = json.loads(pRun.stdout)
                self.assertEqual(pPlan["kernel_event_pattern"], v.KERNEL_EVENT.pattern.decode())
                self.assertEqual(pPlan["steps"], v.steps(9, True, aServiceCli=pContract))
                pHelp = NAMED_HELP if pContract == v.SERVICE_CLI_NAMED else HELP
                self.assertIsNotNone(re.fullmatch(pPlan["steps"][0]["pattern"], "help\r\n" + pHelp + "agentos> "))
                for pStep in pPlan["steps"]:
                    self.assertNotIn("\r", pStep["pattern"])
                    self.assertNotIn("\n", pStep["pattern"])
                    self.assertNotIn("\x08", pStep["pattern"])


if __name__ == "__main__":
    unittest.main()
