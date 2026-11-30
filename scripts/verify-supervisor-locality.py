"""Strict foreground CPU-locality transcript; no scheduler control or simulated evidence."""
import re


def verify(data, shell, shell_cr3, prior_pids, apics, supervisor, require, pipe=None,
           memory=None, memory_kind=None, ipc=None, fault=None, *,
           managed_pipe=False, managed_memory=False, managed_ipc=False,
           managed_fault=False, managed_supervisor=False, additional_live_cr3=()):
    """Consume the bounded candidate protocol and every real child event.

    The default foreground contract includes the actual shell wait reply.
    A managed invocation ends at the real runner exit; its
    caller must independently establish service collection and completion.
    """
    managed=managed_pipe or managed_memory or managed_ipc or managed_fault or managed_supervisor
    require(sum((managed_pipe,managed_memory,managed_ipc,managed_fault,managed_supervisor))<=1,
            "Mixed managed workload contracts")
    require(not managed_pipe or (pipe is not None and memory is None and
            memory_kind is None and ipc is None and fault is None),
            "Managed locality requires the explicit pipe contract")
    require(not managed_memory or (pipe is None and memory is not None and
            memory_kind in ("cow","demand") and ipc is None and fault is None),
            "Managed memory locality requires an explicit memory contract")
    require(not managed_ipc or (pipe is None and memory is None and
            memory_kind is None and ipc is not None and fault is None),
            "Managed IPC locality requires the explicit IPC contract")
    require(not managed_fault or (pipe is None and memory is None and
            memory_kind is None and ipc is None and fault is not None),
            "Managed fault locality requires the explicit fault contract")
    require(not managed_supervisor or (pipe is None and memory is None and
            memory_kind is None and ipc is None and fault is None),
            "Managed supervisor locality requires the original supervisor workload")
    require(managed or not additional_live_cr3,
            "Unexpected additional live address spaces for foreground contract")
    live_roots={shell_cr3,*additional_live_cr3}
    require(len(apics) in (1,2), "Missing independently observed CPU roster")
    waits=[]
    offset=0
    seen=set(prior_pids)
    covered=set()
    intervals=[]
    rejected=[]
    all_roots=[]

    def line():
        nonlocal offset
        end=data.find(b"\r\n",offset)
        require(end>=offset and data[offset:end].isascii(),"Truncated locality evidence")
        result=data[offset:end].decode("ascii")
        offset=end+2
        return result

    def fields(kind,names,record=None):
        pattern="AGENTOS TEST "+kind+"".join(" "+name+"=("+supervisor.HEX16+")" for name in names)
        match=re.fullmatch(pattern,line() if record is None else record)
        require(match is not None,"Missing or malformed locality "+kind)
        return tuple(int(v,16) for v in match.groups())

    def snap(kind,record=None):
        names=("PID","PARENT","APIC","CPUS","MOVES","TOTAL","MS")
        is_peer=kind in ("PEER_BEGIN","PEER_END")
        values=fields(kind,names+(("WORK",) if is_peer else ()),record)
        pid,parent,cpu,count,moves,total,ms=values[:7]
        require(cpu in apics and count==len(apics) and 0<=moves<=total<2**63 and ms<2**63 and
                (count!=1 or total==0),"Invalid scheduler snapshot")
        result={"pid":pid,"parent":parent,"apic":cpu,"moves":moves,"total":total,"ms":ms}
        if is_peer:
            result["work"]=values[7]
        return result

    def progresses(a,b):
        return (a["pid"],a["parent"])==(b["pid"],b["parent"]) and a["ms"]<=b["ms"] and \
            0<=b["moves"]-a["moves"]<=b["total"]-a["total"] and \
            (a["apic"]==b["apic"] or b["moves"]>a["moves"])

    def actual_exit(pid,status):
        m=supervisor.EXIT.fullmatch(line())
        require(m is not None,"Missing actual candidate/runner exit")
        actual,root,code=(int(v,16) for v in m.groups())
        require(actual==pid and code==status and root>0 and root%4096==0 and root not in live_roots,
                "Wrong actual candidate/runner exit or address space")
        return root

    start=snap("RUNNER")
    runner=start["pid"]
    require(start["parent"]==shell and runner>max(seen | {shell}),"Reused/foreign foreground runner")
    seen.add(runner)
    floor_ms,floor_total=start["ms"],start["total"]
    deadline=floor_ms+15000
    require(deadline<2**63,"Invalid locality deadline")
    pool=1 if len(apics)==1 else 2*len(apics)
    rounds=0
    for rnd in range(1,5):
        if covered==apics:
            break
        rounds=rnd
        require(fields("WAVE",("ROOT","ROUND","COUNT"))==(runner,rnd,pool),"Wrong bounded candidate wave")
        candidates=[]
        for slot in range(pool):
            root,number,index,pid=fields("CANDIDATE",("ROOT","ROUND","SLOT","PID"))
            require((root,number,index)==(runner,rnd,slot) and pid>max(seen),"Foreign, duplicate or replayed candidate PID")
            seen.add(pid)
            candidates.append(pid)
        ready=[]
        for pid in candidates:
            s=snap("READY")
            require((s["pid"],s["parent"])==(pid,runner) and floor_ms<=s["ms"]<=deadline and
                    s["total"]>=floor_total,"Foreign/replayed candidate placement report")
            ready.append(s)
        floor_ms=max(s["ms"] for s in ready)
        floor_total=max(s["total"] for s in ready)
        wave_roots=[]
        earlier_child_roots=[]
        remaining=list(candidates)
        placements=dict(zip(candidates,ready))

        def collect(pid,status,roots):
            root=actual_exit(pid,status)
            require(root not in wave_roots and root not in earlier_child_roots and
                    all(r!=root and r not in live_roots for r in roots),"Aliased live candidate/child address space")
            wave_roots.append(root)
            earlier_child_roots.extend(roots)
            all_roots.extend([root,*roots])
            require(fields("REAP",("ROOT","PID","STATUS"))==(runner,pid,status),"Missing actual candidate collection")
            remaining.remove(pid)
            return root

        def wait_transition(pid,kind,peer_epoch=None):
            nonlocal floor_ms,floor_total
            root,number,target,op,cpu,send_ms,send_total=fields(
                "WAIT_SEND",("ROOT","ROUND","TARGET","KIND","APIC","MS","TOTAL"))
            require((root,number,target,op)==(runner,rnd,pid,kind) and cpu in apics and
                    floor_ms<=send_ms<=deadline and floor_total<=send_total,
                    "Foreign or stale command send boundary")
            entry=snap("WAIT_ENTER")
            wake=snap("WAIT_RETURN")
            received=snap("WAIT_RECEIVED")
            require(progresses(placements[pid],entry) and progresses(entry,wake) and
                    progresses(wake,received) and send_ms<=wake["ms"]<=received["ms"]<=deadline and
                    send_total<=wake["total"]<=received["total"],
                    "Missing or regressed wait transition")
            actual,mode,op,polls,events,size=fields(
                "WAIT_RESULT",("PID","MODE","KIND","POLLS","EVENTS","BYTES"))
            require((actual,op)==(pid,kind) and
                    (size==24 or (size==32 and len(apics)==2 and kind==2 and peer_epoch is not None)) and
                    mode==2 and 0<polls<=2000000 and events==0,
                    "Invalid wait method, authentication or iteration evidence")
            transition={"round":rnd,"pid":pid,"kind":kind,"send_ms":send_ms,"send_total":send_total,
                        "entry":entry,"return":wake,"received":received,"polls":polls}
            epoch=None
            if size==32:
                root,number,target,epoch=fields("WAIT_EPOCH",("ROOT","ROUND","PID","TOTAL"))
                require((root,number,target,epoch)==(runner,rnd,pid,peer_epoch) and
                        epoch<=send_total<=received["total"],
                        "Missing, foreign or stale authenticated peer migration epoch")
                transition["peer_epoch"]=epoch
            waits.append(transition)
            floor_ms,floor_total=received["ms"],received["total"]
            return received,epoch

        def attempt(pid,run,peer_epoch=None):
            nonlocal floor_ms,floor_total
            placement=placements[pid]
            cpu=placement["apic"]
            require(fields("SELECT",("ROOT","PID","APIC","RUN"))==(runner,pid,cpu,int(run)),
                    "Duplicate CPU selection or incorrect candidate command")
            live,epoch=wait_transition(pid,2 if run else 3,peer_epoch)
            status=0
            roots=[]
            outcome=None
            if run:
                first=line()
                skipped=first.startswith("AGENTOS TEST SKIP ")
                before=snap("SKIP" if skipped else "BEGIN",first)
                require(progresses(placement,before) and progresses(live,before) and
                        floor_ms<=before["ms"]<=deadline-3000 and
                        before["total"]>=floor_total,"Stale or regressed candidate snapshot")
                if skipped:
                    require(before["apic"]!=cpu,"False placement miss")
                    status=75
                    outcome={"pid":pid,"reason":"placement","ready":placement,"before":before}
                    floor_ms,floor_total=before["ms"],before["total"]
                else:
                    require(before["apic"]==cpu,"Workload started on wrong CPU")
                    if pipe is not None:
                        outcome,roots=pipe.verify_interval(line,pid,before,seen,supervisor,require)
                    elif memory is not None:
                        outcome,roots=memory.verify_interval(line,pid,before,seen,supervisor,require,memory_kind)
                    elif ipc is not None:
                        outcome,roots=ipc.verify_interval(line,pid,before,seen,supervisor,require,
                                                          initial_mask=6 if managed_ipc else 7)
                    elif fault is not None:
                        outcome,roots=fault.verify_interval(line,pid,before,seen,supervisor,require)
                    else:
                        begin=supervisor.BEGIN.fullmatch(line())
                        require(begin is not None and int(begin[1],16)==pid,"Supervisor parent mismatch")
                        previous=max(seen)
                        records=[]
                        try:
                            for _ in supervisor.EXPECTED_ORDER:
                                text=line()
                                item=supervisor.event(text)
                                require(item is not None,"Unexpected supervisor event")
                                records.append(item)
                                m=supervisor.EXIT.fullmatch(text)
                                if m:
                                    roots.append(int(m[2],16))
                            end=supervisor.END.fullmatch(line())
                            require(end is not None and int(end[1],16)==pid,"Supervisor end mismatch")
                            outcome=supervisor.verify_interval(pid,records,seen)
                        except supervisor.VerificationError as error:
                            require(False,"Foreground supervisor: "+str(error))
                        children=[outcome["healthy_pid"],*outcome["failed_pids"],outcome["killed_pid"]]
                        require(children==sorted(children) and min(children)>previous,"Replayed supervisor child PID")
                    after=snap("ENDED")
                    require(progresses(before,after) and after["ms"]<=deadline and
                            after["ms"]-before["ms"]>=outcome["duration_ms"],"Incomplete or regressed supervisor bracket")
                    local=all(before[k]==after[k] for k in ("apic","moves","total"))
                    status=(84 if epoch is not None and before["total"]!=epoch else 0) if local else 76
                    if pipe is not None:
                        pipe.verify_bracket(outcome,before,after,apics,local,require)
                    elif ipc is not None:
                        ipc.verify_bracket(outcome,before,after,apics,local,require)
                    elif fault is not None:
                        fault.verify_bracket(outcome,before,after,apics,local,require)
                    elif memory is None:
                        outcome["child_statuses"]=[records[i][3] for i in (0,2,4,6,9)]
                    outcome.update({"pid":pid,"apic":cpu,"before":before,"after":after})
                    if not local:
                        outcome["reason"]="migration"
                    if epoch is not None:
                        outcome["peer_epoch"]=epoch
                    floor_ms,floor_total=after["ms"],after["total"]
            root=collect(pid,status,roots)
            if fault is not None and outcome is not None:
                outcome["parent_cr3"]=root
            return status,outcome,root

        def accept(cpu,outcome):
            require(cpu not in covered,"Duplicate local CPU interval")
            covered.add(cpu)
            intervals.append(outcome)

        if len(apics)==2:
            # Independently reconstruct the bounded peer-first policy. READY
            # is a hint, not evidence of the CPU after the IPC wake. An
            # activated peer is always reaped; unpaired children remain live
            # until a later explicit selection or ordinary final cleanup.
            while covered!=apics:
                peer=next((peer for fallback in (False,True)
                           for pid in remaining if placements[pid]["apic"] not in covered
                           for peer in remaining if peer!=pid and
                           (fallback or placements[peer]["apic"]!=placements[pid]["apic"])),None)
                if peer is None:
                    break
                require(fields("PEER_ACTIVATE",("ROOT","ROUND","PEER"))==(runner,rnd,peer),
                        "Wrong or replayed peer activation")
                live,_=wait_transition(peer,4)
                before=snap("PEER_BEGIN")
                require(progresses(placements[peer],before) and progresses(live,before) and
                        before["work"]==0 and
                        floor_ms<=before["ms"]<=deadline and before["total"]>=floor_total,
                        "Invalid peer start identity, counters or time")
                floor_ms,floor_total=before["ms"],before["total"]
                peer_cpu=before["apic"]
                pid=next((pid for pid in remaining if pid!=peer and
                          placements[pid]["apic"]!=peer_cpu and
                          placements[pid]["apic"] not in covered),None)
                status,outcome,root=None,None,None
                if pid is None:
                    require(fields("UNPAIRED",("ROOT","PEER"))==(runner,peer),
                            "Missing unpaired peer or falsely rejected eligible partner")
                else:
                    cpu=placements[pid]["apic"]
                    require(fields("PAIR",("ROOT","PID","PEER"))==(runner,pid,peer),
                            "Wrong or replayed partner after live peer snapshot")
                    status,outcome,root=attempt(pid,True,before["total"])
                after=snap("PEER_END")
                require(progresses(before,after) and 0<after["work"]<=2000000 and
                        floor_ms<=after["ms"]<=deadline and after["total"]>=floor_total,
                        "Invalid peer work, stop identity, counters or time")
                floor_ms,floor_total=after["ms"],after["total"]
                peer_root=collect(peer,0,[])
                require(root is None or peer_root!=root,"Peer aliases live supervisor candidate")
                peer_proof={"pid":peer,"apic":peer_cpu,"ready":placements[peer],
                            "before":before,"after":after,"cr3":peer_root}
                if pid is None:
                    rejected.append({"pid":peer,"reason":"peer-unpaired","peer":peer_proof})
                    continue
                outcome["peer"]=peer_proof
                if status!=75:
                    require(before["ms"]<=outcome["before"]["ms"]<=outcome["after"]["ms"]<=after["ms"] and
                            before["total"]<=outcome["before"]["total"]<=outcome["after"]["total"]<=after["total"],
                            "Peer does not bracket the full supervisor interval")
                stationary=after["apic"]==peer_cpu and after["moves"]==before["moves"]
                # The original 24-byte RUN remains strict: it requires a
                # stationary peer through the post-collection stop. For an
                # authenticated 32-byte RUN, the unchanged published epoch
                # across PEER_BEGIN, BEGIN and ENDED independently excludes
                # any migration while the opposite-CPU peer is runnable.
                # A later move is not a failure of the completed interval.
                epoch_proven=(status==0 and "peer_epoch" in outcome and
                              outcome["peer_epoch"]==before["total"]==
                              outcome["before"]["total"]==outcome["after"]["total"])
                if "peer_epoch" in outcome:
                    peer_proof["stationary_through_stop"]=stationary
                    peer_proof["epoch_proven_through_ended"]=epoch_proven
                if status in (0,84) and (stationary or epoch_proven):
                    accept(cpu,outcome)
                else:
                    if status in (0,84):
                        outcome["reason"]="peer-migration"
                    rejected.append(outcome)
            for pid in remaining.copy():
                attempt(pid,False)
        else:
            for pid in remaining.copy():
                cpu=placements[pid]["apic"]
                run=cpu not in covered
                status,outcome,_=attempt(pid,run)
                if run and status==0:
                    accept(cpu,outcome)
                elif run:
                    rejected.append(outcome)
        require(not remaining,"Uncollected wave candidate or peer")
    require(covered==apics and len(intervals)==len(apics),"Incomplete per-CPU supervisor coverage")
    end=snap("COMPLETE")
    require(progresses(start,end) and floor_ms<=end["ms"]<=deadline and end["total"]>=floor_total,
            "Incomplete controller cleanup or regressed counters")
    root=actual_exit(runner,0)
    require(root not in all_roots,"Candidate reused the live controller address space")
    if not managed:
        reply=b"exit status 0\r\nagentos> "
        require(data.startswith(reply,offset),"Shell did not collect real runner exit")
        offset+=len(reply)
    return offset,{"absent":False,"runner_pid":runner,
        ("service_pid" if managed else "shell_pid"):shell,"runner_cr3":root,
        "runner_status":0,"cpus":len(apics),"covered_apics":sorted(covered),"rounds":rounds,
        "intervals":intervals,"rejected":rejected,"elapsed_ms":end["ms"]-start["ms"],
        "ready_wait_probe":"runnable","wait_transitions":waits},seen-set(prior_pids)
