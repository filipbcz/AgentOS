"""Verify actual PID1 adoption and reap accounting, independently of the driver."""
import re

HEX=rb"[0-9a-f]{16}"
MARKER=b"AGENTOS ADOPTION TEST "
REAP_MARKER=b"AGENTOS MANAGER REAP "
REAP=re.compile(REAP_MARKER+rb"ROOT=("+HEX+rb") PID=("+HEX+rb") STATUS=("+HEX+rb")")
EXIT=re.compile(rb"AGENTOS USER EXIT PID=("+HEX+rb") CR3=("+HEX+rb") STATUS=("+HEX+rb")")
SNAP_FIELDS=("role","step","pid","parent","apic","cpus","moves","total","token","aux")
SNAP=re.compile(MARKER+rb"SNAP"+b"".join(b" "+f.upper().encode()+b"=("+HEX+b")" for f in SNAP_FIELDS))
ACTION=re.compile(MARKER+rb"(PARENT_REAP|WAIT|GO|DONE) STEP=("+HEX+rb") PID=("+HEX+rb")")
ORDER=(("snap",4,0),("snap",0,0),("snap",1,0),("snap",2,0),
       ("PARENT_REAP",0),("WAIT",1),("input",1),("GO",1),("snap",1,1),
       ("snap",2,1),("WAIT",2),("input",2),("GO",2),("snap",1,2),
       ("WAIT",3),("input",3),("GO",3),("snap",0,4),("snap",3,0),
       ("PARENT_REAP",4),("snap",3,1),("DONE",3))


def values(match):
    return tuple(int(x,16) for x in match.groups())


def token(role,step):
    return 0x9b1735ac82000000 | role<<8 | step


COVER_FIRST=5
COVER_ROUNDS=6
COVER_BEGIN=re.compile(MARKER+rb"COVER_BEGIN STEP=("+HEX+rb") PID=("+HEX+rb")")
COVER_PARENT=re.compile(MARKER+rb"COVER_PARENT STEP=0000000000000000 PID=("+HEX+rb")")
COVER_CONTRACT="pid1-coverage-v2"
HISTORICAL_CONTRACT="pid1-adoption-v1"


def coverage_block(prefix, root, shell_cr3, apics, require):
    """Separate the actual authenticated interval, never manufacture CPU
    coverage from online counts or from repeatedly executing the controller."""
    begins=list(re.finditer(rb"(?m)^"+COVER_BEGIN.pattern+rb"\r\n",prefix))
    require(len(begins)==1,"Missing or repeated SMP adoption coverage interval")
    begin=begins[0]
    workers,parent=values(begin)
    require(workers==len(apics)+2 and len(apics) in (2,4,8),"Wrong SMP adoptee count")
    go=MARKER+b"GO STEP=0000000000000004 PID="+f"{parent:016x}".encode()+b"\r\n"
    end=prefix.find(go,begin.end())
    require(end>=0 and prefix.count(go)==1,"Missing actual coverage release")
    end+=len(go)
    block=prefix[begin.start():end]
    lines=block[:-2].split(b"\r\n")
    actions=[]
    snapshots={}
    exits={}
    reaps={}
    for at,line in enumerate(lines):
        if at==0:
            require(COVER_BEGIN.fullmatch(line) is not None,"Invalid coverage start")
            continue
        if line==b"D":
            actions.append((("input",4),at,0))
            continue
        m=COVER_PARENT.fullmatch(line)
        if m:
            actions.append((("parent",0),at,int(m[1],16)))
            continue
        m=SNAP.fullmatch(line)
        if m:
            s=dict(zip(SNAP_FIELDS,values(m)))
            key=(s["role"],s["step"])
            require(key not in snapshots and COVER_FIRST<=s["role"]<COVER_FIRST+workers and
                    0<=s["step"]<=COVER_ROUNDS and s["pid"]>parent and
                    s["parent"]==(parent if s["step"]==0 else root) and s["apic"] in apics and
                    s["cpus"]==len(apics) and 0<=s["moves"]<=s["total"]<2**63 and
                    s["token"]==token(*key) and s["aux"]==0,
                    "Invalid authenticated SMP adoption sample")
            snapshots[key]=(at,s)
            actions.append((("snap",*key),at,s["pid"]))
            continue
        m=ACTION.fullmatch(line)
        if m:
            step,pid=(int(x,16) for x in m.groups()[1:])
            actions.append(((m[1].decode(),step),at,pid))
            continue
        m=EXIT.fullmatch(line)
        if m:
            pid,cr3,status=values(m)
            require(pid not in exits and cr3>0 and cr3%4096==0 and cr3!=shell_cr3,
                    "Duplicate or nonprivate SMP adoptee exit")
            exits[pid]=(at,cr3,status)
            continue
        m=REAP.fullmatch(line)
        if m:
            owner,pid,status=values(m)
            require(owner==root and pid not in reaps,"Foreign or duplicate SMP PID1 collection")
            reaps[pid]=(at,status)
            continue
        require(False,"Unexpected SMP adoption event: "+repr(line))
    roles=range(COVER_FIRST,COVER_FIRST+workers)
    wanted=[("snap",role,0) for role in roles]+[("parent",0)]
    wanted += [("snap",role,step) for step in range(1,COVER_ROUNDS+1) for role in roles]
    wanted += [("WAIT",4),("input",4),("GO",4)]
    require([a[0] for a in actions]==wanted,"Missing or reordered coverage samples/collection gate")
    pids=[snapshots[role,0][1]["pid"] for role in roles]
    require(pids==sorted(set(pids)) and all(pid>parent for pid in pids),"Repeated or foreign coverage PID")
    expected={parent:0,**{pid:60+i for i,pid in enumerate(pids)}}
    require(set(exits)==set(expected) and set(reaps)==set(pids) and
            all(exits[pid][2]==status for pid,status in expected.items()) and
            all(reaps[pid][1]==expected[pid] for pid in pids),
            "Missing or wrong actual SMP adoption status")
    require(len({x[1] for x in exits.values()})==len(exits),"Aliased concurrently living coverage spaces")
    pos={key:(at,pid) for key,at,pid in actions}
    require(max(snapshots[role,0][0] for role in roles)<exits[parent][0]<pos["parent",0][0] and
            pos["parent",0][1]==pos["WAIT",4][1]==pos["GO",4][1]==parent and
            pos["parent",0][0]<min(snapshots[role,1][0] for role in roles) and
            pos["WAIT",4][0]<pos["input",4][0]<pos["GO",4][0],
            "Coverage parent was not collected before actual post-adoption execution")
    require(all(max(snapshots[role,COVER_ROUNDS][0] for role in roles)<exits[pid][0]<
                reaps[pid][0]<pos["input",4][0] for pid in pids),
            "Coverage child was not alive through its final sample and actually collected before D")
    by_cpu={cpu:{} for cpu in apics}
    for role,pid in zip(roles,pids):
        previous=None
        for step in range(COVER_ROUNDS+1):
            s=snapshots[role,step][1]
            require(s["pid"]==pid,"Coverage child identity changed")
            if previous:
                require(0<=s["moves"]-previous["moves"]<=s["total"]-previous["total"] and
                        (s["apic"]==previous["apic"] or s["moves"]>previous["moves"]),
                        "Inconsistent actual coverage migration")
                by_cpu[s["apic"]][pid]=s
            previous=s
    # Distinct adopted children must witness every CPU. One wandering child
    # or many instances on the same CPU cannot satisfy this matching.
    matched={}
    def assign(cpu,seen):
        for pid in sorted(by_cpu[cpu]):
            if pid in seen: continue
            seen.add(pid)
            if pid not in matched or assign(matched[pid],seen):
                matched[pid]=cpu
                return True
        return False
    require(all(assign(cpu,set()) for cpu in sorted(apics)),"Missing distinct post-adoption CPU witnesses")
    result={"contract":COVER_CONTRACT,"covered_apics":sorted(apics),"parent_pid":parent,
            "witnesses":[by_cpu[cpu][pid] for pid,cpu in sorted(matched.items(),key=lambda x:x[1])],
            "snapshots":[s for _,s in sorted(snapshots.values(),key=lambda x:x[0])],
            "natural_exits":[{"pid":pid,"cr3":exits[pid][1],"status":status} for pid,status in expected.items()],
            "normal_collections":[{"pid":pid,"status":reaps[pid][1]} for pid in pids]}
    return prefix[:begin.start()]+prefix[end:],result,set(expected)


def verify(data, root, shell, shell_cr3, prior, apics, require, *, contract=HISTORICAL_CONTRACT):
    """The shell command echo has already been consumed. Return precise
    consumed bytes, all actual PIDs and the expected live shutdown child.
    """
    reply=b"exit status 0\r\nagentos> "
    end=data.find(reply)
    require(end>=0,"Adoption foreground never returned status 0")
    prefix=data[:end]
    require(prefix.endswith(b"\r\n"),"Incomplete adoption foreground interval")
    require(contract in (HISTORICAL_CONTRACT,COVER_CONTRACT),"Unknown explicit adoption contract")
    coverage=None
    coverage_pids=set()
    if contract==COVER_CONTRACT and len(apics)>1:
        prefix,coverage,coverage_pids=coverage_block(prefix,root,shell_cr3,apics,require)
    else:
        require(MARKER+b"COVER_" not in prefix,"Coverage evidence outside its explicit contract")
    actions=[]
    snapshots={}
    exits={}
    reaps={}
    for at,line in enumerate(prefix[:-2].split(b"\r\n")):
        if line in (b"A",b"B",b"C"):
            actions.append((("input",line[0]-ord("A")+1),at,0))
            continue
        match=SNAP.fullmatch(line)
        if match:
            s=dict(zip(SNAP_FIELDS,values(match)))
            role,step=s["role"],s["step"]
            require((role,step) not in snapshots,"Duplicate adoption snapshot")
            snapshots[role,step]=(at,s)
            actions.append((("snap",role,step),at,s["pid"]))
            require(s["pid"]>0 and s["apic"] in apics and s["cpus"]==len(apics) and
                    0<=s["moves"]<=s["total"]<2**63 and (len(apics)!=1 or s["total"]==0),
                    "Invalid actual scheduling snapshot")
            require(s["token"]==(1<<32 if (role,step)==(0,0) else token(role,step)) and
                    ((role,step)==(0,0) or s["aux"]==0),"Incorrect authenticated IPC challenge or zombie event")
            continue
        match=ACTION.fullmatch(line)
        if match:
            action=match[1].decode("ascii")
            step,pid=(int(x,16) for x in match.groups()[1:])
            actions.append(((action,step),at,pid))
            continue
        match=EXIT.fullmatch(line)
        if match:
            pid,cr3,status=values(match)
            require(pid not in exits and cr3>0 and cr3%4096==0 and cr3!=shell_cr3,
                    "Duplicate exit or non-private process address space")
            exits[pid]=(at,cr3,status)
            continue
        match=REAP.fullmatch(line)
        if match:
            owner,pid,status=values(match)
            require(owner==root and pid not in reaps,"Foreign or duplicate real PID1 collection")
            reaps[pid]=(at,status)
            continue
        require(False,"Unexpected event in actual adoption interval: "+repr(line))
    require(tuple(a[0] for a in actions)==ORDER,"Missing, reordered or fabricated adoption IPC evidence")
    runner=snapshots[4,0][1]["pid"]
    parent=snapshots[0,0][1]["pid"]
    zombie=snapshots[0,0][1]["aux"]
    live,pulse,shutdown=(snapshots[r,0][1]["pid"] for r in (1,2,3))
    shutdown_parent=snapshots[0,4][1]["pid"]
    pids=[runner,parent,zombie,live,pulse,shutdown_parent,shutdown]
    require(pids==sorted(set(pids)) and runner>max(set(prior)|{shell,root}),
            "Foreign or reused adoption PID")
    require(snapshots[4,0][1]["parent"]==shell and snapshots[0,0][1]["parent"]==runner and
            snapshots[0,4][1]["parent"]==runner,
            "Foreground controller/intermediate parent identity mismatch")
    for role,pid in ((1,live),(2,pulse),(3,shutdown)):
        previous=None
        for step in range((3,2,2)[role-1]):
            s=snapshots[role,step][1]
            original=shutdown_parent if role==3 else parent
            require(s["pid"]==pid and s["parent"]==(original if step==0 else root),
                    "Child did not retain identity across adoption into original PID1")
            if previous:
                require(0<=s["moves"]-previous["moves"]<=s["total"]-previous["total"] and
                        (s["apic"]==previous["apic"] or s["moves"]>previous["moves"]),
                        "Regressed or inconsistent migration evidence")
            previous=s
    expected={zombie:57,parent:0,pulse:58,live:59,shutdown_parent:0,runner:0}
    require(set(exits)==set(expected) and set(reaps)=={zombie,pulse,live},
            "Missing or extra actual natural exit/collection")
    require(all(exits[pid][2]==status for pid,status in expected.items()) and
            all(reaps[pid][1]==expected[pid] for pid in reaps),
            "Original natural exit status was lost")
    # All these spaces were allocated while the corresponding earlier
    # processes still existed, so none may share the same CR3.
    require(len({exits[pid][1] for pid in (runner,parent,zombie,live,pulse)})==5 and
            exits[shutdown_parent][1]!=exits[runner][1],
            "Aliased concurrently live or uncollected address space")
    positions={key:(at,pid) for key,at,pid in actions}
    require(exits[zombie][0]<snapshots[0,0][0] and
            snapshots[2,0][0]<exits[parent][0]<positions["PARENT_REAP",0][0] and
            positions["PARENT_REAP",0][1]==parent and
            exits[parent][0]<reaps[zombie][0],
            "Missing non-consuming pre-adoption zombie evidence or intermediate collection")
    for step,pid in ((1,zombie),(2,pulse),(3,live)):
        wait,wait_pid=positions["WAIT",step]
        gate_input,_=positions["input",step]
        go,go_pid=positions["GO",step]
        require(wait_pid==go_pid==pid and exits[pid][0]<reaps[pid][0]<gate_input<go and wait<gate_input,
                "Host advanced without actual PID1 collection of the expected child")
    require(positions["GO",1][0]<exits[pulse][0] and
            positions["GO",2][0]<exits[live][0] and
            snapshots[1,1][0]<reaps[pulse][0]<snapshots[1,2][0] and
            reaps[live][0]<snapshots[0,4][0]<snapshots[3,0][0]<exits[shutdown_parent][0]<
            positions["PARENT_REAP",4][0]<snapshots[3,1][0] and
            positions["PARENT_REAP",4][1]==shutdown_parent,
            "Live adoptee did not survive distinct passes or shutdown adoption is unproved")
    require(positions["DONE",3][1]==shutdown and positions["DONE",3][0]<exits[runner][0]==
            len(prefix[:-2].split(b"\r\n"))-1,
            "Foreground completion or still-live shutdown child mismatch")
    result={
        "absent":False,"root_pid":root,"runner_pid":runner,"parent_pid":parent,
        "preexisting_zombie_pid":zombie,"live_pid":live,"pulse_pid":pulse,
        "shutdown_parent_pid":shutdown_parent,"shutdown_pid":shutdown,
        "snapshots":[s for _,s in sorted(snapshots.values(),key=lambda v:v[0])],
        "natural_exits":[{"pid":pid,"cr3":exits[pid][1],"status":status} for pid,status in expected.items()],
        "normal_collections":[{"pid":pid,"status":reaps[pid][1]} for pid in (zombie,pulse,live)]
    }
    if contract==COVER_CONTRACT:
        if coverage is not None:
            require(max(runner,parent,zombie,live,pulse)<min(coverage_pids) and
                    max(coverage_pids)<shutdown_parent and
                    all(x["cr3"]!=exits[runner][1] for x in coverage["natural_exits"]),
                    "Coverage interval reused a PID or live controller address space")
            # The extra interval must occur after the three original reaps
            # and before the new shutdown family, not merely somewhere in data.
            begin=data.index(MARKER+b"COVER_BEGIN ")
            require(data.index(MARKER+b"GO STEP=0000000000000003 ")<begin<
                    data.index(MARKER+b"SNAP ROLE=0000000000000000 STEP=0000000000000004 "),
                    "Coverage ran outside the independent foreground interval")
            result["natural_exits"]+=coverage["natural_exits"]
            result["normal_collections"]+=coverage["normal_collections"]
        else:
            require(len(apics)==1,"Invalid UP adoption coverage")
            coverage={"contract":COVER_CONTRACT,"covered_apics":sorted(apics),
                      "witnesses":[snapshots[1,2][1]]}
        result["coverage"]=coverage
    return end+len(reply),result,set(pids)|coverage_pids

# Explicit autonomous contract, independent of the foreground TTY/shutdown
# protocol. PID1 logs can follow the observed collection on another CPU.
GONE=re.compile(MARKER+rb"GONE STEP=("+HEX+rb") PID=("+HEX+rb")")
MANAGED_CONTRACT="pid1-managed-adoption-v1"


def verify_managed(data, service, service_cr3, prior, apics, require, *,
                   additional_live_cr3=(), late_reaps=b""):
    require(len(apics) in (1,2,4,8) and service>1,"Invalid managed adoption context")
    require(data.endswith(b"\r\n") and (not late_reaps or late_reaps.endswith(b"\r\n")),
            "Truncated managed adoption evidence")
    require(all(REAP.fullmatch(line) for line in late_reaps.splitlines()),
            "Non-collection event outside native adoption runner interval")
    actions=[]
    snaps={}
    exits={}
    reaps={}
    roots={service_cr3,*additional_live_cr3}

    def action(kind,step,pid,at):
        actions.append(((kind,step),at,pid))

    for at,line in enumerate((data+late_reaps)[:-2].split(b"\r\n")):
        m=SNAP.fullmatch(line)
        if m:
            s=dict(zip(SNAP_FIELDS,values(m)))
            key=s["role"],s["step"]
            require(key not in snaps and s["pid"]>service and s["apic"] in apics and
                    s["cpus"]==len(apics) and 0<=s["moves"]<=s["total"]<2**63 and
                    (len(apics)>1 or s["total"]==0) and
                    s["token"]==(1<<32 if key==(0,0) else token(*key)) and
                    (key==(0,0) or s["aux"]==0),"Invalid authenticated adoption sample")
            snaps[key]=(at,s)
            actions.append((("snap",*key),at,s["pid"]))
            continue
        m=ACTION.fullmatch(line)
        if m:
            action(m[1].decode(),int(m[2],16),int(m[3],16),at)
            continue
        for kind,pattern in (("COVER_BEGIN",COVER_BEGIN),("COVER_PARENT",COVER_PARENT),("GONE",GONE)):
            m=pattern.fullmatch(line)
            if m:
                if kind=="COVER_PARENT":
                    action(kind,0,int(m[1],16),at)
                else:
                    step,pid=values(m)
                    action(kind,step,pid,at)
                break
        if m:
            continue
        m=EXIT.fullmatch(line)
        if m:
            pid,cr3,status=values(m)
            require(pid not in exits and cr3>0 and cr3%4096==0 and cr3 not in roots,
                    "Duplicate or nonprivate managed adoption exit")
            exits[pid]=(at,cr3,status)
            continue
        m=REAP.fullmatch(line)
        if m:
            owner,pid,status=values(m)
            require(owner==1 and pid not in reaps,"Foreign or duplicate PID1 collection")
            reaps[pid]=(at,status)
            continue
        require(False,"Unexpected managed adoption event: "+repr(line))
    base=[("snap",4,0),("snap",0,0),("snap",1,0),("snap",2,0),("PARENT_REAP",0),
          ("WAIT",1),("GONE",1),("GO",1),("snap",1,1),("snap",2,1),
          ("WAIT",2),("GONE",2),("GO",2),("snap",1,2),("WAIT",3),("GONE",3),("GO",3)]
    roles=range(COVER_FIRST,COVER_FIRST+len(apics)+2) if len(apics)>1 else range(0)
    workers=len(roles)
    coverage=[]
    if workers:
        coverage=[("COVER_BEGIN",workers)]+[("snap",role,0) for role in roles]+[("COVER_PARENT",0)]
        coverage += [("snap",role,step) for step in range(1,COVER_ROUNDS+1) for role in roles]
        coverage += [("WAIT",4)]+[("GONE",4)]*workers+[("GO",4)]
    require([a[0] for a in actions]==base+coverage+[("DONE",0)],
            "Missing, reordered or interactive managed adoption evidence")
    # Exact action order establishes keys before indexing.
    positions={key:(at,pid) for key,at,pid in actions if key!=("GONE",4)}
    runner=snaps[4,0][1]["pid"]
    parent=snaps[0,0][1]["pid"]
    zombie=snaps[0,0][1]["aux"]
    live,pulse=(snaps[r,0][1]["pid"] for r in (1,2))
    pids=[runner,parent,zombie,live,pulse]
    require(pids==sorted(set(pids)) and runner>max(set(prior)|{1,service}) and
            snaps[4,0][1]["parent"]==service and snaps[0,0][1]["parent"]==runner,
            "Foreign managed adoption controller or replayed child")
    require(positions["PARENT_REAP",0][1]==parent and positions["DONE",0][1]==runner,
            "Wrong collected parent or completion identity")

    def progresses(previous,s):
        return (0<=s["moves"]-previous["moves"]<=s["total"]-previous["total"] and
                (s["apic"]==previous["apic"] or s["moves"]>previous["moves"]))

    for role,pid,steps in ((1,live,3),(2,pulse,2)):
        previous=None
        for step in range(steps):
            s=snaps[role,step][1]
            require(s["pid"]==pid and s["parent"]==(parent if step==0 else 1),
                    "Child lost identity or did not adopt to PID1")
            if previous:
                require(progresses(previous,s),"Inconsistent adoption migration")
            previous=s
    expected={runner:0,parent:0,zombie:57,pulse:58,live:59}
    collected={zombie:57,pulse:58,live:59}
    if workers:
        cover_parent=positions["COVER_BEGIN",workers][1]
        cover_pids=[snaps[role,0][1]["pid"] for role in roles]
        require([cover_parent,*cover_pids]==sorted(set([cover_parent,*cover_pids])) and cover_parent>pulse,
                "Foreign or reused coverage family")
        pids += [cover_parent,*cover_pids]
        expected.update({cover_parent:0,**{pid:60+i for i,pid in enumerate(cover_pids)}})
        collected.update({pid:60+i for i,pid in enumerate(cover_pids)})
    require(set(exits)==set(expected) and set(reaps)==set(collected) and
            all(exits[pid][2]==status for pid,status in expected.items()) and
            all(reaps[pid][1]==status and exits[pid][0]<reaps[pid][0]
                for pid,status in collected.items()),"Missing actual natural exit or PID1 collection status")
    require(len({exits[pid][1] for pid in (runner,parent,zombie,live,pulse)})==5,
            "Aliased live adoption address spaces")
    require(exits[zombie][0]<snaps[0,0][0] and
            snaps[2,0][0]<exits[parent][0]<positions["PARENT_REAP",0][0] and
            exits[parent][0]<reaps[zombie][0],
            "Missing pre-adoption zombie and actual intermediate parent exit")
    for step,pid in ((1,zombie),(2,pulse),(3,live)):
        wait,wait_pid=positions["WAIT",step]
        gone,gone_pid=positions["GONE",step]
        go,go_pid=positions["GO",step]
        require(wait_pid==gone_pid==go_pid==pid and wait<gone<go and
                exits[pid][0]<gone,"Missing actual post-collection PID probe")
    require(positions["GO",1][0]<exits[pulse][0] and
            positions["GO",2][0]<exits[live][0] and
            snaps[1,1][0]<positions["GONE",2][0]<snaps[1,2][0],
            "Live adoptee did not survive distinct actual collections")
    witnesses=[snaps[1,2][1]]
    if workers:
        require(positions["COVER_PARENT",0][1]==positions["WAIT",4][1]==
                positions["GO",4][1]==cover_parent and
                max(snaps[role,0][0] for role in roles)<exits[cover_parent][0]<
                positions["COVER_PARENT",0][0] and
                len({exits[pid][1] for pid in [runner,cover_parent,*cover_pids]})==workers+2,
                "Coverage parent exit or live address-space alias")
        probes=[(at,pid) for key,at,pid in actions if key==("GONE",4)]
        require([pid for _,pid in probes]==cover_pids and
                all(max(snaps[role,COVER_ROUNDS][0] for role in roles)<exits[pid][0]<at and
                    positions["WAIT",4][0]<at<positions["GO",4][0] for at,pid in probes),
                "Coverage collection not established after final real samples")
        by_cpu={cpu:{} for cpu in apics}
        for role,pid in zip(roles,cover_pids):
            previous=None
            for step in range(COVER_ROUNDS+1):
                s=snaps[role,step][1]
                require(s["pid"]==pid and s["parent"]==(cover_parent if step==0 else 1),
                        "Invalid coverage adoption identity")
                if previous:
                    require(progresses(previous,s),"Invalid coverage migration")
                    by_cpu[s["apic"]][pid]=s
                previous=s
        matched={}
        def assign(cpu,seen):
            for pid in sorted(by_cpu[cpu]):
                if pid in seen:
                    continue
                seen.add(pid)
                if pid not in matched or assign(matched[pid],seen):
                    matched[pid]=cpu
                    return True
            return False
        require(all(assign(cpu,set()) for cpu in sorted(apics)),
                "Missing distinct managed post-adoption CPU witnesses")
        witnesses=[by_cpu[cpu][pid] for pid,cpu in sorted(matched.items(),key=lambda x:x[1])]
    require(positions["DONE",0][0]<exits[runner][0] and
            all(at<exits[runner][0] for pid,(at,_,_) in exits.items() if pid!=runner),
            "Controller exited before adopted children completed naturally")
    return {"contract":MANAGED_CONTRACT,"runner_pid":runner,"service_pid":service,
            "runner_cr3":exits[runner][1],"covered_apics":sorted(apics),"witnesses":witnesses,
            "natural_exits":[{"pid":pid,"cr3":exits[pid][1],"status":status} for pid,status in expected.items()],
            "normal_collections":[{"pid":pid,"status":status} for pid,status in collected.items()]},set(pids)
