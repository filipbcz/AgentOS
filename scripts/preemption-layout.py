"""Derive runtime preemption layout from the exact canonical linked kernel.

No guest execution or fixed Rust offsets. Historical proof.py remains unchanged.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def one(values, description):
    require(len(values) == 1, "Missing/ambiguous " + description)
    return values[0]


class Dwarf:
    def __init__(self, text):
        self.nodes = {}
        stack = []
        for line in text.splitlines():
            match = re.match(r"\s*<(\d+)><([0-9a-f]+)>: Abbrev Number: \d+(?: \(DW_TAG_(\w+)\))?", line)
            if match:
                level, address, tag = int(match[1]), int(match[2], 16), match[3]
                del stack[level:]
                if tag:
                    require(level == len(stack) and address not in self.nodes, "Malformed DWARF tree")
                    node = {"tag": tag, "children": [], "parent": stack[-1] if stack else None}
                    self.nodes[address] = node
                    if stack:
                        self.nodes[stack[-1]]["children"].append(address)
                    stack.append(address)
                continue
            if stack:
                attr = re.match(r"\s*<[0-9a-f]+>\s+DW_AT_(name|type|byte_size|data_member_location|count|upper_bound|lower_bound|discr|discr_value|discr_list)\s*:\s*(.*)", line)
                if attr:
                    key, value = attr.groups()
                    self.nodes[stack[-1]][key] = value.split("): ")[-1] if key == "name" else value

    def number(self, node, key):
        value = self.nodes[node].get(key, "")
        require(re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", value) is not None,
                "Nonconstant/missing DWARF " + key)
        return int(value, 16 if value.startswith("0x") else 10)

    def ref(self, node, key="type"):
        value = self.nodes[node].get(key, "")
        require(re.fullmatch(r"<0x[0-9a-fA-F]+>", value) is not None, "Missing DWARF reference " + key)
        target = int(value[3:-1], 16)
        require(target in self.nodes, "Unresolved DWARF reference")
        return target

    def children(self, node, tag):
        return [n for n in self.nodes[node]["children"] if self.nodes[n]["tag"] == tag]

    def array(self, node):
        require(self.nodes[node]["tag"] == "array_type", "Expected actual array")
        sub = one(self.children(node, "subrange_type"), "array dimension")
        require(self.number(sub, "lower_bound") == 0, "Unexpected array lower bound")
        count = self.number(sub, "count") if "count" in self.nodes[sub] else self.number(sub, "upper_bound") + 1
        require(count > 0, "Invalid array length")
        return count, self.ref(node)

    def size(self, node):
        if self.nodes[node]["tag"] == "array_type":
            count, item = self.array(node)
            return count * self.size(item)
        return self.number(node, "byte_size")

    def member(self, node, name):
        m = one([m for m in self.children(node, "member") if self.nodes[m].get("name") == name], name)
        off, typ = self.number(m, "data_member_location"), self.ref(m)
        require(off + self.size(typ) <= self.size(node), "Member outside owner: " + name)
        return off, typ

    def field(self, node, name, width):
        off, typ = self.member(node, name)
        require(self.size(typ) == width, "Unexpected field width: " + name)
        return off

    def atomic(self, node, name, width):
        off, typ = self.member(node, name)
        for field in ("v", "value"):
            delta, child = self.member(typ, field)
            require(delta == 0 and self.size(child) == self.size(typ) == width, "Unexpected atomic wrapper")
            typ = child
        return off

    def option(self, node):
        part = one(self.children(node, "variant_part"), "Option variant part")
        discr = self.ref(part, "discr")
        off, width = self.number(discr, "data_member_location"), self.size(self.ref(discr))
        require(width in (1, 2, 4, 8) and off + width <= self.size(node), "Invalid discriminant")
        variants = {}
        for variant in self.children(part, "variant"):
            m = one(self.children(variant, "member"), "Option variant member")
            label = self.nodes[m].get("name")
            require(label in ("Some", "None") and label not in variants and "discr_list" not in self.nodes[variant], "Unsupported Option variant")
            variants[label] = self.number(variant, "discr_value") if "discr_value" in self.nodes[variant] else None
            if label == "Some":
                delta, payload = self.member(self.ref(m), "__0")
                value = self.number(m, "data_member_location") + delta
        require(set(variants) == {"None", "Some"} and variants["None"] != variants["Some"] and value + self.size(payload) <= self.size(node), "Incomplete Option layout")
        return dict(size=self.size(node), discr=off, width=width, value=value, **variants), payload

    def qualified(self, node):
        names = [self.nodes[node].get("name", "")]
        parent = self.nodes[node]["parent"]
        while parent is not None and self.nodes[parent]["tag"] == "namespace":
            names.insert(0, self.nodes[parent]["name"])
            parent = self.nodes[parent]["parent"]
        return "::".join(names)

    def agreed(self, name, extract):
        values = [extract(n) for n, v in self.nodes.items() if v["tag"] == "structure_type" and
                  v.get("name") == name.rsplit("::", 1)[-1] and "byte_size" in v and self.qualified(n) == name]
        require(values and all(x == values[0] for x in values), "Missing/conflicting DWARF layout: " + name)
        return values[0]


def layout_from_dwarf(text):
    d = Dwarf(text)

    def task_layout(task):
        process_off, option = d.member(task, "process")
        process_option, process = d.option(option)
        stack_off, stack = d.member(task, "stack")
        frames_off, frames = d.member(stack, "fFrames")
        data_pages, frame_type = d.array(frames)
        require(d.size(frame_type) == 8 and data_pages > 0, "Wrong kernel stack geometry")
        space_off, space = d.member(process, "space")
        status_off, status = d.member(process, "status")
        status_option, status_value = d.option(status)
        require(d.size(status_value) == 8, "Invalid exit status size")
        return dict(size=d.size(task), context=d.field(task, "context", 8), runnable=d.field(task, "runnable", 1),
                    ran=d.field(task, "fHasRun", 1), moves=d.field(task, "fMigrations", 8),
                    stack_base=stack_off+d.field(stack, "fBase", 8), stack_pages=data_pages,
                    stack_frames=stack_off+frames_off, process=dict(offset=process_off, **process_option),
                    process_layout=dict(size=d.size(process), pid=d.field(process, "pid", 8), parent=d.field(process, "parent", 8),
                        cr3=space_off+d.field(space, "root", 8), status=dict(offset=status_off, **status_option)))

    def slots(node, name):
        off, arr = d.member(node, name)
        count, item = d.array(arr)
        opt, task = d.option(item)
        return dict(offset=off, count=count, option=opt), task_layout(task)

    def cpu_layout(cpu):
        off, cell = d.member(cpu, "queue")
        delta, queue = d.member(cell, "value")
        require(delta == 0 and d.size(queue) == d.size(cell), "Queue wrapper changed")
        slots_off, owner = d.member(queue, "tasks")
        inline, task = slots(owner, "fInline")
        indices = {}
        for name in ("current", "fRetiring"):
            index_off, index = d.member(queue, name)
            opt, value = d.option(index)
            require(d.size(value) == 8, "Invalid task index size")
            indices[name] = dict(offset=index_off, **opt)
        require(d.size(cpu) <= 4096, "CPU outside its allocation")
        return dict(cpu=dict(size=d.size(cpu), self_address=d.field(cpu, "self_address", 8), apic=d.field(cpu, "expected_id", 4),
                        irq=d.atomic(cpu, "runtime_timer_irqs", 8), lock=d.atomic(cpu, "fQueueLocked", 1),
                        ready=d.atomic(cpu, "fRuntimeReady", 1), queue=off),
                    queue=dict(size=d.size(queue), active=d.field(queue, "active", 1), slots=slots_off,
                               head=d.field(owner, "fHead", 8), inline=inline, **indices), task=task)

    def page_layout(page):
        values, task = slots(page, "fSlots")
        require(d.size(page) <= 4096, "Task page exceeds its allocation")
        return dict(size=d.size(page), next=d.field(page, "fNext", 8), slots=values), task

    def context_layout(ctx):
        result = dict(size=d.size(ctx), fx=d.field(ctx, "fx", 512), registers=d.field(ctx, "registers", 120),
                      **{name:d.field(ctx, name, 8) for name in ("rip", "cs", "flags", "rsp", "ss")})
        require(result == dict(size=672, fx=0, registers=512, rip=632, cs=640, flags=648, rsp=656, ss=664), "Wrong architectural trap frame")
        return result

    result = d.agreed("main::smp::Cpu", cpu_layout)
    page, task = d.agreed("main::scheduler::TaskPage", page_layout)
    require(task == result["task"] and page["slots"]["option"] == result["queue"]["inline"]["option"], "Inline and overflow task layouts disagree")
    result.update(page=page, context=d.agreed("main::scheduler::Context", context_layout))
    return result


def word(raw, offset, width=8):
    require(0 <= offset <= len(raw)-width, "Truncated raw field")
    return int.from_bytes(raw[offset:offset+width], "little")


def option(raw, opt):
    start = opt.get("offset", 0)
    require(0 <= start <= len(raw)-opt["size"], "Truncated Option")
    raw = raw[start:start+opt["size"]]
    value = word(raw, opt["discr"], opt["width"])
    if value == opt["None"] or opt["None"] is None and value != opt["Some"]:
        return None
    require(opt["Some"] is None or value == opt["Some"], "Invalid Option discriminant")
    return raw[opt["value"]:]


def task_slot(layout, cpu, pages, index, ram):
    """Read a live slot from raw stopped CPU/page captures, not a guessed index."""
    c, q, page = (layout[k] for k in ("cpu", "queue", "page"))
    require(len(cpu) == c["size"] and type(index) is int and index >= 0, "Invalid CPU/slot")
    queue = cpu[c["queue"]:c["queue"]+q["size"]]
    owner = queue[q["slots"]:]
    def get(raw, slots, i):
        opt = slots["option"]
        start = slots["offset"] + i*opt["size"]
        value = option(raw[start:start+opt["size"]], opt)
        return None if value is None else value[:layout["task"]["size"]]
    if index < q["inline"]["count"]:
        return get(owner, q["inline"], index)
    index -= q["inline"]["count"]
    address = word(owner, q["head"])
    seen = set()
    while address:
        require(address % 4096 == 0 and 0 < address <= ram-4096 and address not in seen, "Invalid task page chain")
        seen.add(address)
        require(address in pages and len(pages[address]) == page["size"], "Missing raw task page")
        raw = pages[address]
        if index < page["slots"]["count"]:
            return get(raw, page["slots"], index)
        index -= page["slots"]["count"]
        address = word(raw, page["next"])
    raise ValueError("Task index outside captured pages")


def live_context(layout, task, address, context, windows, tags, iterations, ram):
    """Decode actual live userspace IRQ context, not an exit or synthetic return."""
    t, c = layout["task"], layout["context"]
    require(task is not None and len(task)==t["size"] and len(context)==c["size"] and
            word(task,t["runnable"],1)==word(task,t["ran"],1)==1,"Not a live, already-run task")
    p=option(task,t["process"])
    pl=t["process_layout"]
    require(p is not None and len(p)>=pl["size"] and option(p,pl["status"]) is None,"Not a live user process")
    base=word(task,t["stack_base"])
    n=t["stack_pages"]
    stack_frames=[word(task,t["stack_frames"]+8*i) for i in range(n)]
    require(len(set(stack_frames))==n and all(0<f<=ram-4096 and f%4096==0 for f in stack_frames),"Invalid physical stack ownership")
    # Architectural guarded-stack pool; stack size is obtained from the ELF.
    require(0xffff800000000000<base<0xffff800000000000+4096*(n+2)*4096 and
            (base-0xffff800000000000)%((n+2)*4096)==4096 and
            word(task,t["context"])==address==base+n*4096-c["size"],"Context outside its owned guarded stack")
    rip,cs,flags,sp,ss=(word(context,c[k]) for k in ("rip","cs","flags","rsp","ss"))
    require(cs==0x33 and ss==0x2b and flags&0x200 and 0<sp<1<<47,"Not an interrupted user context")
    label=one([label for label,pcs in windows.items() if rip in pcs],"exact syscall-free worker window")
    a,b=tags[label]
    regs,fx=c["registers"],c["fx"]
    # Architectural push/FXSAVE order, checked separately against trap ABI.
    remaining=word(context,regs+13*8)
    require(0<=remaining<=iterations and word(context,regs+7*8)==a and word(context,regs+8)==b and
            context[fx+160:fx+176]==a.to_bytes(8,"little")+b.to_bytes(8,"little") and
            context[fx+400:fx+416]==b.to_bytes(8,"little")+a.to_bytes(8,"little"),"Wrong GPR/XMM sentinel or loop count")
    pid,parent,cr3=(word(p,pl[k]) for k in ("pid","parent","cr3"))
    require(pid>parent>0 and 0<cr3<=ram-4096 and cr3%4096==0,"Invalid process identity")
    return dict(label=label,pid=pid,parent=parent,cr3=cr3,address=address,remaining=remaining,
                moves=word(task,t["moves"]),context=context.hex())


def switch_pair(layout,cpu,pages,row,windows,tags,iterations,ram):
    """A single real timer return pair; full per-CPU IRQ-chain proof is separate."""
    c,q=layout["cpu"],layout["queue"]
    require(len(cpu)==c["size"] and word(cpu,c["self_address"])==row["gs_base"] and
            word(cpu,c["apic"],4)==row["apic"] and word(cpu,c["irq"])==row["irq"]>0 and
            word(cpu,c["lock"],1)==0 and word(cpu,c["ready"],1)==1 and row["eflags"]&0x200==0,
            "Wrong stopped CPU identity or runtime state")
    queue=cpu[c["queue"]:c["queue"]+q["size"]]
    require(word(queue,q["active"],1)==1,"Inactive queue")
    current,retiring=(option(queue,q[key]) for key in ("current","fRetiring"))
    require(current is not None and retiring is not None,"No actual local task switch")
    nxt,prev=word(current,0),word(retiring,0)
    require(nxt!=prev and row["rsp"]!=row["rax"],"No distinct context switch")
    a,b=(live_context(layout,task_slot(layout,cpu,pages,index,ram),row[reg],bytes.fromhex(row[key]),windows,tags,iterations,ram)
         for index,reg,key in ((prev,"rsp","out_context"),(nxt,"rax","next_context")))
    require(a["pid"]!=b["pid"] and a["label"]!=b["label"] and a["parent"]==b["parent"] and
            a["cr3"]!=b["cr3"] and row["cr3"]==b["cr3"] and row["rsp"]==a["address"] and row["rax"]==b["address"],
            "Wrong outgoing/incoming competitor or installed CR3")
    return a,b


def timer_sites(elf, rx):
    data = elf.read_bytes()
    wanted = ("timer_gate", "serial_gate", "timer_interrupt", "restore_context", "finish_context_switch",
              "main::smp::gCpus", "main::smp::gOnlineCount", "main::smp::gRuntimeEnabled")
    found = {key:[] for key in wanted}
    for line in subprocess.check_output(["nm", "-n", "-S", "-C", str(elf)], text=True).splitlines():
        row = line.split(maxsplit=3)
        if len(row) == 3 and row[2] in found:
            found[row[2]].append((int(row[0],16),0))
        elif len(row) == 4 and row[3] in found:
            found[row[3]].append((int(row[0],16),int(row[1],16)))
    symbols = {key:one(rows,key) for key,rows in found.items()}
    def bytes_at(address, size):
        delta = address-rx["va"]
        require(0 <= delta <= rx["filesz"]-size,"Instruction outside signed executable bytes")
        return data[rx["offset"]+delta:rx["offset"]+delta+size]
    start, end = symbols["timer_gate"][0], symbols["serial_gate"][0]
    disasm = subprocess.check_output(["objdump","-d","--insn-width=16",f"--start-address={start}",f"--stop-address={end}",str(elf)],text=True)
    rows = []
    for line in disasm.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s+)+)(.*)$",line)
        if m:
            address, raw = int(m[1],16), bytes.fromhex(m[2])
            require(raw == bytes_at(address,len(raw)),"Disassembly differs from actual ELF")
            rows.append((address,raw,m[3]))
    i = one([i for i,(_,_,op) in enumerate(rows) if re.search(r"\bcall\s+.*<timer_interrupt>",op)],"real timer call")
    require(i+1 < len(rows),"Missing timer return")
    call, raw, _ = rows[i]
    site, jump, op = rows[i+1]
    require(len(raw)==5 and raw[0]==0xe8 and call+5+int.from_bytes(raw[1:],"little",signed=True)==symbols["timer_interrupt"][0] and site==call+5,"Wrong timer call encoding")
    require(re.search(r"\bjmp\s+.*<restore_context>",op) and ((jump[0],len(jump)) in ((0xe9,5),(0xeb,2))) and site+len(jump)+int.from_bytes(jump[1:],"little",signed=True)==symbols["restore_context"][0],"Wrong timer restore encoding")
    roster,count,runtime = (symbols[name] for name in wanted[-3:])
    require(0 < roster[1] <= 4096 and roster[1]%8==0 and count[1]==8 and runtime[1]==1,"Wrong runtime globals")
    return dict(site=site, call=call, call_bytes=raw.hex(), site_bytes=jump.hex(), symbols={k:list(v) for k,v in symbols.items()})


def prepare(build):
    spec = importlib.util.spec_from_file_location("kernel_debug",Path(__file__).with_name("kernel-debug.py"))
    debug = importlib.util.module_from_spec(spec); spec.loader.exec_module(debug)
    receipt = json.loads((build/"build-provenance.json").read_text())
    link_path = build/"debug/kernel-link.json"
    link = debug.verify_signed(build)
    require(receipt["source_clean"] is True and receipt["kernel_link"] == "canonical-dwarf-split-v1" and
            receipt["kernel_link_sha256"] == hashlib.sha256(link_path.read_bytes()).hexdigest() and link == json.loads(link_path.read_text()),"Wrong canonical signed build")
    stress_contract=receipt.get("boot_stress_contract")
    require(stress_contract in (None,"external-runtime-stress-v1"),"Unknown stress contract")
    if stress_contract is not None:
        binary=(build/"kernel.elf").read_bytes()
        require(not any(marker in binary for marker in (b"AGENTOS FRAME STRESS",b"AGENTOS SCHED APIC=")),
                "Historical boot stress markers linked into the kernel")
        symbols=subprocess.check_output(["nm","-C",str(build/"kernel.elf")],text=True)
        require(not any(name in symbols for name in ("allocation_task","check_preempted_registers","main::stress::")),
                "Historical boot stress code linked into the kernel")
    full = build/"debug/kernel.full.elf"
    layout = layout_from_dwarf(subprocess.check_output(["readelf","--debug-dump=info",str(full)],text=True,env=dict(os.environ,LC_ALL="C")))
    rx = one([p for p in link["segments"] if p["kind"]==1 and p["flags"]==5],"RX segment")
    return dict(contract="preemption-layout-v1", boot_stress_contract=stress_contract, source_commit=receipt["source_commit"],source_tree=receipt["source_tree"],
                kernel_sha256=link["distribution_sha256"],full_sha256=link["full_sha256"],signed_sha256=link["signed_sha256"],
                rx=rx,layout=layout,sites=timer_sites(build/"kernel.elf",rx))


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    proof=prepare(args.build)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    print("Verified canonical preemption layout:",json.dumps(proof,sort_keys=True))
