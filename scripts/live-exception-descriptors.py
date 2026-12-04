"""Read-only live IDT/GDT proof against the exact signed kernel ELF.

No exception is injected here: the existing terminal NMI test remains separate.
The monitor pauses only after the normal keyboard session has completed.
"""
import hashlib
import re
import struct

CONTRACT = "live-exception-descriptors-v1"
PAGE = 4096
RAM = 256 * 1024 * 1024
IRQS = {0xe0:"timer_gate",0xe1:"serial_gate",0xe2:"keyboard_gate",
        0xe3:"reschedule_gate",0xe4:"msi_gate",0xe5:"msix_gate",0xff:"spurious_gate"}
GATES = set(range(32)) | set(IRQS)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def signed_layout(debug, elf):
    # Use the named symbols and signed relative vector table, never a guessed
    # ISR address or a fixed load address. The caller verified the PE payload.
    _, segments, _, _, symbols = debug.parse(elf)
    rx = [p for p in segments if p[0:2] == (1,5)]
    ro = [p for p in segments if p[0:2] == (1,4)]
    require(len(rx)==len(ro)==1 and rx[0][3]==0, "Unexpected signed RX/RO segments")
    rx,ro=rx[0],ro[0]
    def symbol(name):
        values=[v for n,_,_,_,v,_ in symbols if n==name]
        require(len(values)==1,"Missing or ambiguous signed symbol: "+name)
        return values[0]
    table=symbol("vectors")
    require(ro[3]<=table and table+128<=ro[3]+ro[5],"Vector table outside signed RO")
    pos=ro[2]+table-ro[3]
    offsets={i:table+v for i,v in enumerate(struct.unpack_from("<32i",elf,pos))}
    offsets.update({i:symbol(name) for i,name in IRQS.items()})
    require(set(offsets)==GATES and len(set(offsets.values()))==len(GATES) and
            all(rx[3]<=v<rx[3]+rx[5] for v in offsets.values()),
            "Invalid signed exception/IRQ targets")
    return offsets,elf[rx[2]:rx[2]+rx[5]]


def register_tables(dump,index):
    def one(pattern):
        matches=re.findall(pattern,dump,re.MULTILINE)
        require(len(matches)==1,"Incomplete/ambiguous live descriptor registers")
        return matches[0]
    require(one(r"^CPU#(\d+)\r?$")==str(index),"Foreign actual CPU register dump")
    gdt,glimit=(int(v,16) for v in one(r"^GDT= +([0-9a-fA-F]{16}) ([0-9a-fA-F]{8})\r?$"))
    idt,ilimit=(int(v,16) for v in one(r"^IDT= +([0-9a-fA-F]{16}) ([0-9a-fA-F]{8})\r?$"))
    selector,tss,tlimit=(int(v,16) for v in one(r"^TR *=([0-9a-fA-F]{4}) ([0-9a-fA-F]{16}) ([0-9a-fA-F]{8}) [0-9a-fA-F]{8}(?: [^\r\n]*)?\r?$"))
    require(glimit==55 and ilimit==4095 and selector==24 and tlimit==103 and
            gdt>=PAGE and idt>=PAGE and gdt%PAGE==idt%PAGE==0 and
            max(gdt,idt)+PAGE<=RAM and gdt!=idt and tss==gdt+64,
            "Invalid live GDT/IDT/TR geometry")
    return dict(gdt=gdt,idt=idt,tss=tss)


def verify_tables(offsets,rx,state,read):
    """read(index, address, size, name) returns actual virtual memory bytes."""
    require(len(state) in (1,2) and {v["cpu_index"] for v in state}==set(range(len(state))),
            "Incomplete actual CPU descriptor roster")
    require(set(offsets)==GATES and len(set(offsets.values()))==len(GATES) and
            len(rx)>0 and all(0<=v<len(rx) for v in offsets.values()),"Invalid RX target layout")
    base=None
    owned=set()
    stacks=set()
    result=[]
    def exact(index,address,size,name):
        value=read(index,address,size,name)
        require(len(value)==size,"Truncated actual "+name)
        return value
    for row in sorted(state,key=lambda v:v["cpu_index"]):
        index=row["cpu_index"]
        regs=register_tables(row["registers"],index)
        gdt,idt,tss=(regs[key] for key in ("gdt","idt","tss"))
        require(not {gdt,idt}&owned,"Aliased CPU descriptor pages")
        owned.update((gdt,idt))
        gates=exact(index,idt,PAGE,"idt")
        gdt_raw=exact(index,gdt,56,"gdt")
        task=exact(index,tss,104,"tss")
        slots=struct.unpack("<7Q",gdt_raw)
        require(slots[0]==0 and slots[1:3]==(0x00af9b000000ffff,0x00cf93000000ffff) and
                slots[5:]==(0x00cff3000000ffff,0x00affb000000ffff),"Wrong actual GDT selectors")
        descriptor=103|((tss&0xffffff)<<16)|(0x8b<<40)|(((tss>>24)&255)<<56)
        require(slots[3]==descriptor and slots[4]==tss>>32,"Wrong busy TSS descriptor")
        ist1,ist2=struct.unpack_from("<QQ",task,36)
        require(ist1!=ist2 and not {ist1,ist2}&stacks and
                all(0xffff800000000000 < v < 0xffff800006000000 and v%PAGE==0
                    for v in (ist1,ist2)) and struct.unpack_from("<H",task,102)[0]==104,
                "Invalid or shared emergency TSS stack")
        stacks.update((ist1,ist2))
        for vector in range(256):
            low,selector,ist,attributes,mid,high,reserved=struct.unpack_from("<HHBBHII",gates,16*vector)
            if vector not in GATES:
                require(not any((low,selector,ist,attributes,mid,high,reserved)),
                        "Unexpected populated IDT gate")
                continue
            require(selector==8 and ist=={2:2,8:1}.get(vector,0) and
                    attributes==0x8e and reserved==0,"Invalid live IDT gate")
            target=low|(mid<<16)|(high<<32)
            candidate=target-offsets[vector]
            if base is None:
                require(candidate>=PAGE and candidate%PAGE==0 and candidate+len(rx)<=RAM,
                        "Invalid live kernel relocation")
                base=candidate
            require(candidate==base,"IDT gate does not target signed handler")
        # Independently anchor the inferred relocation in actual live code on
        # each CPU, including if a common offset was substituted in all gates.
        code=exact(index,base,len(rx),"rx")
        require(code==rx,"Actual handler code differs from signed RX")
        result.append(dict(cpu_index=index,**regs,ist1=ist1,ist2=ist2,
                           idt_sha256=sha(gates),gdt_sha256=sha(gdt_raw),tss_sha256=sha(task),
                           rx_sha256=sha(code)))
    require(all(not base<=v<base+len(rx) for v in owned),"Descriptor aliases kernel text")
    return dict(contract=CONTRACT,result="pass",base=base,gates_per_cpu=len(GATES),
                kernel_rx_sha256=sha(rx),cpus=result)
