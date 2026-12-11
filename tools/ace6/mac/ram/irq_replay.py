"""Host-only PLQ110 GIC audit. Replay selected linked XNU functions on a synthetic GIC.

The model covers only the linked image and the accesses enumerated below. It never
reads device registers, opens a device, executes EFI, or qualifies a boot image.
"""

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import sys

from verify import MachO

PIN = "91eabd953488ccf174c4e640b05163e6af8b52eb0c16ed71d1a805b476e24c18"
D, R, STRIDE, R_SIZE = 0x16000000, 0x16080000, 0x40000, 0x200000
VP, PA, STUB, THREAD = 0xfffffff004000000, 0x900000000, 0xc4800100, 0x43001000
SENTINEL = THREAD + 0x1000
PPI, MASK, U64 = 27, 1 << 27, (1 << 64) - 1
REGISTERS = {
    "MPIDR": (3, 0, 0, 0, 5), "SRE": (3, 0, 12, 12, 5),
    "AP1R0": (3, 0, 12, 9, 0), "PMR": (3, 0, 4, 6, 0),
    "BPR1": (3, 0, 12, 12, 3), "IGRPEN1": (3, 0, 12, 12, 7),
    "IAR1": (3, 0, 12, 12, 0), "EOIR1": (3, 0, 12, 12, 1),
    "DIR": (3, 0, 12, 11, 1), "CNTV_CTL": (3, 3, 14, 3, 1),
}
RD = {
    (0x8, 8): "TYPER", (0x14, 4): "WAKER", (0x10080, 4): "IGROUPR0",
    (0x10d00, 4): "IGRPMODR0", (0x10400 + PPI, 1): "IPRIORITYR27",
    (0x10100, 4): "ISENABLER0",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sysregs():
    out = {}
    for name, (op0, op1, crn, crm, op2) in REGISTERS.items():
        enc = op0 << 19 | op1 << 16 | crn << 12 | crm << 8 | op2 << 5
        for read in (False, True):
            out[(0xd5200000 if read else 0xd5000000) | enc] = (name, read)
    return out


SYS = sysregs()


class Model:
    """Strict single-core register model. Device-specific RAZ/WI is not modeled."""

    def __init__(self, split=False, incompatible=False):
        self.split = split
        self.sys = dict(MPIDR=0x80000000, SRE=1, AP1R0=8 if incompatible else 0,
                        PMR=0xf8, BPR1=3, IGRPEN1=0, CNTV_CTL=2)
        self.rd = dict(TYPER=0x10, WAKER=6 if incompatible else 0, IGROUPR0=0x20 | MASK,
                       IGRPMODR0=0x40, IPRIORITYR27=0x80, ISENABLER0=0x20)
        self.ctlr = 0 if incompatible else 0x12
        self.spi_enabled = {48, 49, 82}
        self.pending = set()
        self.active = set()
        self.running = set()
        self.events = []

    def snapshot(self):
        return dict(redistributor=dict(self.rd), distributor_ctlr=self.ctlr,
                    cpu_interface=dict(self.sys), enabled_spi=sorted(self.spi_enabled),
                    pending=sorted(self.pending), active=sorted(self.active),
                    running=sorted(self.running))

    def read(self, bank, off, size):
        if bank == "R" and size == 4 and off in (8, 12):
            # Unicorn splits the linked 64-bit MMIO load into two callbacks.
            key = "TYPER.low" if off == 8 else "TYPER.high"
            value = (self.rd["TYPER"] >> (32 if off == 12 else 0)) & 0xffffffff
        elif bank == "R" and (off, size) in RD:
            key = RD[off, size]
            value = self.rd[key]
        elif bank == "D" and (off, size) == (0, 4):
            key, value = "CTLR", self.ctlr
        else:
            raise ValueError(f"unmodeled {bank} read at {off:#x}/{size}")
        self.events.append(["read", bank, key, value])
        return value

    def write(self, bank, off, size, value):
        if bank == "R" and (off, size) in RD and RD[off, size] != "TYPER":
            key = RD[off, size]
            if key == "WAKER":
                # The synthetic RD wakes immediately when ProcessorSleep is cleared.
                self.rd[key] = value & ~4 if not value & 2 else value
            elif key == "ISENABLER0":
                self.rd[key] |= value
            else:
                self.rd[key] = value
        elif bank == "D" and (off, size) == (0, 4):
            key, self.ctlr = "CTLR", value
        elif bank == "D" and size == 4 and 0x184 <= off < 0x200 and off % 4 == 0:
            word = (off - 0x180) // 4
            key = f"ICENABLER{word}"
            self.spi_enabled.difference_update(word * 32 + n for n in range(32) if value >> n & 1)
        else:
            raise ValueError(f"unmodeled {bank} write at {off:#x}/{size}")
        self.events.append(["write", bank, key, value])

    def system(self, name, read, value=0):
        if read:
            require(name in self.sys, f"unexpected or acknowledging read of {name}")
            value = self.sys[name]
        elif name in ("EOIR1", "DIR"):
            intid = value & 0xffffff
            require(intid in self.active, "ending an interrupt not active in the model")
            if name == "EOIR1":
                require(intid in self.running, "priority drop without matching synthetic IAR")
                self.running.remove(intid)
            if name == "DIR" or not self.split:
                self.active.remove(intid)
        else:
            require(name in self.sys and name != "MPIDR", f"unmodeled system write {name}")
            self.sys[name] = value
        self.events.append(["read" if read else "write", "SYS", name, value])
        return value


def symbol(m, name):
    vals = m.syms.get(name, ())
    require(len(vals) == 1, "missing or ambiguous symbol " + name)
    return next(iter(vals))


def stages(m):
    start, body = m.body("_arm_init")
    sites = {}
    targets = {symbol(m, n): n for n in ("_PE_init_cpu", "_loader_checkpoint",
                                          "_PE_create_console", "_fiq_context_init", "_machine_startup")}
    for i, (op,) in enumerate(struct.iter_unpack("<I", body)):
        if op >> 26 != 0x25:
            continue
        off = op & 0x3ffffff
        target = start + 4 * (i + off - ((1 << 26) if off & (1 << 25) else 0))
        name = targets.get(target)
        if name == "_loader_checkpoint":
            prev, = struct.unpack_from("<I", body, (i - 1) * 4)
            require(prev & 0xffe0001f == 0x52800000, "unexpected checkpoint immediate")
            name = "CP" + str(prev >> 5 & 0xffff)
        if name:
            require(name not in sites, "nonunique boot stage " + name)
            sites[name] = start + i * 4
    order = ("CP10", "_PE_create_console", "CP20", "_PE_init_cpu", "_fiq_context_init", "CP21", "_machine_startup")
    require(all(sites[a] < sites[b] for a, b in zip(order, order[1:])), "boot CPU stage order changed")
    require("_pe_init_fiq" in m.edges("_PE_init_cpu") and
            m.edges("_pe_init_fiq") == {"_gic_v3_irq_cpu_init"}, "GIC setup call path changed")
    require(m.edges("_loader_checkpoint") == {"_loader_jump"} and
            m.edges("_loader_jump") == {"_loader_jump.cold.1"} and
            m.edges("_loader_jump.cold.1") == {"_gic_v3_irq_quiesce"} and
            m.edges("_gic_v3_irq_quiesce") == {"_cpu_number"}, "return targets changed")
    return {name: hex(sites[name]) for name in order}



def fdt_geometry(path):
    # Use the existing size-bounded parser when invoked as a separate CLI.
    helpers = str(Path(__file__).resolve().parents[2])
    if helpers not in sys.path:
        sys.path.insert(0, helpers)
    from hardware import parse_fdt, read_bounded
    nodes, _ = parse_fdt(read_bounded(path, 16 << 20))
    return validate_nodes(nodes)


def validate_nodes(nodes):
    def one(compatible):
        found = [(p, n) for p, n in nodes.items()
                 if compatible in n.get("compatible", b"").split(b"\0")]
        require(len(found) == 1, "missing or ambiguous compatible " + compatible.decode())
        return found[0]

    def words(node, key, pattern):
        raw = node.get(key, b"")
        require(len(raw) == struct.calcsize(pattern), "unexpected size for " + key)
        return struct.unpack(pattern, raw)

    gp, gic = one(b"arm,gic-v3")
    tp, timer = one(b"arm,armv8-timer")
    bus = nodes.get("/soc", {})
    require(gp.rpartition("/")[0] == tp.rpartition("/")[0] == "/soc" and
            words(nodes.get("", {}),"#address-cells",">I") == (2,) and
            words(bus,"#address-cells",">I") == words(bus,"#size-cells",">I") == (1,),
            "unexpected bus address encoding")
    require(words(bus,"ranges",">4I") == (0,0,0,0xffffffff) and
            words(gic,"reg",">4I") == (D,0x10000,R,R_SIZE) and
            words(gic,"redistributor-stride",">Q") == (STRIDE,),
            "controller geometry or translation changed")
    for n in (bus, gic, timer):
        require(n.get("status", b"okay\0") in (b"ok\0", b"okay\0"), "disabled interface")
    require(gic.get("interrupt-controller") == b"" and
            words(gic,"#interrupt-cells",">I") == (3,), "invalid GIC specifier format")
    int_parent = timer.get("interrupt-parent", bus.get("interrupt-parent", nodes.get("", {}).get("interrupt-parent")))
    require(len(gic.get("phandle", b"")) == 4 and gic["phandle"] != bytes(4)
            and int_parent == gic["phandle"], "timer interrupt parent mismatch")
    irq = words(timer, "interrupts", ">12I")
    require(irq == (1,13,0xff08, 1,14,0xff08, 1,11,0xff08, 1,10,0xff08), "timer binding mismatch")
    return dict(gicd=hex(D), gicd_size=hex(0x10000), gicr=hex(R), gicr_size=hex(R_SIZE),
                stride=hex(STRIDE), timer_ppi=16 + irq[7], live_registers_read=False)


def segments(m):
    pos = 32
    for _ in range(struct.unpack_from("<I", m.data, 16)[0]):
        cmd, length = struct.unpack_from("<2I", m.data, pos)
        if cmd == 0x19:
            vm, size, off, count = struct.unpack_from("<4Q", m.data, pos + 24)
            if size:
                require(vm % 4096 == size % 4096 == 0 and count <= size and off + count <= len(m.data),
                        "invalid segment geometry")
                yield vm, size, off, count
        pos += length


class Replay:
    def __init__(self, m, model):
        import unicorn as u
        from unicorn import arm64_const as arm
        require(u.__version__ == "2.1.4", "unreviewed Unicorn version")
        self.m, self.model, self.arm = m, model, arm
        self.cpu = c = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
        c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
        self.items = list(segments(m))
        lo, hi = min(x[0] for x in self.items), max(x[0]+x[1] for x in self.items)
        require(0 < hi-lo < 48 << 20, "excessive XNU mapping")
        c.mem_map(lo, hi-lo)
        for vm, _, off, size in self.items:
            if size:
                c.mem_write(vm, m.data[off:off+size])
        c.mem_map(THREAD, 8192)
        c.mem_map(STUB & ~4095, 4096)
        for bank, base, size in [("D", D, 65536), ("R", R, 0x20000)]:
            c.mmio_map(base, size, lambda uc,off,n,b: model.read(b,off,n), bank,
                       lambda uc,off,n,v,b: model.write(b,off,n,v), bank)
        c.reg_write(arm.UC_ARM64_REG_PSTATE, 0x3c5)
        c.reg_write(arm.UC_ARM64_REG_TPIDR_EL1, THREAD)
        c.cpr_write(3, 0, 2, 0, 2, 0x22a51a251a)
        c.reg_write(arm.UC_ARM64_REG_SP, symbol(m, "_intstack_top"))
        self.x = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]
        self.steps = 0
        self.visits = []
        self.functions = {symbol(m,n): n for n in (
            "_gic_v3_irq_cpu_init", "_gic_v3_irq_quiesce", "_cpu_number", "_loader_jump",
            "_loader_jump.cold.1", "_loader_checkpoint", "_ml_get_cpu_count",
            "_ml_install_interrupt_handler", "_kprintf")}
        self.allowed = [(a, a + len(body)) for name in (*self.functions.values(), "_current_thread")
                        for a, body in [m.body(name)]]
        self.handler = symbol(m, "_gic_irq_handler")
        self.registers = {a+i*4: SYS[w & ~31] + (w & 31,) for a,b in self.allowed
                          for i,(w,) in enumerate(struct.iter_unpack("<I", bytes(c.mem_read(a,b-a))))
                          if (w & ~31) in SYS}
        c.hook_add(u.UC_HOOK_CODE, self.step)

    def step(self, c, pc, size, _):
        self.steps += 1
        require(any(a <= pc < b for a,b in self.allowed), f"escaped reviewed function at {pc:#x}")
        name = self.functions.get(pc)
        if name:
            self.visits.append(name)
        if name in ("_ml_get_cpu_count", "_ml_install_interrupt_handler", "_kprintf"):
            if name == "_ml_get_cpu_count":
                c.reg_write(self.x[0], 1)
            if name == "_ml_install_interrupt_handler":
                require([c.reg_read(x) for x in self.x[:5]] == [0,0,0,self.handler,0],
                        "unexpected installer arguments")
            c.reg_write(self.arm.UC_ARM64_REG_PC, c.reg_read(self.x[30]))
        elif pc in self.registers:
            reg, read, x = self.registers[pc]
            value = self.model.system(reg, read, c.reg_read(self.x[x]) if x < 31 else 0)
            if read and x < 31:
                c.reg_write(self.x[x], value)
            c.reg_write(self.arm.UC_ARM64_REG_PC, pc + 4)

    def put(self, name, value, off=0, fmt="Q"):
        self.cpu.mem_write(symbol(self.m,name)+off, struct.pack("<"+fmt, value))

    def get(self, name, off=0):
        return struct.unpack("<Q", bytes(self.cpu.mem_read(symbol(self.m,name)+off,8)))[0]

    def run(self, name, target):
        c, arm = self.cpu, self.arm
        c.reg_write(self.x[30], SENTINEL)
        c.emu_start(symbol(self.m, name), target, count=8000, timeout=2000000)
        require(c.reg_read(arm.UC_ARM64_REG_PC) == target,
                f"{name} failed to reach the expected boundary, PC {c.reg_read(arm.UC_ARM64_REG_PC):#x}")

    def initialize(self):
        # Device-tree lookup and VM mapping are outside this replay. Only the
        # globals populated by that block are seeded. Per-CPU setup still runs.
        for name, value in (("_gicd_base",D), ("_gicr_base",R), ("_gicr_size",R_SIZE), ("_gicr_stride",STRIDE)):
            self.put(name,value)
        require(self.get("_gicr_cpu_base") == 0, "redistributor was already initialized")
        self.run("_gic_v3_irq_cpu_init", SENTINEL)
        require(self.get("_gicr_cpu_base") == R and "_ml_install_interrupt_handler" in self.visits,
                "linked GIC CPU initialization did not finish")

    def checkpoint(self, n):
        slot = symbol(self.m,"_loader_stub_slot")
        require(bytes(self.cpu.mem_read(slot,32)) == b"XNULDRST" + bytes(24), "unexpected stub slot")
        self.cpu.mem_write(slot+8, struct.pack("<3Q", STUB, n, (PA - VP) & U64))
        self.cpu.reg_write(self.x[0], n)
        self.run("_loader_checkpoint", STUB)
        phys = lambda a: a - VP + PA
        abi = [self.cpu.reg_read(x) for x in self.x[:5]]
        require(abi == [phys(symbol(self.m,"_loader_log")), 0, 2, n, 0], "return ABI mismatch")
        l1,l2 = (symbol(self.m,i) for i in ("_loader_l1","_loader_l2"))
        def page(va):
            return struct.unpack("<512Q", bytes(self.cpu.mem_read(va,4096)))
        p1,p2 = page(l1),page(l2)
        leaf = p2[STUB >> 21 & 511]
        require(self.cpu.reg_read(self.arm.UC_ARM64_REG_TTBR0_EL1) == phys(l1) and
                sum(bool(x) for x in p1) == sum(bool(x) for x in p2) == 1 and
                p1[STUB >> 30] == phys(l2) | 3 and (leaf & 3) == 1 and leaf & 1<<10 and
                leaf & 0x0000ffffffe00000 == STUB & ~0x1fffff, "return identity map mismatch")
        return abi


def scenario(m, name, *, initialized=False, split=False, incompatible=False, spi=False):
    g = Model(split, incompatible)
    r = Replay(m, g)
    before = g.snapshot()
    if initialized:
        r.initialize()
        require(g.sys["SRE"] == 1 and g.sys["AP1R0"] == 0 and g.ctlr == 0x12 and
                g.rd["WAKER"] == 0 and g.rd["IPRIORITYR27"] == 0xa0 and g.rd["ISENABLER0"] & MASK,
                "unexpected post-initialization GIC model")
    init_events = deepcopy(g.events)
    initialized_state = g.snapshot()
    g.events.clear()
    if spi:
        # Inject state at the return boundary. No real IAR read or dispatcher runs.
        for i,intid in ((0,48),(47,82)):
            r.put("_gic_spi", intid, 40*i, "I")
        r.put("_gic_active_iar", 1<<63 | 48)
        g.active.add(48)
        g.running.add(48)
        g.pending.update((49,82))
    at_exit = g.snapshot()
    abi = r.checkpoint(21 if initialized else 10)
    writes = [e for e in g.events if e[0]=="write"]
    dist = [e for e in writes if e[1]=="D"]
    eoi = [e for e in writes if e[1:3]==["SYS","EOIR1"]]
    require(dist == ([["write","D","ICENABLER1",1<<16], ["write","D","ICENABLER2",1<<18]] if spi else [])
            and eoi == ([["write","SYS","EOIR1",48]] if spi else []) and
            not any(e[1]=="R" or e[1:3]==["SYS","DIR"] for e in writes), "unexpected return GIC writes")
    require(g.pending == set(at_exit["pending"]) and g.active == ({48} if spi and split else set()) and
            not g.running and r.get("_gic_active_iar")==0 and
            g.spi_enabled == ({49} if spi else {48,49,82}), "unexpected interrupt disposition")
    require(g.sys["CNTV_CTL"] == 2, "return did not disable and mask the virtual timer")
    require(r.visits.count("_gic_v3_irq_quiesce")==1 and
            r.visits.count("_cpu_number") == (2 if initialized else 0), "wrong same-CPU quiesce branch")
    return dict(case=name, synthetic_only=True, checkpoint=abi[3], reason=abi[2],
                executed=r.visits, instructions=r.steps, before=before, after_cpu_init=initialized_state,
                before_quiesce=at_exit, at_efi_entry=g.snapshot(),
                cpu_init_events=init_events, return_events=g.events, modeled_eoimode=1 if split else 0)


def audit(path, fdt=None):
    m = MachO(path)
    digest = hashlib.sha256(m.data).hexdigest()
    require(digest==PIN, "image is outside the pinned research profile")
    return dict(kernel_sha256=digest, cpu_count=1, arm_init_call_sites=stages(m),
                captured_fdt=fdt_geometry(fdt) if fdt is not None else None,
                actual_boot_to_checkpoint_replayed=False, hardware_tested=False, firmware_executed=False,
                flash_or_boot_authorized=False, gicd=hex(D), gicr=hex(R), stride=hex(STRIDE), timer_ppi=PPI,
                mocked_calls=["ml_get_cpu_count","ml_install_interrupt_handler","kprintf"],
                limitations=["The linked CPU initialization is entered with synthetic DT/VM mappings.",
                             "No interrupt dispatch, RAZ/WI, asynchronous delivery, firmware, or physical state is modeled.",
                             "The positive return checks end at the first firmware stub instruction.",
                             "The return with registered SPIs and separate deactivation preserves a live active SPI."],
                scenarios=[scenario(m,"early_cp10"), scenario(m,"post_gic_cp21", initialized=True),
                           scenario(m,"incompatible_firmware_baseline", initialized=True, incompatible=True),
                           scenario(m,"registered_spis_combined_eoi", initialized=True, spi=True),
                           scenario(m,"registered_spis_split_eoi", initialized=True, spi=True, split=True)])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("--fdt", type=Path, help="private captured runtime device tree for checking geometry")
    args=parser.parse_args()
    print(json.dumps(audit(args.kernel, args.fdt), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
