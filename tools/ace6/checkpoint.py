"""Verify the returning arm64 entry paths before enabling them on PLQ110."""

import struct
from kernel_review import MAC_KERNEL, RELEASE_KERNEL, expected_review, validate_mmu

TARGETS = (1, 2, 5, 10, 11, 16, 31)
VECTOR_KERNEL = RELEASE_KERNEL


def target_number(number):
    if type(number) is not int or number not in TARGETS:
        raise ValueError("only XNU checkpoints 1, 2, 5 and the separate RAM C checkpoints 10, 11, 16 and 31 can be reviewed")
    return number


ROOT_PROFILES={"ram-root-cp10":10,"ram-root-cp31":31}


def root_contract(checkpoint):
    if type(checkpoint) is int and checkpoint==10:
        import ram_root_contract as contract
    elif type(checkpoint) is int and checkpoint==31:
        import root_config as contract
    else: raise ValueError("unrecognized RAM disk checkpoint")
    return contract


def bundle_target(manifest):
    target = target_number(manifest.get("launch_checkpoint", 1))
    choices = manifest.get("checkpoints")
    diagnostic=manifest.get("diagnostic")
    root=diagnostic in ROOT_PROFILES
    if root and target!=ROOT_PROFILES[diagnostic]: raise ValueError("root carrier requires its enrolled checkpoint")
    platform=manifest.get("diagnostic")=="platform-cp11"
    if platform!=(target==11): raise ValueError("platform return requires dedicated CP11")
    clock = diagnostic in ("clock-config-cp31","ram-root-cp31")
    if clock != (target==31): raise ValueError("clock configuration requires its dedicated CP31 profile")
    cache=diagnostic=="cache-return-cp16"
    if cache!=(target==16): raise ValueError("CP16 requires the separately linked cache diagnostic")
    if choices != ([target] if root or platform or clock or cache else [999, target]) or any(type(v) is not int for v in choices):
        raise ValueError("bundle and EFI checkpoint targets differ")
    if cache:
        from cache_checkpoint import validate
        validate(manifest["kernel"])
        return target
    if clock:
        from clock_checkpoint import validate
        k=manifest["kernel"]
        if root!=("ramdisk" in k) or root is not k.get("clock_return_review",{}).get("root"):
            raise ValueError("CP31 return proof has a different root policy")
        validate(k,31)
        return target
    if platform:
        from platform_checkpoint import validate
        validate(manifest["kernel"])
        return target
    if target == 10:
        from c_checkpoint import validate
        validate(manifest["kernel"],root)
        return target
    if target != 1:
        k = manifest["kernel"]
        proof = expected_review(k["kernel_sha256"])
        # Original release manifests predate the symbol-by-symbol receipt.
        if (k["kernel_sha256"] == MAC_KERNEL or "early_review" in k) and k.get("early_review") != proof:
            raise ValueError("missing or mismatched early machine-code review")
        if target == 5:
            validate_mmu(k["kernel_sha256"], k.get("bootstrap_mmu"))
    return target


def signed(n, bits):
    return n - (1 << bits) if n & (1 << (bits-1)) else n


def check_entry(blob, record, slot, target=1):
    target_number(target)
    if target in (10,11,16,31):
        raise ValueError("C checkpoint needs its independent kernel and return review")
    def offset(pc, count):
        for seg in record["segments"]:
            start = int(seg["vm"], 0)
            if seg["protection"] & 4 and start <= pc and pc+count <= start+seg["file_bytes"]:
                pos = seg["file_offset"]+pc-start
                if 0 <= pos <= len(blob)-count:
                    return pos
        raise ValueError("XNU entry or checkpoint is outside executable file data")

    def words(pc, count):
        return struct.unpack_from(f"<{count}I", blob, offset(pc, 4*count))

    def branch(pc):
        op, = words(pc, 1)
        if op >> 26 != 5:
            raise ValueError("unexpected XNU entry branch or exception vector")
        return pc+4*signed(op & 0x3ffffff, 26)

    def address(pc, reg):
        adrp, add = words(pc, 2)
        if adrp & 0x9f00001f != 0x90000000|reg or add & 0xffc003ff != 0x91000000|reg<<5|reg:
            raise ValueError("unexpected PC-relative address in XNU entry")
        pages = signed(((adrp >> 5 & 0x7ffff) << 2) | (adrp >> 29 & 3), 21)
        return (pc & ~4095) + pages*4096 + (add >> 10 & 4095)

    def returning(pc, n):
        # The condition skips exactly the whole return block. On equality it
        # passes reason 2 and the requested code to the patched return stub.
        if offset(address(pc, 9), 32) != slot:
            raise ValueError("checkpoint does not reference the verified loader return slot")
        if words(pc+8, 13) != (0xf940092a, 0xf100015f | n<<10, 0x54000161, 0xd2800000,
                                0xd2800001, 0xd2800042, 0xd2800003 | n<<5, 0xd538100b,
                                0x927ff96b, 0xd518100b, 0xd5033fdf, 0xf9400529, 0xd61f0120):
            raise ValueError(f"XNU block does not implement the returning checkpoint {n}")

    first = branch(int(record["entry_virtual"], 0))
    if words(first, 3) != (0xd5034fdf, 0xaa0003f4, 0xd2800015):
        raise ValueError("unknown XNU boot CPU prologue")
    returning(first+12, 1)
    if target == 1:
        return
    # CP2 installs VBAR and performs the OSLAR write. Prove there are no
    # intervening calls or loads of boot_args, and bind all 16 vectors to the
    # release's early exception handler and its previously verified return slot.
    vectors = address(first+72, 0)
    if vectors % 2048 or words(first+80, 2) != (0xd518c000, 0xd510109f):
        raise ValueError("unexpected XNU VBAR/OSLAR setup before checkpoint 2")
    handlers = {branch(vectors+i*128) for i in range(16)}
    if len(handlers) != 1:
        raise ValueError("inconsistent XNU early exception vectors")
    handler = handlers.pop()
    if (words(handler, 5) != (0xaa1e03e6, 0x910003e7, 0xd5385203, 0xd5384024, 0xd5386005) or
            words(handler+84, 1) != (0xd5033fdf,) or
            words(handler+92, 3) != (0xf9400529, 0xb4000009, 0xd61f0120)):
        raise ValueError("unrecognized early exception return handler")
    adr, = words(handler+88, 1)
    if adr & 0x9f00001f != 0x10000009 or offset(handler+88+signed(
            ((adr>>5 & 0x7ffff)<<2) | (adr>>29 & 3), 21), 32) != slot:
        raise ValueError("early exception return does not reference the verified slot")
    returning(first+88, 2)
    if target==2:
        return
    # The inspected release has one block for each of CP3, CP4 and CP5.
    # Resolve and validate the return slot again at all three sites.
    sites={2:first+88}
    block=words(first, 0x460//4)
    for n in (3,4,5):
        matches=[first+4*i-8 for i in range(2,len(block)-1)
                 if block[i:i+2]==(0xf940092a,0xf100015f | n<<10)]
        if len(matches)!=1 or matches[0]<=sites[n-1]+60:
            raise ValueError("unexpected order of the bootstrap checkpoints")
        returning(matches[0],n)
        sites[n]=matches[0]
    if words(sites[3]-4,1)!=(0xd5033b9f,) or words(sites[5]-12,3)!=(0xd5181000,0xd5033fdf,0xb5000215):
        raise ValueError("MMU checkpoint is not after the SCTLR write and instruction barrier")
    between=words(sites[3]+60,(sites[5]-sites[3]-60)//4)
    calls=[(sites[3]+60+i*4,op) for i,op in enumerate(between) if op>>26==0x25]
    if len(calls)!=1:
        raise ValueError("unknown call in XNU bootstrap register setup")
    pc,op=calls[0]
    if words(pc+4*signed(op&0x3ffffff,26),4)!=(0xd5033b9f,0xd5182000,0xd5033fdf,0xd65f03c0):
        raise ValueError("unknown XNU bootstrap TTBR0 routine")
    return sites
