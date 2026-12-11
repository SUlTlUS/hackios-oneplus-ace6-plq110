"""Build and statically audit the strictly read-only PLQ110 UFSHCI 4.0 kernel. Host operations only."""
from pathlib import Path
import re
import subprocess

import aux_kernel as aux
import entry_kernel as entry
import userspace_evidence as e
import userspace_evidence_witness as witness

REL = Path('bsd/dev/annibale/annibale_ufs.c')
BSD = Path('bsd/kern/bsd_init.c')
INC = entry.BOARD / 'plq110-ufs-ro.inc'
OLD_SRC = '87d2e0c1ed22d64e74305e082c479e6f050d533282efb50c1855621a65bab65e'
OLD_OBJECT = '2bd42af460dbf1bedf14a2a2e1d69a9bd6444648e1cdf1113a683c5994f903db'
OLD_BSD = 'edbd98c63f11c230d400fde82698dfe0d0bcc8aebe892e0e0b6bd2f04643d1dc'
SRC_MAIN = e.BUILD / 'aux-board-mrn_5uwe'
ANCHOR = 'if (devfs_status) { printf("PLQ110 devfs mount failed (%d)\\n", devfs_status); }'
SLICE_MARKER = b'#define BLOCK_MAGIC'


def _sliced_source(orig_bytes):
    idx = orig_bytes.index(SLICE_MARKER)
    return orig_bytes[:idx] + b'#include "plq110-ufs-ro.inc"\n'


def req(ok, message):
    e.require(ok, 'PLQ110 UFS RO: ' + message)


def startup_source(out):
    """Restore only annibale_ufs_init() right after successful devfs mount in bsd_init.c."""
    p = Path(out) / 'src' / BSD
    s = e.read(p, 96 << 10)
    req(e.sha(s) == OLD_BSD and s.count(b'annibale_ufs_init();') == 0, 'unreviewed BSD startup')
    new = entry.once(s.decode(), ANCHOR, ANCHOR + '\n        else { annibale_ufs_init(); }')
    p.write_text(new)
    return p


def ro_object(out, db, cc, env, lines):
    """Compile the read-only UFSHCI driver object using the exact annibale_ufs.c recipe."""
    out = Path(out)
    obj = witness.DB.parent / 'bsd/DEVELOPMENT'
    old = obj / 'annibale_ufs.o'
    target = out / old.name
    req(out.resolve().is_relative_to(e.BUILD.resolve()) and not out.is_symlink() and
        len(lines) == len(set(lines)) == 1167 and lines.count(str(old)) == 1 and
        e.sha(e.read(old, 96 << 10)) == OLD_OBJECT,
        'unreviewed compiler object')
    orig = witness.SOURCE / REL
    orig_bytes = e.read(orig, 64 << 10)
    req(e.sha(orig_bytes) == OLD_SRC, 'different original driver')
    impl = e.read(INC, 64 << 10)
    p = out / 'src' / REL
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(_sliced_source(orig_bytes))
    p.with_name(INC.name).write_bytes(impl)
    rows = [r for r in db if r['file'] == str(orig) and r['directory'] == str(obj)]
    req(len(rows) == 1, 'ambiguous real compiler recipe')
    a = list(rows[0]['arguments'])
    req(a[0] == cc and a.count('-c') == a.count('-o') == a.count(str(orig)) == 1 and
        a[a.index('-o') + 1] == old.name and not any(z.startswith(('-MF', '-MJ', '-MD', '-MMD', '-save-temps',
        '-fprofile', '@', '-serialize-diagnostics')) for z in a), 'untrusted source recipe')
    a[a.index(str(orig))] = str(p)
    a[a.index('-o') + 1] = str(target)
    a += ['-Oz', '-iquote', str((witness.SOURCE / REL).parent), '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-UFS-RO']
    entry.ck.run_logged(a, obj, env, out / 'annibale_ufs.compile.log')
    lines[lines.index(str(old))] = str(target)
    return target


def audit(m, previous, binpath):
    """Statically verify the read-only UFSHCI driver contains zero write commands and preserves policy edges."""
    import apple_block_kernel as blocks
    import ownership_static as dis
    from verify import MachO

    p = Path(binpath)
    z = previous if hasattr(previous, 'body') else MachO(previous)
    req(e.sha(z.data) == '043c49d25780191e91f50c6cfaa9a87d4f8876b74c002926223c28c3704e31aa',
        'different last good kernel')
    out = p.parent
    gen = out / 'src' / REL
    orig_bytes = e.read(witness.SOURCE / REL, 64 << 10)
    impl_bytes = e.read(INC, 64 << 10)
    req(e.sha(orig_bytes) == OLD_SRC and
        e.read(gen, 64 << 10) == _sliced_source(orig_bytes) and
        e.read(gen.with_name(INC.name), 64 << 10) == impl_bytes,
        'replaced driver inputs')

    impl_txt = impl_bytes.decode()
    forbidden_tokens = ('0x2a', '0x2A', '0x8a', '0x8A', '0x42', '0x35',
                        'UPIU_FLAG_WRITE', 'UTRD_DD_OUT', 'BLOCK_OP_WRITE',
                        'ufshc_write', 'ufs_write')
    for tok in forbidden_tokens:
        req(tok not in impl_txt, 'forbidden write opcode/flag token in read-only UFS driver: ' + tok)

    src = e.read(out / 'src' / BSD, 96 << 10)
    before = e.read(SRC_MAIN / 'src' / BSD, 96 << 10)
    req(e.sha(before) == OLD_BSD and src == entry.once(before.decode(), ANCHOR,
        ANCHOR + '\n        else { annibale_ufs_init(); }').encode(), 'unrelated BSD startup change')

    oq = dis.code(z, SRC_MAIN / aux.FIRST.name, '_bsd_init')
    q = dis.code(m, p, '_bsd_init')

    def calls(image, seq, func):
        return [(i.va - seq[0].va) // 4 for i in dis.edge(image, seq, func)]

    dispatch = ['_IOFindBSDRoot', '_vfs_mountroot', '_devfs_kernel_mount', '_annibale_ufs_init', '_bsd_utaskbootstrap']
    order = [calls(m, q, n) for n in dispatch]
    req(all(len(a) == 1 for a in order) and sorted(a[0] for a in order) == [a[0] for a in order] and
        not calls(z, oq, '_annibale_ufs_init') and m.edges('_bsd_init') == z.edges('_bsd_init') | {'_annibale_ufs_init'},
        'wrong BSD registration, timing or extra dispatch')

    init_edges = m.edges('_annibale_ufs_init')
    req(init_edges == {'_plq110_ufs_ro_init'}, 'unexpected edge from _annibale_ufs_init: ' + str(init_edges))

    driver_funcs = (
        '_annibale_ufs_init', '_plq110_ufs_ro_init', '_plq_ufs_exec_ro',
        '_plq_ufs_read_blocks', '_plq_ufs_open', '_plq_ufs_close',
        '_plq_ufs_psize', '_plq_ufs_ioctl', '_plq_ufs_strategy',
        '_plq_gpt_name_eq', '_plq_ufs_wait_mask', '_plq_hc_rd', '_plq_hc_wr',
        '_plq_smmu_rd', '_plq_smmu_wr', '_plq_smmu_sync', '_plq_uic_cmd', '_plq_ufs_restore',
        '_plq_log', '_plq_ramoops_flush',
    )
    checked_funcs = []
    for fn in driver_funcs:
        if len(m.syms.get(fn, ())) == 1:
            checked_funcs.append(fn)
            for ins in dis.code(m, p, fn):
                req(ins.op not in ('smc', 'hvc', 'msr', 'mrs'),
                    'forbidden privileged op in ' + fn + ': ' + ins.op)

    obj_dis = subprocess.check_output(
        ['/usr/bin/xcrun', 'llvm-objdump', '-d', '--no-show-raw-insn', str(out / 'annibale_ufs.o')],
        text=True,
    )
    for line in obj_dis.splitlines():
        ins = re.match(r'\s*[a-f0-9]+:\s+([a-z0-9.]+)\b', line)
        if ins:
            req(ins.group(1).lower() not in ('smc', 'hvc', 'msr', 'mrs'),
                'forbidden privileged op in annibale_ufs.o: ' + line.strip())

    allowed_init_edges = {
        '_plq110_board_profile', '_ml_io_map', '_ml_io_map_unmappable', '_printf', '_vsnprintf',
        '_kalloc_data_external', '_kalloc_ext', '_kfree_data_external', '_kfree_ext', '___kheap_alloc', '_kvtophys',
        '_FlushPoC_DcacheRegion', '_mach_absolute_time', '_absolutetime_to_nanoseconds',
        '_bdevsw_add', '_devfs_make_node',
        '_memset', '_memcpy', '_memmove', '_bzero', '___bzero', '___stack_chk_fail',
        '_plq_ufs_exec_ro', '_plq_ufs_wait_mask', '_plq_gpt_name_eq', '_plq_hc_rd', '_plq_hc_wr',
        '_plq_smmu_rd', '_plq_smmu_wr', '_plq_smmu_sync', '_plq_uic_cmd', '_plq_ufs_restore',
        '_plq_log', '_plq_ramoops_flush',
    }
    init_ro_edges = m.edges('_plq110_ufs_ro_init')
    unexpected_init_edges = {
        edge for edge in (init_ro_edges - allowed_init_edges)
        if not edge.startswith('_OUTLINED_FUNCTION_')
    }
    req({'_plq110_board_profile', '_ml_io_map', '_printf', '_kvtophys'} <= init_ro_edges and not unexpected_init_edges,
        'unexpected edge from _plq110_ufs_ro_init: ' + str(unexpected_init_edges))

    keep = ('_gic_irq_handler', '_plq_ownership', '_plq110_stage0_observe_first_svc', '_exec_mach_imgact',
            '_ml_grade_binary', '_load_code_signature', '_IOFindBSDRoot', '_mdevadd', '_apfs_mount', '_apfs_open_device')
    for name in keep:
        req(m.edges(name) == z.edges(name), 'changed inherited policy or native dispatch ' + name)

    fs = e.read(out / 'os.filelist', 256 << 10).decode().splitlines()
    old_fs = e.read(SRC_MAIN / 'os.filelist', 256 << 10).decode().splitlines()
    req(len(fs) == len(set(fs)) == 1167 and len(old_fs) == 1167, 'different link list shape')
    diff_objs = {j: Path(f).name for j, (f, v) in enumerate(zip(fs, old_fs)) if f != v}
    req(all(Path(fs[j]).name == Path(old_fs[j]).name for j in diff_objs), 'changed link membership or order')
    req('annibale_ufs.o' in diff_objs.values() and 'bsd_init.o' in diff_objs.values() and
        'annibale_sparse.o' not in diff_objs.values(), 'unexpected changed objects: ' + str(diff_objs))

    return {
        'kernel_sha256': e.sha(m.data),
        'previous_kernel_sha256': e.sha(z.data),
        'driver_source_sha256': e.sha(impl_bytes),
        'driver_object_sha256': e.sha(e.read(out / 'annibale_ufs.o', 1 << 20)),
        'bsd_registration_pc': hex(q[order[3][0]].va),
        'init_edges': sorted(init_ro_edges),
        'checked_functions': checked_funcs,
        'read_only_ufs_by_construction': True,
        'zero_write_opcodes': True,
        'retained_calls': list(keep),
        'device_access': False,
        'guest_execution': False,
        'physical_claims': [],
    }
