"""Build and statically audit the read-only PLQ110 UFS MMIO probe kernel. Host operations only."""
from pathlib import Path

import aux_kernel as aux
import entry_kernel as entry
import userspace_evidence as e
import userspace_evidence_witness as witness

REL = Path('bsd/dev/annibale/annibale_ufs.c')
BSD = Path('bsd/kern/bsd_init.c')
INC = entry.BOARD / 'plq110-ufs-probe.inc'
OLD_SRC = '87d2e0c1ed22d64e74305e082c479e6f050d533282efb50c1855621a65bab65e'
OLD_OBJECT = '2bd42af460dbf1bedf14a2a2e1d69a9bd6444648e1cdf1113a683c5994f903db'
OLD_BSD = 'edbd98c63f11c230d400fde82698dfe0d0bcc8aebe892e0e0b6bd2f04643d1dc'
SRC_MAIN = e.BUILD / 'aux-board-mrn_5uwe'
ANCHOR = 'if (devfs_status) { printf("PLQ110 devfs mount failed (%d)\\n", devfs_status); }'
PROBE_ANCHOR = 'void\nannibale_ufs_init(void)\n{\n'
PROBE_PATCH = (
    '#include "plq110-ufs-probe.inc"\n\n'
    'void\n'
    'annibale_ufs_init(void)\n'
    '{\n'
    '\tenum { plq110_has_physical_ufs = 0 };\n'
    '\tif (!plq110_has_physical_ufs) {\n'
    '\t\tplq110_ufs_probe();\n'
    '\t\treturn;\n'
    '\t}\n'
)


def req(ok, message):
    e.require(ok, 'PLQ110 UFS probe: ' + message)


def startup_source(out):
    """Restore only annibale_ufs_init() right after successful devfs mount in bsd_init.c."""
    p = Path(out) / 'src' / BSD
    s = e.read(p, 96 << 10)
    req(e.sha(s) == OLD_BSD and s.count(b'annibale_ufs_init();') == 0, 'unreviewed BSD startup')
    new = entry.once(s.decode(), ANCHOR, ANCHOR + '\n        else { annibale_ufs_init(); }')
    p.write_text(new)
    return p


def probe_object(out, db, cc, env, lines):
    """Compile the read-only UFS probe object using the exact annibale_ufs.c recipe."""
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
    impl = e.read(INC, 32 << 10)
    p = out / 'src' / REL
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(entry.once(orig_bytes.decode(), PROBE_ANCHOR, PROBE_PATCH))
    p.with_name(INC.name).write_bytes(impl)
    rows = [r for r in db if r['file'] == str(orig) and r['directory'] == str(obj)]
    req(len(rows) == 1, 'ambiguous real compiler recipe')
    a = list(rows[0]['arguments'])
    req(a[0] == cc and a.count('-c') == a.count('-o') == a.count(str(orig)) == 1 and
        a[a.index('-o') + 1] == old.name and not any(z.startswith(('-MF', '-MJ', '-MD', '-MMD', '-save-temps',
        '-fprofile', '@', '-serialize-diagnostics')) for z in a), 'untrusted source recipe')
    a[a.index(str(orig))] = str(p)
    a[a.index('-o') + 1] = str(target)
    a += ['-iquote', str((witness.SOURCE / REL).parent), '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-UFS-PROBE']
    entry.ck.run_logged(a, obj, env, out / 'annibale_ufs.compile.log')
    lines[lines.index(str(old))] = str(target)
    return target


def audit(m, previous, binpath):
    """Statically verify the UFS probe has strictly read-only MMIO and preserves all policy edges."""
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
    req(e.sha(orig_bytes) == OLD_SRC and
        e.read(gen, 64 << 10) == entry.once(orig_bytes.decode(), PROBE_ANCHOR, PROBE_PATCH).encode() and
        e.read(gen.with_name(INC.name), 32 << 10) == e.read(INC, 32 << 10),
        'replaced driver inputs')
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
    req(init_edges == {'_plq110_ufs_probe'}, 'unexpected edge from _annibale_ufs_init: ' + str(init_edges))

    probe_fn = '_plq110_ufs_probe'
    allowed_edges = {'_plq110_board_profile', '_ml_io_map', '_printf', '___stack_chk_fail'}
    required_edges = {'_plq110_board_profile', '_ml_io_map', '_printf'}
    edges = m.edges(probe_fn)
    req(required_edges <= edges <= allowed_edges, 'unexpected call from _plq110_ufs_probe: ' + str(edges))

    insns = dis.code(m, p, probe_fn)
    store_ops = ('str', 'stp', 'stur', 'strb', 'strh', 'stlr', 'stlxr', 'stxr', 'stnp')
    for fn_insns in (dis.code(m, p, '_annibale_ufs_init'), insns):
        for ins in fn_insns:
            req(ins.op not in ('smc', 'hvc', 'msr', 'mrs'), 'forbidden privileged op in probe: ' + ins.op)
            if ins.op in store_ops:
                req('[sp' in ins.arg or '[x29' in ins.arg,
                    'non-stack store in read-only UFS probe: ' + ins.op + ' ' + ins.arg)

    keep = ('_gic_irq_handler', '_plq_ownership', '_plq110_stage0_observe_first_svc', '_exec_mach_imgact',
            '_ml_grade_binary', '_load_code_signature', '_IOFindBSDRoot', '_mdevadd', '_apfs_mount', '_apfs_open_device')
    for name in keep:
        req(m.edges(name) == z.edges(name), 'changed inherited policy or native dispatch ' + name)

    # Also validate object membership diff matches osauxpe except annibale_ufs.o and the normal relinked objects.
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
        'driver_source_sha256': e.sha(e.read(INC, 32 << 10)),
        'driver_object_sha256': e.sha(e.read(out / 'annibale_ufs.o', 1 << 20)),
        'bsd_registration_pc': hex(q[order[3][0]].va),
        'probe_edges': sorted(edges),
        'read_only_mmio_verified': True,
        'zero_mmio_stores': True,
        'retained_calls': list(keep),
        'device_access': False,
        'guest_execution': False,
        'physical_claims': [],
    }
