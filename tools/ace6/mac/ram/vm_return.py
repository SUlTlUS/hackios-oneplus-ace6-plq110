"""Audit the normal CP20 kernel return in the offline PLQ110 VM profile."""
import hashlib
import struct

import boot_progress as bp
import par_firmware as fw

EFI = 'a9bcd1dd7fbae1cacadb3bbd99c9a80a0ff1660e20d4dafab10278230efea2f9'
PAGE = 4096
BLOCK = 2 << 20
MASK = 0x0000fffffffff000
GIC_LOG = 'f3ea3579ae7098340ea176c5153aeaa5e0cc8d5c363b41ab00af7d9add982adf'


def check(ok, why):
    if not ok:
        raise bp.Guard(why)


def read64(c, address):
    return int.from_bytes(c.mem_read(address, 8), 'little')


def lower_walk(addr, pages, root, tcr, sctlr, mair):
    """Walk only the two one-entry return tables emitted by this kernel."""
    check(tcr == 0x22a51a251a and sctlr == 0x3454593d and mair & 255 == 255,
          'unexpected return translation regime')
    check(0 <= addr < 1 << (64 - (tcr & 63)) and root in pages and root % PAGE == 0,
          'return mapping root or VA is outside the inspected regime')
    def entries(table):
        check(table in pages and len(pages[table]) == PAGE, 'missing return table')
        words = struct.unpack('<512Q', pages[table])
        check(sum(bool(word) for word in words) == 1, 'return table contains extra mappings')
        return words
    first = entries(root)[addr >> 30]
    child = first & MASK
    check(child != root and first == child | 3, 'wrong return table descriptor')
    leaf = entries(child)[addr >> 21 & 511]
    check(leaf == (addr & -BLOCK) | 0x601, 'return block is not the observed identity mapping')
    return (leaf & (MASK & -BLOCK)) | (addr & (BLOCK - 1))


class ReturnAudit:
    def __init__(self, path, m, prior_log):
        original=bp.read_bounded(prior_log,8192)
        check(hashlib.sha256(original).hexdigest()==GIC_LOG and all(
            original.count(b'PLQ110 GIC '+phase+b' CPU sre=7 ctl=88400 pmr=F8 bpr=3 en=0 ap1r0=0 vctl=5 daif=2C0')==1
            for phase in (b'BEFORE',b'AFTER')),'different original GIC CPU-interface sample')
        self.bin = bp.read_bounded(path, 2 << 20)
        check(hashlib.sha256(self.bin).hexdigest() == EFI, 'unreviewed host-only EFI')
        self.layout, _ = fw.locations(self.bin, True)
        self.m = m
        self.stub = bp.STUBS[1]
        self.base = self.stub - self.layout['ret']
        check(self.base % PAGE == 0 and self.layout['ctx_bytes'] == 392, 'unreviewed PE relocation')
        self.handoff = None
        self.started = False
        self.gic = []
        self.geometry = {}
        self.pages = {}
        self.sites = []
        self.clean = []

    def enter(self, c, translate, evidence):
        from unicorn import arm64_const as a
        sy = lambda n: bp.symbol(self.m, n)
        check(not self.started and evidence['cp_seen'][-1]['cp'] == 20
              and c.reg_read(a.UC_ARM64_REG_X0) == 2 and c.reg_read(a.UC_ARM64_REG_X1) == 20
              and read64(c, sy('_gicd_base')) == 0, 'not the single-CPU pre-GIC CP20 return')
        check(translate(c, c.reg_read(a.UC_ARM64_REG_SP)-16, 'write') >= bp.PA,
              'return frame is not in owned RAM')
        self.started = True
        self.c = c

    def instrument(self, c, translate):
        import unicorn as u
        from unicorn import arm64_const as a
        sy = lambda n: bp.symbol(self.m, n)
        def reg(uc, name):
            return uc.reg_read(getattr(a, 'UC_ARM64_REG_'+name))
        def bind(at, fn):
            c.hook_add(u.UC_HOOK_CODE, fn, begin=at, end=at)
        def seed(uc, pc, size, _):
            if pc == 0xfffffff007539dd0:
                shift = int.from_bytes(uc.mem_read(reg(uc,'X26')+0x120, 4), 'little')
                check(shift == 14, 'unreviewed page size')
                self.geometry.update(input_registers={n:reg(uc,n) for n in ('X19','X20','X26','X27')},
                    shift=shift, pre=read64(uc, reg(uc,'X19')+0x28),
                    slide=reg(uc,'X0') & 0x3fffc000, mem=read64(uc,reg(uc,'X27')+0x6e0),
                    real=read64(uc,reg(uc,'X20')+0x110))
            else:
                self.geometry.update(physmap=reg(uc, 'X12')+reg(uc, 'X11'),
                                     static_end=reg(uc, 'X24'), physmap_end=reg(uc, 'X8'))
        bind(0xfffffff007539dd0, seed)
        bind(0xfffffff007539e2c, seed)
        cold = sy('_loader_jump.cold.1')
        gic = sy('_gic_v3_irq_quiesce')
        def irq(uc, pc, n, _):
            check(self.started and pc-gic in (0,4,8,12,16,20,0x84,0x88,0x8c),
                  'return entered an initialized GIC path')
            self.gic.append(pc-gic)
        c.hook_add(u.UC_HOOK_CODE, irq, begin=gic, end=gic+0x8c)
        def ret(uc, pc, n, _):
            check(self.started and reg(uc,'PSTATE') & 0x80, 'unexpected or unmasked return')
            self.sites.append(pc-cold)
            op = int.from_bytes(uc.mem_read(pc,4),'little')
            if op & ~31 == 0xd50b7a20:
                addr = reg(uc,'X'+str(op&31)) & -64
                src = translate(uc,addr,'read')
                check(bp.PA<=src and src+64<=bp.TREE and translate(uc,addr+63,'read')==src+63,
                      'return cache operation outside the guest kernel')
                self.clean.append(hex(src))
            if pc != cold+0x198:
                return
            root = uc.cpr_read(3,0,2,0,0)
            ttbr1 = uc.cpr_read(3,0,2,0,1)
            tcr = uc.cpr_read(3,0,2,0,2)
            sctlr = uc.cpr_read(3,0,1,0,0)
            mair = uc.cpr_read(3,0,10,2,0)
            for name in ('_loader_l1', '_loader_l2'):
                va = sy(name)
                pa = translate(uc,va,'read')
                check(pa == va-bp.VP+bp.PA, 'return table lost its physical backing')
                self.pages[pa] = bytes(uc.mem_read(va, PAGE))
            check(root == sy('_loader_l1')-bp.VP+bp.PA and ttbr1 == bp.TOP+bp.ROOT_SIZE+PAGE,
                  'unexpected kernel return TTBRs')
            argv = [reg(uc, 'X'+str(i)) for i in range(8)]
            check(argv[:6] == [sy('_loader_log')-bp.VP+bp.PA,0,2,20,0,self.stub],
                  'kernel returned unexpected arguments')
            low = lower_walk(self.stub, self.pages, root, tcr, sctlr, mair)
            check(low == self.stub and self.gic == [0,4,8,12,16,20,0x84,0x88,0x8c],
                  'kernel did not take the no-GIC branch')
            self.handoff = dict(abi=[hex(i) for i in argv], pc=hex(pc), target=hex(low),
                tcr=hex(tcr), ttbr0=hex(root), ttbr1=hex(ttbr1), sctlr=hex(sctlr), mair=hex(mair),
                daif=hex(reg(uc,'PSTATE') & 0x3c0), gic_branch_offsets=self.gic,
                return_table_sha256={hex(k):hashlib.sha256(v).hexdigest() for k,v in self.pages.items()})
        c.hook_add(u.UC_HOOK_CODE, ret, begin=cold, end=cold+0x198)

    def finish(self, r):
        info = dict(handoff=self.handoff,geometry=self.geometry,
                    helper_started=self.started, branch_executed=bool(r['reached']),
                    checked_cache_lines=self.clean, firmware_sha256=EFI, historical_gic_log=GIC_LOG,
                    kernel_helper_instruction_visits=len(self.sites), machine_failure=r['failure'],
                    actual_firmware_context_available=False, hardware_boot_authorized=False)
        if r['reached']:
            from efi_vm_return import prefix
            from vm_slide import evaluate
            info['slide_bounds'] = evaluate(self.m,self.geometry)
            info['efi_prefix'] = prefix(self.c, self.bin, self.layout, self.pages, self.stub)
            from efi_vm_fixture import exercise
            info['firmware_fixture'] = exercise(self.bin, self.layout, self.c, self.pages, self.stub)
        return info


SEED_FIXTURES = {
    'seed-a': ('0d10b8cc3c613ce36caced995d56cfb340cdb20a0bd278bc2bd7fcc24cf21ce5',
               0x10efc000, 191, '5133d7c4570d8814be08afbce5cd9b65b835860b0eec7d43f6d60d6393744cdf'),
    'seed-b': ('477483e4f6beb59b398c53e1892aaf270c199a2186a130c1f817ea459dd94a1c',
               0x1fd54000, 192, '98bf6068b5136df442d71fece7938534eed3003055fa1a8d07cfb8a5a4964af2'),
}


def validate(r):
    check('synthetic_seed_case' not in r and r['boot_tree_sha256']==bp.ROOT_TREES[False][1],
          'expected the canonical CP20 capture')
    return _validate_return(r,192)


def validate_seeded(r):
    case=r.get('synthetic_seed_case')
    check(case in SEED_FIXTURES,'unknown offline boot seed')
    tree,slide,pages,signature=SEED_FIXTURES[case]
    g=r['return_audit']['geometry'];pm=r['pram'];fb=r['display']
    base=bp.VP+bp.TOP+bp.ROOT_SIZE-bp.PA
    check(r['boot_tree_sha256']==tree and r['canonical_tree_sha256']==bp.ROOT_TREES[False][1] and
          r['apfs_sha256']==bp.ROOT_SHA and r['window_bytes']==6<<30 and r['target']==20
          and not r['paired_firmware_tested'] and g['slide']==slide and g['physmap']==base+slide
          and g['physmap_end']==g['static_end']==g['physmap']+(6<<30)+(16<<20),
          'wrong seed, rooted input or measured geometry')
    pram_va=(g['static_end']+BLOCK-1)&-BLOCK
    check(pm['va']==pram_va and pm['bound'] and pm['leaf_count']==128 and pm['guest_zero_verified']
          and fb['va']==pram_va+(512<<10) and fb['end']-fb['base']==0xd98000
          and not fb['pixels_provided'] and fb['first_pixel_access'] is None
          and [m['physical'] for m in r['low_map_calls']]==['0xc3f00000','0xfc800000'],
          'seeded console mapping or access differs')
    check(r['seeded_table_pages_sha256']==signature and r['typed_pages']=={'0':1,'1':1,'2':48,'3':pages-50}
          and sum(r['allocation_sites'].values())==pages and r['table_edits']=={'table L1':48,'table L2':pages-50}
          and r['cp_seen'][-4:]==[dict(cp=n,pages=pages,ready=pages) for n in (17,18,19,20)]
          and len(r['active_tables'])==2 and all(t['observed_after_isb'] for t in r['active_tables'])
          and r['first_fault'] is None,'seeded allocation or kernel page-table switch differs')
    return _validate_return(r,pages)


def _validate_return(r,expected_pages):
    a = r['return_audit']
    check(r['kernel_sha256']=='2ee8225a21a24b5f3a4cbd485c8a70480d1db560f7697c030f4fc330af73ae91'
          and r['reached'] and a['branch_executed'] and r['stop_pc'] == hex(bp.STUBS[1])
          and r['checkpoints']==list(bp.ORDER) and a['firmware_sha256']==EFI and a['historical_gic_log']==GIC_LOG
          and r['pages_allocated']==r['pages_zeroed']==expected_pages and r['display']['verified']
          and r['display']['ptes']==3480 and r['display']['first_pixel_access'] is None
          and r['seed_bytes_cleared']==64 and not r['raw_disk_mapped'] and not r['guest_instruction_skipped']
          and r['first_fault'] is r['blocked'] is None and not r['faults'] and r['failure'] is None
          and not r['hardware_boot_authorized'] and not r['hardware_tested']
          and not a['actual_firmware_context_available'] and not a['hardware_boot_authorized'],
          'CP20 kernel or device scope differs')
    h=a['handoff']; entry=r['cp20_return_entry']
    abi=['0x903ded000','0x0','0x2','0x14','0x0','0xc4800100','0x2','0x14']
    check(entry['checkpoint']==20 and entry['ttbr0']=='0x905d50000' and entry['irq_masked']
          and h['ttbr0']=='0x905132000' and h['ttbr1']==entry['ttbr1']=='0x905d51000'
          and h['tcr']=='0x22a51a251a' and h['sctlr']=='0x3454593d'
          and h['abi']==abi and h['target']==abi[5] and h['daif']=='0x3c0'
          and h['gic_branch_offsets']==[0,4,8,12,16,20,0x84,0x88,0x8c]
          and a['checked_cache_lines'] and all(bp.PA<=int(x,16)<=bp.TREE-64 for x in a['checked_cache_lines']),
          'return registers, maintenance range or GIC path differ')
    prefix=a['efi_prefix']
    check(prefix['valid']['instructions']==11 and prefix['valid']['stop']=='0xc480012c'
          and prefix['valid']['hardware_stage1_walk'] and prefix['valid']['first_unread_slot']=='TTBR0_EL1'
          and prefix['valid']['guest_data_accesses']==0 and prefix['valid']['physical_pages']==3
          and all(prefix[k]['instructions']==0 and prefix[k]['failed_to_fetch'] for k in ('no_block','no_text')),
          'EFI was not reached through the kernel tables')
    f=a['firmware_fixture']; v=f['valid']
    check(v['c_landing_rva']=='0x54d0' and v['native_save_instructions']==62 and v['native_return_instructions']==85
          and v['saved_context_bytes']==392 and v['saved_abi']==abi and v['verified_par_readback']
          and v['firmware_registers_and_stack_restored'] and v['code_pages_read_only'] and v['context_execute_never']
          and v['modeled_gic_reads']==v['modeled_gic_writes']==3 and v['modeled_timer_writes']==2
          and v['timer_msr_executed'] and v['nonzero_comparator_restored']
          and f['timer_without_device']==dict(fetched_c_landing=True,nonzero_comparator_restored=False,
                        rejected_by_timer_comparison=True) and not v['external_mmio']
          and not v['device_firmware_state'] and not v['hardware_boot_authorized']
          and f['no_c_return']['last_fetched_rva']=='0x125c' and f['no_restored_context']['last_fetched_rva']=='0x117c'
          and all(not f[k]['fetched_c_landing'] and f[k]['unicorn_errno']==21
                  for k in ('no_c_return','no_restored_context')),
          'firmware fixture or negative controls differ')
    s=a['slide_bounds']
    check(s['distinct_aligned_offsets']==65536 and s['compiled_slice_instructions']==26
          and s['ordered_results_sha256']=='79151f58c18bf7372b74eae7716e99103dee3b7f5b836f578a22f1522173a470'
          and not s['kernel_rng_modified'] and not s['physical_allocations_proven_for_all_offsets']
          and s['full_vm_runs_in_this_check']==0,'slide arithmetic or scope differs')
    return True
