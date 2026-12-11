"""Host validation of the size/ownership contracts and actual PLQ110 linked XNU. No guest execution."""
from pathlib import Path
import os
import struct
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE/'mac/ram'),str(HERE/'mac/local'),str(HERE)]
import aux_kernel as a
import os_tree
from verify import MachO

def payload(md1=None,*,second=True,name='RAMDisk1',alternate_owner=False,tail=None):
    g=a.layout();chosen={'name':b'chosen\0'};m={'name':b'memory-map\0','RAMDisk':struct.pack('<QQ',g['md0'],a.SIZE)}
    if second:m[name]=struct.pack('<QQ',g['md1'],a.SIZE) if md1 is None else md1
    if alternate_owner:chosen['boot-ramdmg-size']=bytes(8)
    tree=os_tree.encode(({'name':b'device-tree\0'},[(chosen,[(m,[])])]))
    args=bytearray(a.PAGE)
    struct.pack_into('<HH',args,0,2,2)
    struct.pack_into('<4Q',args,8,a.VIRT,a.PHYS,a.RAM_END-a.PHYS,g['top'] if tail is None else tail)
    struct.pack_into('<QI',args,0x60,a.VIRT+g['dt']-a.PHYS,len(tree))
    return tree,args

class DualDiskLayout(unittest.TestCase):
    def test_existing_ranges_and_complete_tail(self):
        x=a.validate_handoff(*payload())
        self.assertEqual([x[k] for k in ('md0','dt','boot_args','md1','top')],
                         [0x905940000,0x905d40000,0x905d50000,0x905d54000,0x906154000])
        self.assertEqual(x['top']-x['boot_args'],0x404000)

    def test_size_endianness_and_separation(self):
        x=a.layout()
        for prop in (b'',struct.pack('>QQ',x['md1'],a.SIZE),struct.pack('<QQ',x['md0'],a.SIZE),
                     struct.pack('<QQ',x['md1']+4096,a.SIZE),struct.pack('<QQ',x['md1'],a.SIZE-1),
                     struct.pack('<QQQ',x['md1'],a.SIZE,1)):
            with self.subTest(length=len(prop)), self.assertRaises(ValueError):a.validate_handoff(*payload(md1=prop))

    def test_old_top_or_additional_owners_rejected(self):
        for kw in ({'tail':a.layout()['md1']},{'name':'RAMDisk2'},{'second':False},{'alternate_owner':True}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):a.validate_handoff(*payload(**kw))

    def test_unchanged_primary_layout_and_tree_pointer(self):
        with self.assertRaises(ValueError):a.layout(a.APPROVED_BASE+a.PAGE)
        with self.assertRaises(ValueError):a.layout(md1_size=a.SIZE+a.PAGE)
        tree,args=payload()
        for ofs in (0,8,16,24,32,0x60,0x68):
            changed=bytearray(args);changed[ofs]^=1
            with self.subTest(offset=ofs), self.assertRaises(ValueError):a.validate_handoff(tree,changed)

    def test_native_profile_changes_only_two_bounds(self):
        pa,pb=a.modified_template(a.entry.ASM);va,vb=a.modified_template(a.entry.VIDEO)
        self.assertEqual(pa.replace(b'add x10, x20, #4, lsl #12',b'add x10, x20, #0x404, lsl #12'),pb)
        self.assertEqual(va.replace(b'PLX_ARGS_PA+0x4000',b'PLX_ARGS_PA+0x404000'),vb)

class LinkedDiskKernel(unittest.TestCase):
    @unittest.skipUnless(a.CONTROL.is_file(),'private single-disk control is unavailable')
    def test_sealed_control_rejects_new_top_in_witness(self):
        self.assertTrue(a.CONTROL.is_file())
        m=MachO(a.CONTROL);out=a.inspect(m,a.CONTROL,aux=False)
        self.assertEqual(out['first_available_pa'],hex(a.layout()['md1']))
        with self.assertRaises(ValueError):a.inspect(m,a.CONTROL,aux=True)

    @unittest.skipUnless(os.environ.get('ACE6_AUX_KERNEL'),'no independent dual-disk image selected')
    def test_selected_linked_kernel(self):
        p=Path(os.environ['ACE6_AUX_KERNEL']);r=a.audit(MachO(p),MachO(a.CONTROL),p)
        self.assertEqual(r['first_available_pa'],hex(a.layout()['top']))
        self.assertEqual(len(r['unchanged_object_sha256']),4)
        self.assertEqual(r['unchanged_linked_functions'],list(a.INHERITED))
        self.assertTrue(r['readonly_requires_mount_flag'])
        self.assertFalse(r['raw_block_device_hardware_readonly'])
        self.assertFalse(r['guest_execution'])


class DualDiskExpert(unittest.TestCase):
    def test_binding_requires_exact_map_and_reserved_end(self):
        x=a.layout();tree,_=payload()
        self.assertEqual(a.board_memory_map(tree,x['top']),
                         tuple(struct.pack('<QQ',x[n],a.SIZE) for n in ('md0','md1')))
        for kw in ({'second':False},{'name':'other'},{'md1':b'\0'*15},
                   {'md1':struct.pack('<QQ',x['md0'],a.SIZE)},
                   {'md1':struct.pack('<QQ',x['md1'],a.SIZE-4096)}):
            with self.subTest(fields=tuple(kw)),self.assertRaises(ValueError):
                a.board_memory_map(payload(**kw)[0],x['top'])
        for end in (x['md1'],x['top']-1,x['top']+a.PAGE):
            with self.subTest(end=end),self.assertRaises(ValueError):a.board_memory_map(tree,end)
        with self.assertRaises(ValueError):
            a.board_memory_map(tree.replace(b'RAMDisk1\0',b'RAMDisk\0\0'),x['top'])

    def test_extra_property_child_and_wrong_primary_rejected(self):
        for which in ('key','child','size','pa'):
            tree,_=payload();root=os_tree.decode(tree);props,kids=root[1][0][1][0]
            if which=='key':props['future-reservation']=b'x'
            elif which=='child':kids.append(({'name':b'next\0'},[]))
            elif which=='size':props['RAMDisk']=props['RAMDisk'][:-1]
            else:props['RAMDisk']=struct.pack('<QQ',a.layout()['md0']+a.PAGE,a.SIZE)
            with self.subTest(which=which),self.assertRaises(ValueError):a.board_memory_map(os_tree.encode(root),a.layout()['top'])

    def test_old_source_strict_single_disk_and_board_identity(self):
        _,inc=a.board_sources();self.assertIn(b'seen != 7',inc)
        for kept in (b'ml_get_cpu_count() != 1',b'ml_get_boot_cpu_number() != 0',b'ml_vtophys((vm_offset_t)root)',
                     b'qcom,sun-mtp',b'super::start(provider)',b'IOPlatformExpert::probe(provider, score)'):
            self.assertIn(kept,inc)

    @unittest.skipUnless(a.FIRST.is_file(),'private board inputs unavailable')
    def test_two_paired_trees_have_the_same_qualcomm_identity(self):
        d=a.e.BUILD/'rooted-cp20-lMF82VCj'
        raw=[a.e.read(d/v/'pair/os-stage0.tree',65536) for v in ('os-proof-O3QToA8m','os-aux-VyTiZxbR')]
        self.assertEqual([len(k) for k in raw],[10604,10656])
        a.board_memory_map(raw[1],a.layout()['top'])
        with self.assertRaises(ValueError):a.board_memory_map(raw[0],a.layout()['top'])
        root,aux=map(os_tree.decode,raw)
        self.assertTrue(root[0]==aux[0])
        def child(n,key):return next(x for x in n[1] if x[0]['name']==key)
        c0,c1=(child(t,b'chosen\0') for t in (root,aux))
        del child(c1,b'memory-map\0')[0]['RAMDisk1']
        for key in ('plq110-run-id','random-seed'):
            self.assertTrue(c0[0][key]!=c1[0][key]);c1[0][key]=c0[0][key]
        self.assertTrue(root==aux)

    @unittest.skipUnless(os.environ.get('ACE6_AUX_BOARD'),'no corrected linked board expert selected')
    def test_selected_expert_rejects_old_and_covers_new_object(self):
        p=Path(os.environ['ACE6_AUX_BOARD']);z=MachO(a.FIRST)
        with self.assertRaises(ValueError):a.audit_board(z,z,a.FIRST)
        r=a.audit_board(MachO(p),z,p)
        self.assertEqual(r['previous_kernel_sha256'],a.FIRST_SHA)
        self.assertEqual(r['reserved_end'],hex(a.layout()['top']))
        self.assertEqual(r['required_memory_map_keys'],['name','RAMDisk','RAMDisk1'])
        self.assertEqual(len(r['unchanged_object_sha256']),5)
        self.assertTrue(r['compatible_unchanged'] and r['panic_fallback_present'])
        self.assertFalse(r['guest_execution'] or r['device_access'])

if __name__=='__main__':unittest.main()
