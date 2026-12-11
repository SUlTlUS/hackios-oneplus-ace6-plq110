"""Frame the boot tree, root carrier and transfer to the actual linked OS entry."""
import json
import os
from pathlib import Path
import struct
import sys
import unittest

HERE=Path(__file__).resolve().parent
for path in (HERE,HERE/'mac/ram',HERE/'mac/local'):sys.path.insert(0,str(path))
import os_loader as subject
import os_tree


class Inputs(unittest.TestCase):
    def test_carrier_members(self):
        raw,off=subject.carrier(b'k'*37,b'r'*31)
        self.assertEqual(raw[:4],b'XNUP')
        self.assertEqual(len(raw),struct.unpack_from('<I',raw,4)[0]+8)
        self.assertEqual(list(off),['kernel','ramdisk','cmdline','checkpoint'])
        self.assertEqual(raw[off['checkpoint']:off['checkpoint']+2],b'1\0')
        self.assertEqual(raw[-24:],bytes(24))
        self.assertEqual(raw[off['ramdisk']:off['ramdisk']+31],b'r'*31)
    def test_tree_parser(self):
        good=({'name':b'device-tree\0'},[({'name':b'chosen\0','marker':b'test'},[])])
        data=os_tree.encode(good)
        self.assertEqual(os_tree.decode(data),good)
        for invalid in (data[:-1],data+b'x',data.replace(b'marker',b'name\0\0')):
            with self.assertRaises(ValueError):os_tree.decode(invalid)


@unittest.skipUnless(os.environ.get('ACE6_OS_PAIR'),'requires the private new OS artifacts')
class OSImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p=Path(os.environ['ACE6_OS_PAIR'])
        cls.profile=json.loads(subject.read_bounded(cls.p/'profile.json',65536))
        cls.efi=subject.pair.checked(cls.p/'os-stage0.efi',cls.profile['efi_sha256'],2<<20)
    def test_actual_tree(self):
        raw=subject.pair.checked(self.p/'os-stage0.tree',self.profile['tree_sha256'],65536)
        d,ch=os_tree.decode(raw);nodes={p['name'].rstrip(b'\0'): (p,k) for p,k in ch}
        self.assertNotIn(b'product',nodes)
        self.assertEqual(d['model'],b'OnePlus Ace 6 PLQ110\0')
        self.assertIn(b'qcom,sun',d['compatible'].split(b'\0'))
        choices,children=nodes[b'chosen']
        self.assertEqual(choices['plq110-run-id'].hex(),self.profile['public_run_id'])
        for attr in ('boot-manifest-hash','certificate-production-status','secure-boot','unique-chip-id'):
            self.assertNotIn(attr,choices)
        self.assertEqual(children[0][0]['RAMDisk'],struct.pack('<QQ',int(self.profile['geometry']['root'],16),4<<20))
    def test_slot_symbol(self):
        kernel=subject.pair.checked(subject.KERNEL,subject.KPIN,32<<20)
        m=subject.pair.bp.MachO(subject.KERNEL);g=subject.geometry(kernel,m)
        self.assertNotEqual(kernel.index(b'XNULDRST'),g['slot_file'])
        self.assertEqual(kernel[g['slot_file']:g['slot_file']+32],b'XNULDRST'+bytes(24))
        bad=bytearray(kernel);bad[g['slot_file']+8]=1
        with self.assertRaises(ValueError):subject.geometry(bytes(bad),m)
    def test_nonreturn_jump(self):
        import unicorn as u
        from unicorn import arm64_const as a
        from efi_vm_return import PAGE
        from par_firmware import section
        lines=subject.read_bounded(self.p/'os-stage0.map',128<<10).decode('ascii').splitlines()
        [func]=[int(line.split()[2],16) for line in lines if ' plq110_os_enter ' in line]
        _,_,(rva,code)=section(self.efi)
        c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);c.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX)
        c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
        base=0x58000000;g={k:int(v,16) for k,v in self.profile['geometry'].items()}
        c.mem_map(base,0x10000,u.UC_PROT_READ|u.UC_PROT_EXEC);c.mem_write(base+rva,code)
        for pg in {g['slot']&-PAGE,g['entry']&-PAGE}:c.mem_map(pg,PAGE)
        before=struct.pack('<4Q',int.from_bytes(b'XNULDRST','little'),0,0,subject.SLIDE)
        c.mem_write(g['slot'],before)
        c.reg_write(a.UC_ARM64_REG_PSTATE,0x2c5)
        c.cpr_write(3,0,1,0,0,0x3454593d)
        for reg,val in ((a.UC_ARM64_REG_X0,g['entry']),(a.UC_ARM64_REG_X1,g['ba']),(a.UC_ARM64_REG_X2,g['slot'])):c.reg_write(reg,val)
        writes=[]
        c.hook_add(u.UC_HOOK_MEM_WRITE,lambda cpu,k,p,n,v,data:writes.append((p,n,v)))
        c.emu_start(base+func,g['entry'],count=80,timeout=1000000)
        self.assertEqual(c.reg_read(a.UC_ARM64_REG_PC),g['entry'])
        self.assertEqual(c.reg_read(a.UC_ARM64_REG_X0),g['ba'])
        self.assertEqual(c.cpr_read(3,0,1,0,0)&0x1005,0)
        self.assertEqual(c.reg_read(a.UC_ARM64_REG_PSTATE)&0x3c0,0x3c0)
        self.assertEqual(writes,[(g['slot']+16,8,int.from_bytes(b'PLQ6EBS1','little'))])
        self.assertEqual(bytes(c.mem_read(g['slot'],32)),before[:16]+b'PLQ6EBS1'+before[24:])


if __name__=='__main__':unittest.main()
