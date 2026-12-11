"""Finite tests for the fixed rooted PLQ110 CP20 EFI and physical VM witnesses."""
import os
from pathlib import Path
import struct
import sys
import unittest

HERE=Path(__file__).resolve().parent
for path in (HERE,HERE/'mac/ram',HERE/'mac/local'):
    sys.path.insert(0,str(path))
import rooted_replay as review
import rooted_loader as pair


class Profile(unittest.TestCase):
    def test_stamps(self):
        root=struct.unpack('<8s8Q32s32s32s',pair.STAMP)
        self.assertEqual(root[:9],(b'PLQ1R20A',20,0xc0000000,64<<20,0x900000000,6<<30,
                                 4<<20,0x9ccd90aeae8d77fc,24892464))
        self.assertEqual([x.hex() for x in root[9:]],[pair.CARRIER,pair.KERNEL,pair.bp.ROOT_SHA])
        self.assertEqual(pair.DT_STAMP[:16],b'AC6RDT20'+(20).to_bytes(8,'little'))
        self.assertEqual(pair.DT_STAMP[16:],pair.root_config.BIND_STAMP[16:])

    def test_mismatched_source(self):
        for s in ('no marker','xx'):
            with self.assertRaises(ValueError):pair.one(s,'x','made a change')
        for s in ('open middle','close open','open open close'):
            with self.assertRaises(ValueError):pair.span(s,'open','close','replaced')

    def test_no_candidate_substitution(self):
        with self.assertRaises(ValueError):review.inspect(b'not an EFI',b'not the fixture')


@unittest.skipUnless(os.environ.get('ACE6_ROOTED_PAIR'),'requires the private paired EFI')
class LinkedImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dest=Path(os.environ['ACE6_ROOTED_PAIR'])
        cls.raw=pair.checked(cls.dest/'rooted-cp20.efi',review.PIN,2<<20)
        cls.old=pair.checked(pair.BASE/'mac-build/par-firmware-6aeplwje/private.efi',review.vm_return.EFI,2<<20)

    def test_image(self):
        self.assertEqual(review.inspect(self.raw,self.old)['ctx_bytes'],392)
        with self.assertRaises(ValueError):review.inspect(self.old,self.raw)
        with self.assertRaises(ValueError):review.inspect(self.raw[:-1],self.old)

    def test_reachable_vm_readback(self):
        import unicorn as u
        from unicorn import arm64_const as a
        from par_firmware import section
        _,_,(va,code)=section(self.raw)
        origin=0x60000000; done=origin+0x10000
        # RVA from the current link map. Check that it labels the exact routine.
        m=pair.read_bounded(self.dest/'rooted-cp20.map',128<<10).decode().splitlines()
        lines=[l.split() for l in m if ' rooted_vm_globals ' in l]
        self.assertEqual([int(line[2],16) for line in lines],[0x59b8])
        p=0x9031cd000
        case={p+0x28:(0xfffffff03d244000,8),p+0x30:(0xfffffff1be244000,8),
              p+0x2e0:(0xfffffff1be244000,8),p+0x138:(0x9061f4000,8),
              p+0x120:(14,4),0x90513fab0:(0,8)}
        for alter,value in ((None,0),(p+0x120,12),(p+0x138,0x9061f4001),
                            (p+0x2e0,0),(p+0x28,0xfffffff049d50000),(0x90513fab0,1)):
            cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);cpu.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
            cpu.mem_map(origin,0x20000,u.UC_PROT_READ|u.UC_PROT_EXEC);cpu.mem_write(origin+va,code)
            for page in {x&-4096 for x in case}:cpu.mem_map(page,4096,u.UC_PROT_READ)
            for x,(n,w) in case.items():cpu.mem_write(x,(value if x==alter else n).to_bytes(w,'little'))
            reads=[]
            def read(c,k,addr,width,v,ud):
                self.assertIn(addr,case);self.assertEqual(width,case[addr][1]);reads.append(addr)
            cpu.hook_add(u.UC_HOOK_MEM_READ,read)
            cpu.reg_write(a.UC_ARM64_REG_LR,done)
            cpu.emu_start(origin+0x59b8,done,count=128,timeout=1000000)
            self.assertEqual(cpu.reg_read(a.UC_ARM64_REG_PC),done)
            self.assertEqual(cpu.reg_read(a.UC_ARM64_REG_W0),int(alter is None))
            if alter is None:self.assertEqual(set(reads),set(case))


if __name__=='__main__':unittest.main()
