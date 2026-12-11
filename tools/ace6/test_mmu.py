"""Check the host bootstrap walk, including invalid and repeated descriptors."""

import importlib.util
import json
import os
import struct
import unittest

from board import ROOT
from mmu import BLOCK, PAGE, page_map
from checkpoint import VECTOR_KERNEL, bundle_target


class MmuTests(unittest.TestCase):
    def setUp(self):
        self.ram=bytearray(5*PAGE)
        self.window=(0x900000000,0x940000000)
        self.pool=(self.window[0],self.window[0]+len(self.ram))
        self.child=self.pool[0]+2*PAGE
        self.store(0,self.child|3)
        self.store(2*PAGE,self.window[0]|0x40000000000601)

    def store(self,off,value):
        struct.pack_into("<Q",self.ram,off,value)

    def walk(self):
        def read(at,n):
            pos=at-self.pool[0]
            return self.ram[pos:pos+n]
        return page_map(read,self.pool[0],self.pool,self.window)

    def test_known_block_and_table(self):
        self.assertEqual(self.walk(),({0:self.window[0]},{self.child}))

    def test_reject_outside_or_repeated_child_and_wrong_permissions(self):
        for offset,value in [(0,self.pool[1]|3),(0,self.pool[0]|3),(0,self.child|1),(8,self.child|3),
                             (256*8,self.child|3),(2*PAGE,self.window[1]|0x40000000000601),
                             (2*PAGE,(self.window[0]-BLOCK)|0x40000000000601),(2*PAGE,self.window[0]|1)]:
            with self.subTest(offset=offset,value=value):
                prev=self.ram[:]
                self.store(offset,value)
                with self.assertRaises(ValueError):
                    self.walk()
                self.ram=prev

    def test_mmu_bundle_requires_replay(self):
        m=dict(checkpoints=[999,5],launch_checkpoint=5,kernel=dict(kernel_sha256=VECTOR_KERNEL))
        with self.assertRaises(ValueError):
            bundle_target(m)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_PRIVATE") and importlib.util.find_spec("unicorn"),
                         "needs the private release kernel and Unicorn 2.1.4")
    def test_release_bootstrap_cpu_replay(self):
        from loader import inspect_kernel
        base=ROOT/"out/ace6"
        layout=json.loads((base/"xnu26/manifest.json").read_text())["inputs"]["layout"]
        report=inspect_kernel(base/"inputs/xnu26-release.bin",layout,5)["bootstrap_mmu"]
        self.assertEqual((report["blocks_per_alias"],report["table_pages"]),(487,5))
        lo,hi=map(lambda x:int(x,0),report["table_pool"])
        self.assertTrue(lo<=int(report["write_first"],0)<int(report["write_end"],0)<=hi)
        self.assertFalse(report["hardware_tested"])
