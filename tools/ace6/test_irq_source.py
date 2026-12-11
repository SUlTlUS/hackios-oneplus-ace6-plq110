"""Offline FDT declarations and structural fixtures. No code is fetched from a device."""
import struct
import unittest

import irq_source as irq
from hardware import parse_fdt,read_bounded

def c(*v):return b''.join(struct.pack('>I',x) for x in v)

def tree():
    return {'':{'interrupt-parent':c(1)},
            '/gic':{'compatible':b'arm,gic-v3\0','#address-cells':c(0),'#interrupt-cells':c(3),
                    'phandle':c(1),'interrupt-controller':b''},
            '/gpio':{'#interrupt-cells':c(2),'interrupt-controller':b'','phandle':c(2),
                     'interrupts':c(0,8,4),'interrupt-names':b'upstream\0'}}

class IntidSourceTests(unittest.TestCase):
    def test_inherited_and_cross_domain(self):
        d=tree();d['/gpio/key']={'interrupt-parent':c(2),'interrupts':c(8,4)}
        d['/bus']={'status':b'disabled\0'};d['/bus/uart']={'interrupts':c(0,8,4)}
        r=irq.query(d,40,'/gic');self.assertEqual(r['other_domain_specifiers'],1)
        self.assertEqual([n['path'] for n in r['matches']],['/gpio','/bus/uart'])
        self.assertEqual(r['matches'][0]['child_declarations_in_its_own_domain'],1)
        self.assertFalse(r['matches'][1]['available_in_tree']);self.assertFalse(r['unresolved'])
    def test_extended_mixed_widths_and_holes(self):
        d=tree();d['/mix']={'interrupts':c(0,4,4),'interrupts-extended':c(2,14,1,0,1,2,0,4),
                            'interrupt-names':b'gpio\0unused\0espi\0'}
        report=irq.query(d,4096,'/gic');m,=report['matches']
        self.assertEqual((m['path'],m['index'],m['interrupt_name'],m['property']),('/mix',2,'espi','interrupts-extended'))
        self.assertEqual(irq.query(d,36,'/gic')['matches'],[])
    def test_invalid_virq_ranges(self):
        self.assertEqual(irq.intid_arg('0040'),40);self.assertEqual(irq.intid_arg('0x28'),40)
        for x in (0,27,1020,1056,4095,5120):
            with self.assertRaises(ValueError):irq.query(tree(),x,'/gic')
        self.assertEqual(irq.decode_gic((1,11,4,7)),('PPI',27,4))
        self.assertEqual(irq.decode_gic((3,63,4)),('EPPI',1119,4))
        self.assertIsNone(irq.decode_gic((0,988,4)))
    def test_bad_parent_no_fallback(self):
        d=tree();d['/bad']={'interrupts':c(0,0,4),'interrupts-extended':c(999,0,0,4)}
        r=irq.query(d,32,'/gic');self.assertEqual(r['matches'],[])
        self.assertEqual(r['unresolved_nodes'],[{'path':'/bad','problem':'unresolved interrupt phandle'}])
    def test_map_and_no_guess_for_ambiguous(self):
        d=tree();d['/nexus']={'#address-cells':c(1),'#interrupt-cells':c(1),'phandle':c(3),
                              'interrupt-map-mask':c(0xff,0xf),'interrupt-map':c(1,2,1,0,11,4)}
        d['/nexus/child@101']={'reg':c(0x101),'interrupts':c(0x12)}
        r=irq.query(d,43,'/gic');self.assertEqual(r['matches'][0]['interrupt_map_chain'],['/nexus'])
        d['/nexus']['interrupt-map']*=2
        r=irq.query(d,43,'/gic');self.assertFalse(r['matches']);self.assertIn('missing or ambiguous interrupt-map row',r['unresolved'])
        d['/nexus']['interrupt-map-pass-thru']=c(0,1)
        self.assertIn('unsupported interrupt-map-pass-thru',irq.query(d,43,'/gic')['unresolved'])
    def test_provider_does_not_parent_itself(self):
        d=tree();d['/gpio']['linux,phandle']=c(2)
        t=irq.Tree(d,'/gic');self.assertEqual(t.provider('/gpio'),'/gic')
        d['/dup']={'phandle':c(2)}
        with self.assertRaises(ValueError):irq.Tree(d,'/gic')
    @unittest.skipUnless(irq.DEFAULT.is_file(),'private PLQ110 capture unavailable')
    def test_real_tree_coverage_and_cascade(self):
        d,_=parse_fdt(read_bounded(irq.DEFAULT,4<<20));t=irq.Tree(d,irq.GIC);rows,un,other=t.inventory()
        self.assertEqual([sum(r['kind']==k for r in rows) for k in ('SPI','PPI','ESPI')],[363,6,0])
        self.assertEqual([(r['path'],r['index']) for r in rows if r['intid']==27],[('/soc/timer',2)])
        self.assertEqual((sum(other.values()),un),(138,{'short interrupts entry':1}))
        r=irq.captured(261);self.assertEqual(r['capture_sha256'],irq.CAPTURE_SHA)
        self.assertEqual(r['interrupt_map_nodes'],0)
        self.assertTrue(any(v['path']=='/soc/qcom,ipcc@406000' and v['child_declarations_in_its_own_domain']==12 for v in r['matches']))

if __name__=='__main__':unittest.main()
