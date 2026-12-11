from pathlib import Path
import errno
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent/'mac/local'))
import apple_volume_store as v

@unittest.skipUnless(all((v.DIRECTORY/x[0]).is_file() for x in v.VOLUMES.values()),'requires the original two private volumes')
class OriginalStore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store=v.OriginalVolumes()
        cls.addClassCleanup(cls.store.close)

    def test_real_sources_beyond_packed_blocks(self):
        receipt=v.audit(self.store)
        self.assertEqual(receipt['volumes']['os']['container_uuid'],'e28e7fb5-863c-4a96-a2dc-079fa23c1c46')
        self.assertEqual(len(receipt['volumes']['systemos']['ranges']),18)
        self.assertFalse(receipt['network_listener'] or receipt['device_connected_to_backend'])

    def test_invalid_source_and_boundaries(self):
        invalid=[('bad',0,512,errno.ENODEV),('os.dmg',0,512,errno.ENODEV),('os',-512,512,errno.EINVAL),
                 ('os',1,512,errno.EINVAL),('os',0,0,errno.EINVAL),('os',0,511,errno.EINVAL),
                 ('systemos',v.VOLUMES['systemos'][1],512,errno.EINVAL),('systemos',0,v.MAX_READ+512,errno.EINVAL)]
        for name,off,n,code in invalid:
            with self.assertRaises(OSError) as e:self.store.read(name,off,n)
            self.assertEqual(e.exception.errno,code)
        self.assertFalse(hasattr(self.store,'write'))

if __name__=='__main__':unittest.main()
