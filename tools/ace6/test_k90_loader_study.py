"""Check the non-deployable K90 loader study staging boundaries."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

SOURCE = Path(__file__).parent / 'mac/local/k90_loader_study.py'
spec = importlib.util.spec_from_file_location('k90_loader_study', SOURCE)
study = importlib.util.module_from_spec(spec)
spec.loader.exec_module(study)


class TestStudyStaging(unittest.TestCase):
    def test_only_copied_sources_are_modified(self):
        original = (study.SOURCE / 'loader_03_ufs_block_watch.inc').read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hashes = study.stage(root)
            self.assertEqual(hashes['loader_03_ufs_block_watch.inc'], study.sha(original))
            self.assertEqual((study.SOURCE / 'loader_03_ufs_block_watch.inc').read_bytes(), original)
            combined = '\n'.join(p.read_text() for p in root.iterdir() if p.suffix in ('.c', '.inc'))
            self.assertNotIn('->write_blocks', combined)
            self.assertNotIn('ufs->set(ufs, target)', combined)
            self.assertEqual(combined.count('plq_study_write_block(bio,'), 11)


if __name__ == '__main__':
    unittest.main()
