"""Exercise the linked OS child against explicit EFI and CPU models only."""
import os
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parent
for p in (HERE,HERE/'mac/local',HERE/'mac/ram'):
    sys.path.insert(0,str(p))


@unittest.skipUnless(os.getenv('ACE6_OS_CHILD_REPLAY'),'requires private OS child and carrier')
class Child(unittest.TestCase):
    def test_full_normal_handoff_and_map_retry(self):
        import os_child_replay as r
        for case in ('handoff','stale-key'):
            with self.subTest(case=case):
                result=r.run(Path(os.environ['ACE6_OS_CHILD_REPLAY']),case)
                self.assertTrue(result['reached_kernel_entry'])
                self.assertEqual(result['services'].count('exit'),1+(case=='stale-key'))
                self.assertFalse(result['userspace_observed'])

    def test_failures_do_not_enter_kernel(self):
        import os_child_replay as r
        for case in ('bad-owner','bad-root','partial'):
            with self.subTest(case=case):
                result=r.run(Path(os.environ['ACE6_OS_CHILD_REPLAY']),case)
                self.assertFalse(result['reached_kernel_entry'])
                self.assertEqual(result['standard_reset_requested'],case=='partial')
                self.assertFalse(result['physical_hardware'])
