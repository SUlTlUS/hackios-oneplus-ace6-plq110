"""Integration checks for the host's selected EFI-to-kernel diagnostic image."""
import os
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parent
for path in (HERE,HERE/'mac/local',HERE/'mac/ram'):sys.path.insert(0,str(path))
import os_child_replay as child
import os_exit_pair as pair
import os_exit_review as review
import os_progress as progress


class Pins(unittest.TestCase):
    def test_new_kernel_and_its_real_slot(self):
        self.assertEqual(pair.KERNEL_SHA,child.TRACE_KERN)
        self.assertEqual(child.PINS[child.TRACE_CHILD],child.TRACE_TREE)
        self.assertEqual(pair.SLOT_PA,0x9035467f0)
        self.assertNotEqual(pair.SLOT_PA,pair.board.SLOT_PA)
        self.assertNotEqual(child.TRACE_CHILD,child.TRACE_BASE)

    def test_old_kernel_and_core_remain_separate(self):
        self.assertEqual(progress.named_pin('osxtr'),progress.EXIT_PIN)
        self.assertNotEqual(progress.named_pin('osgopd').core_sha256,progress.EXIT_PIN.core_sha256)
        with self.assertRaises(ValueError):progress.named_pin('osxtx')


@unittest.skipUnless(os.environ.get('ACE6_OS_EXIT_REVIEW'),'requires the reviewed local artifacts')
class Replay(unittest.TestCase):
    def setUp(self):
        self.pin=progress.EXIT_PIN
        self.profile,self.headers=progress.checked_pair(self.pin)

    def test_loaded_artifacts_and_no_stale_next_challenge(self):
        review.reviewed(self.pin,self.profile,progress.BOARD_PIN)
        with self.assertRaisesRegex(ValueError,'challenge reused'):
            review.reviewed(self.pin,self.profile,self.pin)

    def test_wrong_kernels_are_rejected(self):
        with self.assertRaisesRegex(ValueError,'wrong XNU'):
            review.reviewed(self.pin,{**self.profile,'kernel_sha256':child.BOARD_KERN},progress.BOARD_PIN)

    def test_wrong_core_digest_is_rejected(self):
        from dataclasses import replace
        bad=replace(self.pin,core_sha256='0'*64)
        with self.assertRaisesRegex(ValueError,'DXE display evidence'):
            review.reviewed(bad,self.profile,progress.BOARD_PIN)

    def test_full_child_halts_before_exit_with_wrong_final_owner(self):
        trace=child.run(self.pin.pair,'bad-final-owner')
        self.assertEqual(trace['actual_trace_stages'],[0x10,0x11,0xa2])
        self.assertNotIn('exit',trace['services'])
        self.assertFalse(trace['physical_hardware'])

    def test_failed_display_validation_does_not_change_handoff(self):
        trace=child.run(self.pin.pair,'denied-display')
        self.assertEqual(trace['model_pixel_writes'],0)
        self.assertTrue(trace['reached_kernel_entry'])


if __name__=='__main__':unittest.main()
