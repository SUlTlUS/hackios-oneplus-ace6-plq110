"""A missing USB device must not count as a successful B-slot boot."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'mac' / 'local'))
import k90_flash_slot_b as flash


class ColdBootVerificationTest(unittest.TestCase):
    def test_no_enumeration_is_not_success(self):
        def command(args, timeout):
            if 'flash' in args:
                return 0, b"Sending 'boot_b' OKAY\nWriting 'boot_b' OKAY\n"
            if 'set_active' in args:
                return 0, b'OKAY'
            return 0, b''

        def value(_command, _serial, key):
            return {'product': 'sun', 'unlocked': 'yes', 'is-userspace': 'no',
                    'current-slot': 'b' if value.activated else 'a',
                    'slot-successful:a': 'yes', 'slot-unbootable:a': 'no',
                    'slot-unbootable:b': 'no', 'slot-retry-count:b': '7'}[key]

        def command_and_mark(args, timeout):
            result = command(args, timeout)
            if 'set_active' in args:
                value.activated = True
            return result

        value.activated = False
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(flash, 'preflight_boot_image', return_value={'sha256': 'expected'}), \
             patch.object(flash, 'setup_env', return_value={}), \
             patch.object(flash, 'make_obs_dir', return_value=Path(tmp)), \
             patch.object(flash, 'find_factory_serial', return_value='serial'), \
             patch.object(flash.device, 'cmd', side_effect=command_and_mark), \
             patch.object(flash.device, 'value', side_effect=value), \
             patch.object(flash, 'wait_xnuloader_or_factory', return_value=('no_fallback', '')):
            with self.assertRaisesRegex(ValueError, 'boot and USB status are unknown'):
                flash.flash_activate(Path('boot.img'), 'expected', True)
            events = (Path(tmp) / 'events.jsonl').read_text()
            self.assertIn('b_slot_cold_boot_unverified', events)
            self.assertNotIn('b_slot_cold_boot_no_fallback', events)


if __name__ == '__main__':
    unittest.main()
