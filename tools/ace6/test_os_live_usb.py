"""Check the K90 log wrap contract and the Ace 6 host capture boundary."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE / 'mac/local'))

import os_live_usb_round as live_round


class LiveUsbTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which('cc'), 'requires a host C compiler')
    def test_snapshot_keeps_boot_prefix_and_rotates_ring(self):
        code = r'''
#include "LiveLogSnapshot.h"
#include <assert.h>

static unsigned char buffer[PLQ110_LIVE_CAPACITY], snapshot[PLQ110_LIVE_CAPACITY];

int main(void) {
    unsigned int length = 5, cursor = 0;
    unsigned char wrapped = 0;
    struct plq110_live_source source = {buffer, &length, &cursor, &wrapped};
    buffer[0] = 'B';
    buffer[4] = 'E';
    assert(plq110_live_snapshot(&source, snapshot) == 5);
    assert(snapshot[0] == 'B' && snapshot[4] == 'E');

    length = PLQ110_LIVE_CAPACITY - 1; /* K90 stops updating len at first wrap. */
    cursor = 2;
    wrapped = 1;
    unsigned int head = PLQ110_LIVE_HEAD;
    buffer[head] = 'Y';
    buffer[head + 1] = 'Z';
    buffer[head + 2] = 'A';
    assert(plq110_live_snapshot(&source, snapshot) == PLQ110_LIVE_CAPACITY);
    assert(snapshot[0] == 'B' && snapshot[head] == 'A');
    assert(snapshot[length - 1] == 'Y' && snapshot[length] == 'Z');

    cursor = PLQ110_LIVE_RING;
    assert(plq110_live_snapshot(&source, snapshot) == 0);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'snapshot'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-I', str(ROOT / 'devices/ace6/log'), '-x', 'c', '-',
                            '-o', binary], input=code.encode(), check=True)
            subprocess.run([binary], check=True)

    def test_capture_targets_only_resident_usb_and_saves_completed_transfer(self):
        serial = live_round.SERIAL

        def run(argv, _):
            if argv == ['fastboot', 'devices']:
                return 0, f'{serial}\tfastboot\n'.encode()
            self.assertEqual(argv[:3], ['fastboot', '-s', serial])
            if argv[3:] == ['getvar', 'product']:
                return 0, b'product: plq110-live\n'
            if argv[3:] == ['oem', 'log']:
                return 0, b'OKAY'
            self.assertEqual(argv[3], 'get_staged')
            Path(argv[4]).write_bytes(b'first kernel message\n')
            return 0, b'OKAY'

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log.txt'
            self.assertTrue(live_round.capture(run, path))
            self.assertEqual(path.read_bytes(), b'first kernel message\n')

    def test_capture_ignores_factory_endpoint(self):
        def factory(argv, _):
            self.assertEqual(argv, ['fastboot', 'devices'])
            return 0, b'factory-device\tfastboot\n'

        self.assertFalse(live_round.capture(factory, Path('unused.log')))
