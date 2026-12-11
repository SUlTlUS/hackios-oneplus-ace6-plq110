"""Check the boundary between the GOP pixel buffer and XNU's page rounding."""
import os
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'mac/ram'))
try:
    import clock_display_review as display
finally:
    sys.path.remove(str(HERE / 'mac/ram'))


class ConsoleMemoryTests(unittest.TestCase):
    def test_page_tail_is_outside_gop(self):
        gop = (display.BASE, 14246400, 1272, 2800, 1272)
        reserve = (display.BASE, display.RESERVED)
        request = (display.BASE, 0xfd598000)
        r = display.geometry(gop, reserve, reserve, request)
        self.assertEqual(r['trailing_bytes'], 7680)
        self.assertEqual(r['gop_end'], '0xfd596200')
        for args in ((gop, reserve, (display.BASE, gop[1]), request),
                     (gop, reserve, reserve, (display.BASE, int(r['gop_end'], 0))),
                     ((gop[0], 0xd98000, *gop[2:]), reserve, reserve, request)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                display.geometry(*args)

    @unittest.skipUnless(os.environ.get('ACE6_CLOCK_DISPLAY_STOP'), 'needs original board evidence')
    def test_board_record_and_xnu_stop(self):
        board = Path(os.environ['ACE6_TEST_IRQ_FDT']).parent
        actual = Path(os.environ['ACE6_TEST_ROOT_CONFIG_LOG'])
        stop = Path(os.environ['ACE6_CLOCK_DISPLAY_STOP'])
        r = display.review(board, actual, stop)
        self.assertEqual(r['xnu_mapping_bytes'], 14254080)
        self.assertFalse(r['hardware_boot_authorized'])
        self.assertFalse(r['pixel_access_seen'])
        with self.assertRaises(ValueError):
            display.review(board, stop, stop)


if __name__ == '__main__':
    unittest.main()
