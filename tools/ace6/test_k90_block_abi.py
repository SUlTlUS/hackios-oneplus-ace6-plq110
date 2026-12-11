"""Compare the actual K90 loader and XNU storage mailbox layouts."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / 'hackios-xnu-kernel'
FILES = (
    KERNEL / 'xnuloader/loader_03_ufs_block_watch.inc',
    KERNEL / 'xnu/files/bsd/dev/annibale/annibale_ufs.c',
)


def program(path):
    text = path.read_text()
    start = text.index('struct loader_block_part {')
    end = text.index('_Static_assert(', start)
    declarations = text[start:end]
    return '''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#define BLOCK_MAX_PARTS 160
''' + declarations + '''
int main(void) {
    printf("%zu %zu %zu %zu %zu %zu %zu %zu %zu %zu\\n",
      sizeof(struct loader_block), sizeof(struct loader_block_part),
      offsetof(struct loader_block, ask), offsetof(struct loader_block, answer),
      offsetof(struct loader_block, part), offsetof(struct loader_block, native),
      offsetof(struct loader_block, loader_native), offsetof(struct loader_block, kernel_native),
      offsetof(struct loader_block_part, start_lba), offsetof(struct loader_block_part, lun));
    return 0;
}
'''


class TestK90BlockAbi(unittest.TestCase):
    def test_loader_and_kernel_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            outputs = []
            for index, path in enumerate(FILES):
                source, exe = Path(tmp) / f'abi{index}.c', Path(tmp) / f'abi{index}'
                source.write_text(program(path))
                subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', str(source),
                                '-o', str(exe)], check=True)
                outputs.append(subprocess.check_output([str(exe)], text=True).strip())
            self.assertEqual(outputs[0], outputs[1], 'loader and kernel mailbox ABI differ')


if __name__ == '__main__':
    unittest.main()
