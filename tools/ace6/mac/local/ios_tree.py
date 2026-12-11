"""Build a MobileGestalt-complete v57 Apple-format hardware tree for PLQ110 iOS 26 boot."""
import re
import struct
import time

from hardware import parse_fdt, read_bounded
from layout import require
import os_tree
import rooted_loader as paired

CPU_AFFINITY = (0x0, 0x100, 0x200, 0x300, 0x400, 0x500, 0x10000, 0x10100)
LIVE_CPU_AFFINITY = tuple(reversed(CPU_AFFINITY[1:]))

IDENTITY_V57_H = paired.ROOT / 'hackios-xnu-kernel/xnuloader/identity_v57.h'


def _parse_v57_tables() -> dict[str, dict[str, bytes]]:
    src = IDENTITY_V57_H.read_text()

    def parse_table(prefix: str) -> dict[str, bytes]:
        m_props = re.search(
            rf'static const struct identity_prop {prefix}\[\]\s*=\s*\{{(.*?)\}};',
            src,
            re.DOTALL,
        )
        m_data = re.search(
            rf'static const unsigned char {prefix}_data\[\]\s*=\s*\{{(.*?)\}};',
            src,
            re.DOTALL,
        )
        require(m_props is not None and m_data is not None, f'missing {prefix} in identity_v57.h')
        blob = bytes(int(h, 16) for h in re.findall(r'0x[0-9a-fA-F]+', m_data.group(1)))
        out = {}
        for name, off_s, ln_s in re.findall(r'\{\s*"([^"]+)"\s*,\s*(\d+)\s*,\s*(\d+)\s*\}', m_props.group(1)):
            off, ln = int(off_s), int(ln_s)
            require(off + ln <= len(blob), f'out-of-bounds prop {name} in {prefix}')
            out[name] = blob[off:off + ln]
        return out

    return {
        'root': parse_table('v57_identity_root'),
        'product': parse_table('v57_identity_product'),
        'haptics': parse_table('v57_identity_haptics'),
        'buttons': parse_table('v57_identity_buttons'),
        'audio': parse_table('v57_identity_audio'),
    }


def _padded32(text: str) -> bytes:
    raw = text.encode('ascii')
    require(len(raw) < 32, f'padded string too long: {text}')
    return raw.ljust(32, b'\x00')


def make(md0: int, md1: int, run_id: bytes, seed: bytes, *, md1_size: int = 4 << 20, live_usb: bool = False) -> bytes:
    tables = _parse_v57_tables()
    base = os_tree.make(md0, run_id, seed)
    root_props, children = os_tree.decode(base)

    fdt = paired.checked(paired.BASE / 'private/runtime.dtb', os_tree.FDT_SHA, 4 << 20)
    stock, _ = parse_fdt(fdt)
    plq_compat = stock['']['compatible']
    require(b'qcom,sun' in plq_compat.split(b'\0'), 'different board SOC')

    # Root properties: first property MUST remain 'name'
    new_root = {'name': root_props['name']}
    for k, v in tables['root'].items():
        new_root[k] = v
    new_root['platform-name'] = b't8150\x00'
    new_root['plq110-board'] = b'OnePlus Ace 6 PLQ110\x00'
    new_root['plq110-compatible'] = plq_compat
    new_root['serial-number'] = _padded32('ANN00PLQ0001')
    new_root['mlb-serial-number'] = _padded32('ANN00PLQ0001MLB00')
    new_root['model-number'] = _padded32('MQAC2')
    new_root['region-info'] = _padded32('LL/A')
    new_root['regulatory-model-number'] = _padded32('A1865')
    new_root['#address-cells'] = root_props['#address-cells']
    new_root['#size-cells'] = root_props['#size-cells']

    new_children = []
    for cp_props, c_kids in children:
        cname = cp_props['name'].rstrip(b'\0').decode()
        if cname == 'chosen':
            p = dict(cp_props)
            p['debug-enabled'] = struct.pack('<I', 1)
            p['boot-epoch'] = struct.pack('<Q', int(time.time()))
            p['unique-chip-id'] = struct.pack('<Q', 0x0000414e4e30001)
            p['chip-id'] = struct.pack('<I', 0x8150)
            p['board-id'] = struct.pack('<I', 0x08)
            p['mac-address-wifi0'] = bytes((0x02, 0x41, 0x4e, 0x4e, 0x00, 0x01))
            p['mac-address-bluetooth0'] = bytes((0x02, 0x41, 0x4e, 0x4e, 0x00, 0x02))
            p['boot-manifest-hash'] = b'annibale'.ljust(48, b'\x00')
            p['software-behavior'] = bytes(16)
            p['firmware-version'] = b'iBoot-8422.100.650\x00'
            for k in (
                'certificate-production-status',
                'certificate-security-mode',
                'effective-production-status-ap',
                'effective-security-mode-ap',
                'secure-boot',
                'production-cert',
            ):
                p[k] = struct.pack('<I', 1)
            p['development-cert'] = struct.pack('<I', 0)

            new_kids = []
            for kp, kk in c_kids:
                if kp['name'] == b'memory-map\x00':
                    kp = dict(kp)
                    kp['RAMDisk1'] = struct.pack('<QQ', md1, md1_size)
                new_kids.append((kp, kk))
            new_children.append((p, new_kids))
        elif cname == 'defaults':
            p = dict(cp_props)
            p['kern.vm_compressor'] = struct.pack('<I', 2)
            new_children.append((p, c_kids))
        elif cname == 'cpus':
            require(len(c_kids) == 1, 'unexpected base /cpus count')
            base_cpu = c_kids[0][0]
            cpu_kids = []
            for i, mpidr in enumerate(LIVE_CPU_AFFINITY if live_usb else CPU_AFFINITY):
                cp = {
                    'name': f'cpu{i}\0'.encode('ascii'),
                    'device_type': b'cpu\0',
                    'state': b'running\0' if i == 0 else b'waiting\0',
                    'reg': struct.pack('<I', mpidr),
                    'cpu-id': struct.pack('<I', i),
                }
                for fk in (
                    'timebase-frequency',
                    'fixed-frequency',
                    'clock-frequency',
                    'bus-frequency',
                    'memory-frequency',
                    'peripheral-frequency',
                ):
                    if fk in base_cpu:
                        cp[fk] = base_cpu[fk]
                if mpidr < 0x10000:
                    cp['small-core'] = struct.pack('<I', 1)
                cpu_kids.append((cp, []))
            new_children.append((cp_props, cpu_kids))
        else:
            new_children.append((cp_props, c_kids))

    # /product with /product/haptics and /product/audio
    prod_props = {'name': b'product\x00'}
    for k, v in tables['product'].items():
        if k == 'artwork-display-gamut':
            prod_props[k] = b'sRGB\x00'
        else:
            prod_props[k] = v

    haptics_props = {'name': b'haptics\x00', **tables['haptics']}
    audio_props = {'name': b'audio\x00', **tables['audio']}
    new_children.append((prod_props, [(haptics_props, []), (audio_props, [])]))

    # /buttons
    buttons_props = {'name': b'buttons\x00', **tables['buttons']}
    new_children.append((buttons_props, []))

    raw = os_tree.encode((new_root, new_children))
    decoded = os_tree.decode(raw)
    root_names = {c[0]['name'].rstrip(b'\0').decode() for c in decoded[1]}
    require(
        len(raw) <= 0x10000
        and root_names == {'chosen', 'defaults', 'product', 'buttons', 'options', 'pram', 'cpus', 'arm-io'}
        and raw.count(seed) == 1
        and raw.count(run_id) == 1,
        'invalid v57 iOS device tree',
    )
    return raw
