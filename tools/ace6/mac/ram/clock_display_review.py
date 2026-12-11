"""Compare a stopped XNU console mapping with firmware records offline."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

TOOLS = Path(__file__).resolve().parents[2]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from board import native_layout
from hardware import parse_fdt, read_bounded

BASE = 0xfc800000
RESERVED = 0x02b00000
WIDTH, HEIGHT, STRIDE, BPP = 1272, 2800, 1272, 4
PAGE = 16384
LOG = 'f3ea3579ae7098340ea176c5153aeaa5e0cc8d5c363b41ab00af7d9add982adf'
TREE = '64dc0f24aaf181a6c9ec8a979755275534da49149315693dddb3b535139614d3'
XBL = '5e5e1e2bd8cf84b801dfcecfcb27a186a4dded56852b956f91f375333addd8ed'
KERNEL = '2ee8225a21a24b5f3a4cbd485c8a70480d1db560f7697c030f4fc330af73ae91'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def bound(path, maximum, digest):
    raw = read_bounded(path, maximum)
    need(hashlib.sha256(raw).hexdigest() == digest, 'historical input digest changed')
    return raw


def geometry(gop, native, reserved, vm):
    """Return address bounds only. In particular padding is never pixel memory."""
    base, length, width, height, stride = gop
    need((base, width, height, stride) == (BASE, WIDTH, HEIGHT, STRIDE)
         and length == stride * BPP * height, 'different GOP mode or byte count')
    need(native == reserved == (BASE, RESERVED), 'inconsistent display reservations')
    end = base + length
    mapped_end = (end + PAGE - 1) & -PAGE
    need(vm == (base, mapped_end) and mapped_end <= base + RESERVED,
         'XNU request differs from rounded display geometry')
    return dict(base=hex(base), reserved_end=hex(base + RESERVED),
                gop_bytes=length, gop_end=hex(end), xnu_mapping_end=hex(mapped_end),
                xnu_mapping_bytes=mapped_end - base, trailing_bytes=mapped_end - end)


def review(board, log, stopped):
    nodes, _ = parse_fdt(bound(board / 'runtime.dtb', 16 << 20, TREE))
    root = nodes['/reserved-memory']
    need(root.get('#address-cells') == root.get('#size-cells') == struct.pack('>I', 2)
         and root.get('ranges') == b'', 'different runtime address translation')
    reserved = struct.unpack('>QQ', nodes['/reserved-memory/splash_region']['reg'])
    layout = native_layout(bound(board / 'xbl_config.img', 48_000_000, XBL))
    matches = [n['properties'] for n in layout['memory_nodes']
               if n['properties']['mem-label']['ascii'] == 'Display_Reserved']
    need(len(matches) == 1, 'multiple or missing XBL display reservations')
    props = matches[0]
    need((props['cache-attributes']['hex'], props['memory-type']['hex'],
          props['resource-type']['hex']) == ('20', '00', '05'), 'different XBL attributes')
    native = struct.unpack('>QQ', bytes.fromhex(props['reg']['hex']))
    raw = bound(log, 8192, LOG)
    line = re.findall(rb'^GOP base=([A-Fa-f0-9]+) bytes=(\d+) width=(\d+) '
                      rb'height=(\d+) pitch_pixels=(\d+)\r?$', raw, re.MULTILINE)
    need(len(line) == 1, 'ambiguous or missing firmware GOP mode')
    gop = (int(line[0][0], 16), *(int(part) for part in line[0][1:]))
    vm = json.loads(read_bounded(stopped, 64 << 10))
    stop = vm.get('blocked') or {}
    need(vm.get('kernel_sha256') == KERNEL and vm.get('target') == 20
         and vm.get('reached') is False and vm.get('checkpoints', [])[-3:] == [17, 18, 19]
         and vm.get('paired_firmware_tested') is False and vm.get('hardware_tested') is False
         and vm.get('hardware_boot_authorized') is False
         and stop.get('reason') == 'unqualified low physical mapping request'
         and stop.get('function') == '_pmap_map_bd_with_options'
         and (stop.get('pc'), stop.get('lr'), stop.get('prot'), stop.get('options')) ==
         ('0xfffffff00751b328', '0xfffffff00753bdbc', 3, 1), 'different XNU stop')
    bounds = geometry(gop, native, reserved, (int(stop['start'], 0), int(stop['end'], 0)))
    return dict(**bounds, xbl_cache='WRITE_THROUGH_XN', prior_gop_log_sha256=LOG,
                runtime_tree_sha256=TREE, xbl_sha256=XBL,
                pixel_access_seen=False, xnu_mapping_installed_in_input=False,
                live_mapping_reviewed=False, hardware_boot_authorized=False)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ('board', 'log', 'stopped'):
        cli.add_argument(name, type=Path)
    print(json.dumps(review(**vars(cli.parse_args())), indent=2))
