"""Read the original 23G90 launchd, dyld and cache metadata. This tool never runs target code."""
import argparse
from bisect import bisect_right
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from uuid import UUID

ROOT = Path(__file__).resolve().parents[4]
INPUT = 'out/ace6/inputs/ios26-23G90'
BUILD = 'out/ace6/mac-build'
AUX = BUILD + '/aux-stage2-lpMEH7lp/candidate/ace6-aux.apfs'
MD0 = BUILD + '/stage0-mac/ace6-stage0.apfs'
SEVEN = 'out/ace6/mac-tools/bin/7zz'
CACHE = '/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e'
LAUNCH, DYLD = '/sbin/launchd', '/usr/lib/dyld'
FILES = {
    LAUNCH: (620432, 'ea7e8675014ab69e0360ced7d8f03fe9593aaa3f446087d48162ef4e7749cf06',
             '162d1085-1171-34c7-a7ac-f2805371bfab', 'com.apple.xpc.launchd',
             '3e29b6760ffe897fb3a0e24d5037759f477bf72ef217f491da262901b22a7a65'),
    DYLD: (1333584, '92c99614bc15a6e4fac1e985fbdd649bdf5de86ba2c5735d7a234ab715d30f72',
           '0f8d35b6-556f-3e34-8eaa-80ab54047dc5', 'com.apple.darwin.ignition',
           '4ba8d06e0c4c019a3c27d261a2eb5075bdc9b5f35cc55677619b6f9f5a9dd9e1'),
}
LIBS = { '/usr/lib/' + name: binding for name, binding in (
    ('libSystem.B.dylib', 'required'), ('libobjc.A.dylib', 'required'), ('libsandbox.1.dylib', 'weak'),
    ('swift/libswiftCore.dylib', 'required'), ('swift/libswiftDarwin.dylib', 'required'),
    ('swift/libswiftDispatch.dylib', 'required'), ('swift/libswiftObjectiveC.dylib', 'weak'),
    ('swift/libswift_Builtin_float.dylib', 'weak'), ('swift/libswift_DarwinFoundation1.dylib', 'required')) }
CACHE_SHA = '696e8404ece2271a5aab100d74c96289d79bfcafdcfea4f813b0349cc070c6ce'
CACHE_UUID = '46e741b7-0e75-3f19-a308-0464f4140b00'
CACHE_MAGIC = b'dyld_v1  arm64e\0'
VOLUME_RECEIPT = 'd027039a971d81f7c32e1e2a10a04a43bf2cbeea42fc52b172a0f4b2103cebc6'
RANGE_RECEIPT = '0165c5d9c57252ed420a83c6b5ab16b3248be92c67cd1352103de734a7d33e4d'
TOOLS = {
    'apfs_reader.py':'320166219e83fcf3db2fc2c0b9ff374d77921e8fc1ff864dbeaff36408ca33ae',
    'apfs_super.py':'65e5a0bcb9e320f98e0a352a76030c83fa6bf7acda93567ff80861e891d95463',
    'dmg.py':'d7aab6e514a3b6a63cc666bd6129529e315e04fb2eff897b6333ce8d2dba8423',
}
MD0_SHA = '83db952c34935f2bd4c5e5edc6531b110b240d2c8d402e75bfdaa1b23883cceb'
AUX_SHA = '4d296462cefd6373f932ecd2f194a8c73ad24750ee46847257d0196fed244183'


def need(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def take(path, limit, pin=None):
    need(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= limit, 'input bounds: '+path.name)
    data = path.read_bytes()
    need(len(data) <= limit and (pin is None or digest(data) == pin), 'input identity: '+path.name)
    return data


def window(data, offset, length):
    need(0 <= offset <= len(data) and 0 <= length <= len(data)-offset, 'outside bounded input')
    return data[offset:offset+length]


def string(data, offset, limit):
    end = data.find(b'\0', offset, min(len(data), offset + limit))
    need(0 <= offset < end, 'missing bounded Mach-O/cache string')
    return data[offset:end].decode('utf-8')


def mach(data):
    magic, cpu, subtype, kind, count, length, flags, _ = struct.unpack('<8I', window(data, 0, 32))
    need(magic == 0xfeedfacf and cpu == 0x100000c and (subtype & 0xffffff) == 2, 'not thin arm64e')
    need(0 < count <= 180 and length <= 96*1024, 'Mach-O command bounds')
    buf = window(data, 32, length)
    row = {'cpu_subtype':hex(subtype), 'filetype':kind, 'flags':hex(flags), 'libraries':{}, 'commands':[]}
    i = 0
    for _ in range(count):
        cmd, size = struct.unpack('<II', window(buf, i, 8))
        need(8 <= size and size % 8 == 0, 'bad command length')
        part = window(buf, i, size)
        i += size
        row['commands'].append(cmd)
        if cmd in (0xc, 0x80000018, 0x8000001f, 0x80000023, 0x20, 0xd, 0xe, 0xf):
            offset, = struct.unpack('<I', window(part, 8, 4))
            need(offset >= (12 if cmd in (0xe, 0xf) else 24), 'path overlaps command')
            path = string(part, offset, size-offset)
            if cmd in (0xd, 0xe, 0xf):
                key = {0xd:'install_name', 0xe:'load_dylinker', 0xf:'id_dylinker'}[cmd]
                need(key not in row, 'duplicate name command')
                row[key] = path
            else:
                need(path not in row['libraries'], 'duplicate library')
                row['libraries'][path] = {0xc:'required', 0x80000018:'weak', 0x8000001f:'reexport',
                                           0x80000023:'upward', 0x20:'lazy'}[cmd]
        elif cmd == 0x1b:
            need('uuid' not in row and size == 24, 'invalid Mach-O UUID')
            row['uuid'] = str(UUID(bytes=part[8:24]))
        elif cmd == 0x32:
            need('build_version' not in row, 'duplicate build version')
            row['build_version'] = list(struct.unpack('<III', window(part, 8, 12)))
        elif cmd == 0x1d:
            need('signature_range' not in row, 'duplicate signature')
            row['signature_range'] = list(struct.unpack('<II', window(part, 8, 8)))
    need(i == len(buf) and 'uuid' in row, 'incomplete Mach-O')
    return row


def signature(data, span):
    blob = window(data, *span)
    magic, length, count = struct.unpack('>III', window(blob, 0, 12))
    need(magic == 0xfade0cc0 and 1 <= count <= 20 and 12+8*count <= length <= len(blob), 'signature bounds')
    checked = window(blob, 0, length)
    slots = {}
    for j in range(count):
        slot, off = struct.unpack('>II', window(checked, 12+j*8, 8))
        kind, n = struct.unpack('>II', window(checked, off, 8))
        need(slot not in slots and off >= 12+8*count and n >= 8, 'invalid signature slot')
        slots[slot] = (kind, window(checked, off, n))
    need(0 in slots and slots[0][0] == 0xfade0c02 and 0x10000 in slots, 'missing original signing records')
    cd = slots[0][1]
    flags, = struct.unpack('>I', window(cd, 12, 4))
    ident, = struct.unpack('>I', window(cd, 20, 4))
    need(flags == 2 and cd[36:38] == b'\x20\x02' and slots[0x10000][0] == 0xfade0b01 and
         len(slots[0x10000][1]) == 8, 'different original CodeDirectory or CMS')
    return {'id':string(cd, ident, 256), 'codedirectory_sha256':digest(cd), 'cdhash':digest(cd)[:40],
            'original_ad_hoc':True, 'cms_payload_bytes':0, 'parent_launch_constraint':9 in slots}


def original(path, data):
    size, sha, uuid, identifier, cd = FILES[path]
    need((len(data), digest(data)) == (size, sha), 'different original '+path)
    row = mach(data)
    sign = signature(data, row.pop('signature_range'))
    commands = row.pop('commands')
    need(row['uuid'] == uuid and row['cpu_subtype'] == '0x80000002' and row['build_version'][0] == 2 and
         (sign['id'], sign['codedirectory_sha256']) == (identifier, cd), 'wrong original metadata')
    if path == LAUNCH:
        need(row['filetype'] == 2 and row.get('load_dylinker') == DYLD and row['libraries'] == LIBS and
             0x80000028 in commands and sign['parent_launch_constraint'], 'different launchd requirements')
    else:
        need(row['filetype'] == 7 and row.get('id_dylinker') == DYLD and not row['libraries'] and
             5 in commands and not sign['parent_launch_constraint'], 'different dyld requirements')
    return dict(row, bytes=size, sha256=sha, signature=sign)


def cache_table(data):
    need(data[:16] == CACHE_MAGIC and digest(data) == CACHE_SHA and
         str(UUID(bytes=window(data, 88, 16))) == CACHE_UUID, 'different main cache')
    base, span = struct.unpack('<QQ', window(data, 0xe0, 16))
    s, count = struct.unpack('<II', window(data, 0x188, 8))
    need(count == 83, 'subcache count')
    parts = []
    for i in range(count):
        uid, delta, raw = struct.unpack('<16sQ32s', window(data, s+56*i, 56))
        name = string(raw, 0, 32)
        need(re.fullmatch(r'\.\d\d(?:\.[a-z]+)?', name) is not None and
             (not parts or parts[-1]['vm_offset'] < delta < span) and
             name not in [p['suffix'] for p in parts], 'invalid cache member')
        parts.append({'suffix':name, 'uuid':str(UUID(bytes=uid)), 'vm_offset':delta})
    s, count = struct.unpack('<II', window(data, 0x1c0, 8))
    need(count == 4315, 'cache image count')
    hits = {}
    offsets = [p['vm_offset'] for p in parts]
    for i in range(count):
        va, _, _, off, _ = struct.unpack('<QQQII', window(data, s+32*i, 32))
        path = string(data, off, 1024)
        if path in LIBS:
            j = bisect_right(offsets, va-base) - 1
            need(path not in hits and 0 <= j < len(parts) and va < base+span, 'unidentified cache mapping')
            hits[path] = {'binding':LIBS[path], 'address':va, 'member':parts[j]['suffix']}
    need(set(hits) == set(LIBS), 'required or weak cache image missing')
    return base, span, parts, hits


def member_info(seven, volume, paths):
    names = [s.lstrip('/') for s in paths]
    need(0 < len(names) < 110 and all(s and '*' not in s and '..' not in s for s in names), 'unknown APFS member')
    res = subprocess.run([seven,'l','-tAPFS','-ba','-slt','-spd',volume,*names],
                         check=True, capture_output=True, timeout=35)
    need(len(res.stdout) <= 192*1024 and not res.stderr, 'unexpected APFS listing')
    records = {}
    for block in res.stdout.decode().strip().split('\n\n'):
        values = dict(s.split(' = ', 1) for s in block.splitlines() if ' = ' in s)
        if not values:
            continue
        k = values['Path']
        need(k in names and k not in records and values['Alternate Stream'] == '-', 'unexpected APFS record')
        records[k] = values
    return {'/'+k:v for k,v in records.items()}


def cache_images(seven, volume, base, parts, hits, records):
    """Read five named subcache streams. Skip forward in 128 KiB chunks. Keep headers only."""
    for part in parts:
        work = {n:d for n,d in hits.items() if d['member'] == part['suffix']}
        if not work:
            continue
        key = CACHE+part['suffix']
        rec = records[key]
        size = int(rec['Size'])
        need(rec['Method'] == '' and size < 128<<20, 'unknown compression or stream budget')
        proc = subprocess.Popen([seven,'x','-so','-tAPFS','-spd',volume,key[1:]],
                                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        try:
            pos = 0
            def read_to(off, count):
                nonlocal pos
                need(pos <= off <= size-count and 0 < count <= 96*1024, 'subcache read bounds')
                while pos < off:
                    frag = proc.stdout.read(min(off-pos, 128*1024))
                    need(bool(frag), 'short subcache extent')
                    pos += len(frag)
                data = proc.stdout.read(count)
                need(len(data) == count, 'short subcache header')
                pos += count
                return data
            header = read_to(0, 4096)
            need(header[:16] == CACHE_MAGIC and str(UUID(bytes=header[88:104])) == part['uuid'], 'mixed subcache')
            off, count = struct.unpack_from('<II', header, 16)
            need(1 <= count <= 8, 'subcache mapping count')
            mappings = [struct.unpack('<QQQII', window(header, off+i*32, 32)) for i in range(count)]
            need(mappings[0][0] == base+part['vm_offset'], 'subcache mapping base')
            selected = []
            for path, row in work.items():
                va = row['address']
                matches = [(a,n,o) for a,n,o,maxprot,prot in mappings if a <= va < a+n and
                           o+n <= size and prot == 5 and maxprot == 5]
                need(len(matches) == 1, 'image outside executable mapping')
                a,n,o = matches[0]
                selected.append((o+va-a, o+n, path))
            for offset, end, path in sorted(selected):
                head = read_to(offset, 32)
                n, = struct.unpack_from('<I', head, 20)
                need(offset+32+n <= end, 'header outside image mapping')
                info = mach(head+read_to(offset+32, n))
                need(info['filetype'] == 6 and info.get('install_name') == path, 'different cached Mach-O')
                work[path]['mach_uuid'] = info['uuid']
                work[path]['subcache_file_offset'] = offset
        finally:
            proc.kill()
            proc.stdout.close()
            proc.wait(timeout=10)


def free_blocks(data, checksum):
    need(len(data)==4<<20 and digest(data) == AUX_SHA and data[32:36] == b'NXSB', 'different auxiliary disk')
    block = 4096
    nx = data[:block]
    need(checksum(nx) and struct.unpack_from('<I', nx, 36)[0] == block, 'invalid NX block')
    loc, = struct.unpack_from('<Q', nx, 112)
    oid, = struct.unpack_from('<Q', nx, 152)
    cp = window(data, loc*block, block)
    need(checksum(cp), 'invalid checkpoint map')
    count, = struct.unpack_from('<I', cp, 36)
    need(1 <= count <= 16, 'invalid checkpoint entries')
    entries = [struct.unpack('<IIIIQQQ', window(cp, 40+40*i, 40)) for i in range(count)]
    sm = [e for e in entries if e[0] == 0x80000005 and e[5] == oid]
    need(len(sm) == 1 and sm[0][2] == block, 'invalid space manager')
    space = window(data, sm[0][6]*block, block)
    need(checksum(space) and struct.unpack_from('<Q',space,48)[0] == 1024, 'invalid space count')
    return struct.unpack_from('<Q',space,72)[0]


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open('xb') as f:
        f.write(data)
    path.chmod(0o600)


def audit(root, out):
    """Create an offline private inventory in a fresh directory. Never mount or edit a disk image."""
    root = Path(root).resolve()
    d = root/INPUT
    out = Path(out).resolve()
    need(out.parent == root/BUILD and not out.exists(), 'choose a fresh private mac-build directory')
    receipt = json.loads(take(d/'verified-volumes.json', 4096, VOLUME_RECEIPT))
    official = json.loads(take(d/'official-range-map.json', 4096, RANGE_RECEIPT))
    for k, expected in receipt['volumes'].items():
        p = d/(k+'.dmg')
        need(not p.is_symlink() and p.stat().st_size == expected['bytes'] and expected['aea_content_authenticated'],
             'unexpected verified volume')
    appos = take(d/'appos.dmg', 16<<20)
    need(hashlib.sha384(appos).hexdigest() == official['entries']['appos.dmg']['sha384'], 'different AppOS')
    apfs = root/'hackios-xnu-userland/tools/apfs'
    for name, expected in TOOLS.items():
        take(apfs/name, 65536, expected)
    sys.path.insert(0, str(apfs))
    from apfs_reader import Container
    from apfs_super import checksum_ok
    seven = (root/SEVEN).resolve(strict=True)
    take(seven, 4<<20, 'e65198aa8adae83dc9ac78cdbc77639bfc23023c59c57827beb2b64d9663bc49')
    md0, md1 = root/MD0, root/AUX
    take(md0, 4<<20, MD0_SHA)
    free = free_blocks(take(md1, 4<<20), checksum_ok)
    for p in (md0,md1):
        with closing(Container(str(p))) as c:
            need(c.volumes()[0].lookup('/usr') is None, 'root namespace changed')
    out.mkdir(mode=0o700)
    originals = {}
    with closing(Container(str(d/'os.dmg'))) as c:
        vols = c.volumes()
        need(len(vols) == 1 and vols[0].volname == 'LuckG23G90.V57OS', 'different OS volume')
        v = vols[0]
        for prefix in ('/usr', '/usr/lib', '/usr/lib/swift'):
            need(v.lookup(prefix)[1] == 4, 'unexpected symlink in OS lookup')
        need(all(v.lookup(n) is None for n in LIBS), 'an independent OS library exists')
        for path in FILES:
            ino = v.inode(v.lookup(path)[0])
            need(ino.is_reg and (ino.mode,ino.owner,ino.group,ino.size) == (0o100755,0,0,FILES[path][0]),
                 'different original inode')
            blob = ino.contents()
            res = original(path, blob)
            dest = out/path[1:]
            save(dest, blob)
            subprocess.run(['/usr/bin/codesign','--verify','--strict',dest], check=True, capture_output=True, timeout=15)
            originals[path] = dict(res, source_uid=0, source_gid=0, source_mode='100755', host_codesign_strict=True)
    system = d/'systemos.dmg'
    meta = member_info(seven, system, [CACHE, *LIBS])
    need(set(meta) == {CACHE} and meta[CACHE]['Mode'] == '-rwxr-xr-x' and
         meta[CACHE]['Size'] == '622592' and meta[CACHE]['Method'] == '', 'different main cache inode/standalone library')
    need(not member_info(seven,d/'appos.dmg',list(LIBS)), 'an independent AppOS library exists')
    cache = subprocess.run([seven,'x','-so','-tAPFS','-spd',system,CACHE[1:]],
                           check=True, capture_output=True, timeout=35).stdout
    base, span, parts, hits = cache_table(cache)
    save(out/'cache-index', cache)
    records = member_info(seven, system, [CACHE+p['suffix'] for p in parts])
    need(len(records) == len(parts), 'missing required subcache')
    for p in parts:
        row = records[CACHE+p['suffix']]
        need(row['Mode'] == '-rwxr-xr-x' and not row['Symbolic Link'], 'subcache is not a regular file')
        p['bytes'] = int(row['Size'])
    cache_images(seven,system,base,parts,hits,records)
    total = sum(p['bytes'] for p in parts) + len(cache)
    blocks = sum((r['bytes']+4095)//4096 for r in originals.values())
    need(total == 5225676800 and (free, blocks) == (919,478), 'different capacity calculation')
    result = {
        'schema':'plq110-23g90-original-boot-inputs-v1','build':'23G90','private_host_inventory_only':True,
        'verified_volume_receipt_sha256':VOLUME_RECEIPT,'volume_pins_from_prior_full_authentication':receipt['volumes'],
        'full_volume_rehash_in_this_run':False, 'originals':originals,
        'cache':{'path':CACHE,'main_sha256':CACHE_SHA,'main_uuid':CACHE_UUID,'main_bytes':len(cache),
                 'images':4315,'runtime_members_in_addition_to_main':parts,'main_and_members_bytes':total,
                 'shared_region_bytes':span,'direct_dependency_images':hits},
        'independent_files_at_exact_dependency_paths':{'os':[],'systemos':[],'appos':[]},
        'capacity':{'aux_bytes':4<<20,'aux_sha256':AUX_SHA,'block_bytes':4096,'free_blocks':free,
                    'two_originals_bytes':sum(r['bytes'] for r in originals.values()),'two_originals_data_blocks':blocks,
                    'remaining_before_new_metadata_blocks':free-blocks},
        'current_root_usr_exists':False,'current_aux_usr_exists':False,'os_volume_modified':False,
        'guest_execution':False,'target_trust_or_parent_constraint_evaluated':False,'apple_launchd_main_observed':False,
        'notes':['Both released files fit as data. The sealed auxiliary disk was not modified.',
                 'XNU opens /usr/lib/dyld relative to the process root. An auxiliary /annibale/usr/lib/dyld is a different path.',
                 'The Apple images and all direct dependencies are arm64e. Host codesign verifies embedded integrity only.',
                 'Cached Mach-O headers identify libraries inside signed cache members. No standalone library was reconstructed.',
                 'The complete runtime member set cannot fit the 4 MiB disk. No self-contained launchd or Apple OS boot was established.']}
    save(out/'review.json', (json.dumps(result,indent=2,sort_keys=True)+'\n').encode())
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', required=True, type=Path, help='new private directory directly under out/ace6/mac-build')
    args = p.parse_args()
    audit(ROOT,args.out)
    print('Original files and cache inventory verified. No guest execution.')
