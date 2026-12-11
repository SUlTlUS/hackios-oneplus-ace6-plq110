"""Decode the two firmware-only snapshots and five fixed translation observations."""
import re

from watch_log import decode_transport


PAGES = ('EFI return stub', 'EFI C return address', 'EFI saved context',
         'survey caller return address', 'survey active stack')
HEX = r'([A-Fa-f0-9]{1,16})'
DEC = r'([0-9]{1,10})'
BIT = r'([01])'


def valid(value, message):
    if not value:
        raise ValueError(message)


def parse(lines, token):
    blob, proof = decode_transport(lines, token)
    valid(proof['complete'], 'truncated survey')
    rows = iter(blob.decode('ascii').splitlines())

    def take(expr, bases=()):
        line = next(rows, None)
        m = re.fullmatch(expr, line) if line is not None else None
        valid(m, 'missing or unordered firmware survey row')
        return tuple(int(s, b) for s, b in zip(m.groups(), bases))

    def snapshot(label):
        values = take(f'VM CORES {label} on={HEX} off={HEX} pending={HEX} unknown={HEX}', (16,)*4)
        valid(all(n <= 255 for n in values) and sum(values) == 255
              and (values[0] | values[1] | values[2] | values[3]) == 255, 'bad CPU state masks')
        return dict(zip(('on', 'off', 'pending', 'unknown'), values))

    revision, = take(r'PLQ110 firmware survey v([12])', (10,))
    match, = take('VM BOARD match='+BIT, (10,))
    valid(match == 1, 'wrong USB survey board')
    version, feature = take(f'VM PSCI version={HEX} feature={HEX}', (16,16))
    valid(max(version, feature) < 2**32, 'malformed PSCI return')
    before = snapshot('before')
    source = {}
    if revision == 2:
        stage, msize, fsize, crc = take(f'VM SOURCE stage={DEC} meta={DEC} file={DEC} crc={HEX}', (10,10,10,16))
        valid(stage <= 3 and crc <= 0xffffffff and (not stage or msize == 130)
              and (stage >= 2 or (fsize == 0 and crc == 0))
              and (stage < 3 or (fsize == 94208 and crc == 0x53d56060)),
              'inconsistent fixed EFI input measurements')
        source['source'] = dict(stage=stage, metadata_bytes=msize, file_bytes=fsize, file_crc32=f'{crc:08x}')
    # The driver either reaches all five queries or reports the input failure.
    # A STOP may still contain five useful observations.
    remaining = list(rows)
    n = sum(x.startswith('VM PAGE ') for x in remaining)
    valid(n in (0, 5), 'partial page inventory')
    rows = iter(remaining)
    pages = []
    for i in range(n):
        ident, rd, wr, typ, known, ro, xp, par = take(
            f'VM PAGE id={DEC} r={BIT} w={BIT} type={DEC} attr={BIT} ro={BIT} xp={BIT} par={BIT}',
            (10,)*8)
        valid(ident == i and typ <= 0xffffffff and (known or not (ro or xp)) and (rd or not known),
              'inconsistent page facts')
        pages.append(dict(name=PAGES[i], read_identity=bool(rd), write_identity=bool(wr),
                          efi_memory_type=typ, attributes_known=bool(known),
                          read_only=bool(ro) if known else None, execute_protect=bool(xp) if known else None,
                          par_restored=bool(par)))
    after = snapshot('after')
    load, protocol, parent, size, geometry, ms = take(
        f'VM LOAD status={HEX} protocol={HEX} self={HEX} bytes={DEC} geometry={HEX} map_status={HEX}',
        (16,16,16,10,16,16))
    loaded, layout, mapped, count, unloaded = take(
        f'VM INPUT loaded={BIT} layout={BIT} map={BIT} pages={DEC} unloaded={BIT}', (10,)*5)
    valid(geometry <= 15 and layout == int(geometry == 15) and count == n
          and ((n == 5) == bool(mapped)) and mapped <= layout <= loaded
          and (not loaded or revision == 1 or source['source']['stage'] == 3), 'inconsistent input record')
    take('VM SCOPE xnu=0 started_child=0 storage=0')
    take('PLQ110 VMSURVEY RESULT '+proof['result'])
    valid(next(rows, None) is None, 'extra survey data')
    if proof['result'] == 'PASS':
        valid(n == 5 and loaded and layout and mapped and unloaded and
              load == protocol == parent == ms == 0 and size == 0x771000
              and 0x10000 <= version < 0x80000000 and feature == 0 and
              not (before['unknown'] | after['unknown']) and (before['on'] & after['on'] & 1)
              and all(p['read_identity'] and p['par_restored'] and 1 <= p['efi_memory_type'] <= 4 for p in pages)
              and pages[2]['write_identity'] and pages[4]['write_identity'], 'incomplete survey PASS')
    return blob, dict(**proof, **source, survey_version=revision, psci_version=version, affinity_feature=feature,
                      before=before, after=after, pages=pages,
                      all_secondaries_off_at_both_samples=before['off']==after['off']==0xfe,
                      input=dict(loaded=bool(loaded), layout=bool(layout), mapped=bool(mapped),
                                 unloaded=bool(unloaded), memory_bytes=size, geometry=geometry,
                                 load_status=load, child_protocol_status=protocol,
                                 parent_protocol_status=parent, map_status=ms),
                      xnu_entered=False, child_started=False, storage_written=False)
