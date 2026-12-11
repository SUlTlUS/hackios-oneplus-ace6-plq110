"""Build the PLQ110 iOS helper volume with K90's resident command service."""
from pathlib import Path
import json
import inspect

source = Path(__file__).with_name('ios_volumes.py')
text = source.read_text()

def one(old, new):
    global text
    if text.count(old) != 1:
        raise ValueError('iOS helper volume source anchor changed')
    text = text.replace(old, new, 1)

one("    'bin/framewatch',\n", "    'bin/framewatch',\n    'bin/annsh',\n")
one("    (md1_root / 'etc/rc.jobs').write_bytes(b'/annibale/bin/framewatch &\\n')",
    "    (md1_root / 'etc/rc.jobs').write_bytes(b'/annibale/bin/annsh &\\n/annibale/bin/framewatch &\\n')")
one("        '/bin/framewatch',\n", "        '/bin/framewatch',\n        '/bin/annsh',\n")
one("('/sbin/init', '/bin/framewatch',", "('/sbin/init', '/bin/annsh', '/bin/framewatch',")
namespace = {'__file__': str(source), '__name__': 'k90_ios_volumes_overlay'}
exec(compile(text, str(source), 'exec'), namespace)

# The legacy Ace 6 one-shot image intentionally forced /private/var to ramfs.
# This resident build uses the upstream APFS detection and mount path instead.
lv = namespace['lv']
compiler = inspect.getsource(lv._compile_step2_init)
old = "    inc = inc.replace(old_var, 'return 0;', 1)"
if compiler.count(old) != 1:
    raise ValueError('legacy RAM-only init anchor changed')
compiler = compiler.replace(old, '    # Keep var_is_apfs: this build mounts the UFS Data volume.', 1)

# The stock OS image's /private/var is root:wheel 0755; a newly formatted
# container can have mode 0700, preventing the mobile user from reaching it.
marker = '    (src_dir / \'init_mount.inc\').write_text(inc)'
old_mount = '\t/* the directories of the data volume, as listed in the template that ships with iOS (ios26/full-system.py) */'
permission = ('\tif (kind > 0 && (chown("/private/var", 0, 0) != 0 || chmod("/private/var", 0755) != 0)) {\n'
              '\t\tprintf("  cannot set APFS Data root permissions: %s\\n", strerror(errno));\n'
              '\t\treturn 0;\n\t}\n\n')
injection = (f'    root_marker = {old_mount!r}\n'
             f'    _need(inc.count(root_marker) == 1, "unexpected Data root anchor")\n'
             f'    inc = inc.replace(root_marker, {permission!r} + root_marker, 1)\n')
if compiler.count(marker) != 1:
    raise ValueError('init mount output anchor changed')
compiler = compiler.replace(marker, injection + marker, 1)
exec(compile(compiler, str(Path(lv.__file__)), 'exec'), lv.__dict__)
if __name__ == '__main__':
    out, manifest = namespace['build']()
    import apfs_reader
    volume = apfs_reader.Container(str(out / 'ace6-ios-md1.apfs')).volumes()[0]
    def contents(path):
        found = volume.lookup(path)
        if not found:
            raise ValueError('missing helper volume file: ' + path)
        return volume.inode(found[0]).contents()
    init = contents('/sbin/init')
    if (b'mounted the APFS data volume' not in init or b'kern.annibale.darwin_var_bytes' not in init or
            b'cannot set APFS Data root permissions' not in init):
        raise ValueError('compiled init does not contain the persistent APFS mount path')
    if b'/annibale/bin/annsh &' not in contents('/etc/rc.jobs') or not contents('/bin/annsh'):
        raise ValueError('resident command service is missing')

    print(json.dumps({'directory': str(out), 'md0_sha256': manifest['md0_sha256'],
                      'md1_sha256': manifest['md1_sha256'], 'md1_bytes': manifest['md1_bytes']}))
