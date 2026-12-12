"""Build the PLQ110 iOS helper volume with K90's resident command service."""
import json
import ios_volumes

if __name__ == '__main__':
    out, manifest = ios_volumes.build()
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
