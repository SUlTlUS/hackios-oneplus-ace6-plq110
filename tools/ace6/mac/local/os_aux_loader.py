"""Hand two distinct, authenticated APFS images to XNU within the existing EFI allocation."""
from hashlib import sha256
import struct

from aux_kernel import layout, SIZE
from layout import require
from rooted_loader import one

MAGIC=b'PLQ1MD1A'

def disk_bytes(data):
    require(type(data) is bytes and len(data)==SIZE and
            struct.unpack_from('<4sIQ',data,32)==(b'NXSB',4096,SIZE//4096),
            'auxiliary image is not the expected complete APFS container')
    return data

def extended(g):
    x=layout(g['root'])
    require((g['dt'],g['ba'],g['top'])==(x['dt'],x['boot_args'],x['md1']),'unexpected original kernel geometry')
    return dict(g,md1=x['md1'],top=x['top'])

def stamp(g,offset,sha):
    require(g['md1']==layout()['md1'] and 0<offset and offset+SIZE<0x03f00000 and len(bytes.fromhex(sha))==32,'bad md1 stamp geometry')
    return struct.pack('<8s3Q32s',MAGIC,g['md1'],SIZE,offset,bytes.fromhex(sha))

def install(src,dev,g,offset,data):
    """Change only the generated dual-disk profile. All single-disk profiles stay byte identical."""
    digest=sha256(disk_bytes(data)).hexdigest();record=stamp(g,offset,digest)
    p=dev/'ram-root-profile.h';s=p.read_text()
    decl='''
struct plq110_aux_stamp {
    uint8_t magic[8]; uint64_t pa, bytes, offset; uint8_t sha[32];
};
_Static_assert(sizeof(struct plq110_aux_stamp)==64,"auxiliary disk contract");
static const volatile struct plq110_aux_stamp plq110_aux={
    {'P','L','Q','1','M','D','1','A'}, %sULL, %dULL, %dULL, {%s}
};
static inline int plq110_aux_valid(const uint8_t *p,uint64_t n) {
    return p && n==4194304ULL && n==plq110_aux.bytes &&
        plq110_dt_u32(p+32)==0x4253584e && plq110_dt_u32(p+36)==4096 &&
        plq110_dt_u32(p+40)==1024 && !plq110_dt_u32(p+44) &&
        plq110_sha256_matches(p,n,plq110_aux.sha);
}
''' % (hex(g['md1']),SIZE,offset,','.join('0x%02x'%v for v in bytes.fromhex(digest)))
    anchor='static inline int plq110_dt_string('
    s=one(s,anchor,decl+'\n'+anchor)
    s=one(s,'unexpected RAMDisk1, truncation','unexpected disk descriptors, truncation')
    s=one(s,'map=0, disks=0;','map=0, disks=0, aux=0;')
    s=one(s,'map==1 && disks==1;','map==1 && disks==1 && aux==1;')
    old='''} else if (kind==3 && plq110_dt_string(key,32,"RAMDisk1")) {
                return 0;
            }'''
    new='''} else if (kind==3 && plq110_dt_string(key,32,"RAMDisk1")) {
                if (++aux!=1 || len!=16) return 0;
                uint64_t base=(uint64_t)plq110_dt_u32(value+4)<<32 | plq110_dt_u32(value);
                uint64_t bytes=(uint64_t)plq110_dt_u32(value+12)<<32 | plq110_dt_u32(value+8);
                if (base!=plq110_aux.pa || bytes!=plq110_aux.bytes) return 0;
            } else if (kind==3) {
                return 0;
            }'''
    p.write_text(one(s,old,new))
    p=dev/'early-loader-contract.h';s=p.read_text()
    s=one(s,'checkpoints = 0, ramdisks = 0;','checkpoints = 0, ramdisks = 0, aux = 0;')
    s=one(s,'&& ramdisks == 1 && plq110_sha256_matches','&& ramdisks == 1 && aux == 1 && plq110_sha256_matches')
    a='        } else if (ace6_entry_name(e, "cmdline")) {'
    s=one(s,a,'''        } else if (ace6_entry_name(e, "ramdisk1")) {
            if (++aux!=1 || at+24!=plq110_aux.offset || !plq110_aux_valid(data,size)) return 0;
'''+a)
    p.write_text(s)
    p=src/'loader.c';s=p.read_text()
    s=one(s,'struct payload_info {','struct payload_info {\n    const uint8_t *aux_disk;\n    uint32_t aux_size;')
    a='\t\t} else if (str_eq(e->name, "kernel")) {'
    s=one(s,a,'''        } else if (str_eq(e->name, "ramdisk1")) {
            if (pi->aux_disk) return 0;
            pi->aux_disk=p+sizeof(*e); pi->aux_size=e->size;
'''+a)
    a='        pi.ramdisk_size != ACE6_APFS_ROOT_BYTES ||'
    s=one(s,a,'''        (uintptr_t)pi.aux_disk != ACE6_PAYLOAD_BASE + plq110_aux.offset ||
        pi.aux_size != plq110_aux.bytes ||
'''+a)
    a='\tuint64_t top = ba_pa + PAGE_SIZE_MAX;'
    s=one(s,a,'''    uint64_t aux_pa=ba_pa+PAGE_SIZE_MAX;
    if (ba_pa!=OS_ARGS_PA || aux_pa!=plq110_aux.pa || (aux_pa & (PAGE_SIZE_MAX-1)) ||
        aux_pa<win_base || pi.aux_size!=4194304U || aux_pa>ACE6_KERNEL_END-pi.aux_size) return 0;
    uint64_t top=aux_pa+pi.aux_size;
    if (top!=OS_TOP_PA) return 0;''')
    a='    uint64_t tv=dt_pa-slide;'
    s=one(s,a,'''    memcpy((void *)(uintptr_t)aux_pa,pi.aux_disk,pi.aux_size);
    if (!plq110_root_copy_equal((const volatile uint8_t *)(uintptr_t)aux_pa,pi.aux_disk,pi.aux_size) ||
        !plq110_aux_valid((const uint8_t *)(uintptr_t)aux_pa,pi.aux_size)) return 0;
'''+a)
    p.write_text(s)
    return record
