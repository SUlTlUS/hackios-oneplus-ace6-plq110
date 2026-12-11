"""Encode only an independently published PID1 frame inside the existing XNU rectangle."""
from pathlib import Path

import bank_display_static as previous
import entry_kernel as k
import userspace_evidence as e

CONTROL=e.BUILD/'bank-display-bv5a3g62'/'mach.plq110.bsd-panel.bin'
CONTROL_SHA='10cd7ad3b327dc2b4dccc859531ef3896b897d834e4fc43c19ac15fe8f44c272'
INC='headers/plq110-bsd-screen.inc'
HEADER='headers/plq110-bsd-screen.h'
SYS='src/bsd/dev/arm/systemcalls.c'
PINS={INC:previous.SRC[INC],HEADER:previous.SRC[HEADER],SYS:'e39d201c81c79c449b0c1803873e691b149d71304ba35b945403e293d5045709'}
PALETTE=(0xb01820,0x109030,0x204ab8,0xa88410)
TITLE=0x008890
FORMAT=r'''
/* Codes 0..3 are red, green, blue and yellow, in that order. The first
 * four cells supply the live camera reference. The exact eight bytes
 * already accepted by the two panel identity checks are encoded left to
 * right. No host-endian integer conversion and no external device read. */
static const uint32_t plq110_proof_ink[4]={0xb01820,0x109030,0x204ab8,0xa88410};
static __attribute__((noinline)) void
plq110_proof_symbols(uint8_t band[40],const uint8_t id[8])
{
    uint8_t crc=0;
    band[0]=0;band[1]=1;band[2]=2;band[3]=3;
#pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
    for (unsigned i=0;i<8;i++) {
        unsigned b=id[i];
        band[4+i*4]=b>>6;band[5+i*4]=(b>>4)&3;
        band[6+i*4]=(b>>2)&3;band[7+i*4]=b&3;
        crc^=b;
#pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
        for (unsigned j=0;j<8;j++) {crc=(uint8_t)((crc<<1)^((crc&0x80)?7:0));}
    }
    band[36]=crc>>6;band[37]=(crc>>4)&3;band[38]=(crc>>2)&3;band[39]=crc&3;
}
_Static_assert(40*6==PANEL_W && PANEL_H==64,"terminal bands exceed their native frame");
'''
def transform(out):
    out=Path(out);m={f:e.read(out/f,64<<10) for f in PINS}
    for f,h in PINS.items():e.require(e.sha(m[f])==h,'unexpected osview source '+f)
    p=m[INC].decode()
    p=k.once(p,'static __attribute__((noinline)) void plq110_panel_draw(void)',
             FORMAT+'\nstatic __attribute__((noinline)) void plq110_panel_draw(void)')
    a='    uint8_t line[2][24]={{0}};'
    p=k.once(p,a,'''    const bool terminal=plq110_panel.terminal!=0;
    uint8_t band[40];
    if (terminal) {plq110_proof_symbols(band,plq110_panel.run);}
'''+a)
    p=k.once(p,'            unsigned scan=y%32;','''            unsigned scan=y%32;
            bool stripe=terminal && (scan<3 || scan>=28);''')
    a='                if (scan>=3 && scan<28 && col<9'
    p=k.once(p,a,'''                if (stripe) {
                    if (x%6<5) {pixel=plq110_proof_ink[band[x/6]&3];}
                } else if (scan>=3 && scan<28 && col<9''')
    p=k.once(p,'{pixel=y<32?0xffffff:color;}','{pixel=y<32?(terminal?0x008890:0xffffff):color;}')
    return {INC:p.encode()}

def sources(out):
    """Apply to fresh bank_display.sources output; only the existing video object changes."""
    out=Path(out)
    for f,b in transform(out).items():(out/f).write_bytes(b)
    return []

def crc8_atm(data):
    """CRC-8/ATM with the MSB processed first, initial value and final XOR zero."""
    crc=0
    for octet in data:
        crc^=octet
        for _ in range(8):crc=((crc<<1)^(7 if crc&128 else 0))&255
    return crc

def decode_cells(cells):
    """Decode 40 independently classified color cells. Never fills missing cells or accepts an expected ID."""
    s=tuple(cells)
    if len(s)!=40 or any(type(n) is not int or not 0<=n<4 for n in s):
        raise ValueError('40 known four-color cells required')
    if s[:4]!=(0,1,2,3):raise ValueError('wrong left-to-right calibration')
    octets=bytes((s[i]<<6)|(s[i+1]<<4)|(s[i+2]<<2)|s[i+3] for i in range(4,40,4))
    if crc8_atm(octets[:8])!=octets[8]:raise ValueError('terminal panel CRC mismatch')
    return octets[:8]
