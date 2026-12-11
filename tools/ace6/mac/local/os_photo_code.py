"""Blindly read a photographed PLQ110 terminal panel using four measured outside corners.

Corners are in the auto-oriented photograph, in order TL, TR, BR, BL.
They describe the edges of the 240 x 64 rectangle. There is no expected-ID input.
"""
import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
from statistics import median

from proof_display import decode_cells


def dist(a,b):
    return math.sqrt(sum((x-y)**2 for x,y in zip(a,b)))


def sample(rgb,quad,u,v):
    s,t=u/240,v/64
    w=((1-s)*(1-t),s*(1-t),s*t,(1-s)*t)
    x=sum(k*a[0] for k,a in zip(w,quad));y=sum(k*a[1] for k,a in zip(w,quad))
    if not (0<=x<rgb.width-1 and 0<=y<rgb.height-1):raise ValueError('selected panel is outside photograph')
    i,j=int(x),int(y);a=x-i;b=y-j
    coord=[(i,j),(i+1,j),(i+1,j+1),(i,j+1)];weights=[(1-a)*(1-b),a*(1-b),a*b,(1-a)*b]
    px=[rgb.getpixel(c) for c in coord]
    return tuple(sum(sw*val[k] for sw,val in zip(weights,px)) for k in range(3))


def cell(rgb,quad,column,yvalues):
    vs=[]
    for y in yvalues:
        for subx in (1.25,2.25,3.25,4.0):
            p=sample(rgb,quad,6*column+subx,y)
            if max(p)-min(p)<20 or max(p)<38:continue
            bright=sum(p);vs.append(tuple(v/bright for v in p))
    if len(vs)<3:return None
    return tuple(median(v[k] for v in vs) for k in range(3))


def read_quadrilateral(rgb,quad):
    rows=[[cell(rgb,quad,j,ys) for j in range(40)]
          for ys in [(1.0,1.75,2.25),(29.5,31.25,33.0),(60.75,62,63)]]
    palettes=[]
    for row in rows:
        p=row[:4]
        if all(x is not None for x in p) and min(dist(p[i],p[j]) for i in range(4) for j in range(i))>0.14:
            palettes.append(p)
    if not palettes:raise ValueError('reference colors are not distinguishable')
    palette=[tuple(median(p[j][k] for p in palettes) for k in range(3)) for j in range(4)]
    classified=[]
    for row in rows:
        ranks=[]
        for obs in row:
            if obs is None:ranks.append(None);continue
            ds=sorted((dist(obs,p),k) for k,p in enumerate(palette))
            ranks.append(ds[0][1] if ds[0][0]<0.22 and ds[1][0]-ds[0][0]>0.045 else None)
        classified.append(ranks)
    joined=[]
    for c in range(40):
        votes=Counter(row[c] for row in classified if row[c] is not None)
        best=votes.most_common(1)
        if not best or best[0][1]<2:raise ValueError('insufficient optical agreement at cell '+str(c))
        joined.append(best[0][0])
    raw=decode_cells(joined)
    ok=0
    for row in classified:
        if None in row:continue
        got=decode_cells(row)
        if got!=raw:raise ValueError('independent color bands disagree')
        ok+=1
    return raw,dict(calibrated_bands=len(palettes),complete_crc_valid_bands=ok,agreement_per_cell=[sum(row[j]==x for row in classified) for j,x in enumerate(joined)],
                    calibrated_colors=palette,physical_origin_verified=False)


def inspect(path,quad):
    from PIL import Image,ImageOps
    if not 0<path.stat().st_size<=32<<20:raise ValueError('unexpected photo size')
    with Image.open(path) as im:
        if im.width*im.height>32_000_000:raise ValueError('photo too large')
        oriented=ImageOps.exif_transpose(im).convert('RGB')
        return read_quadrilateral(oriented,quad)


if __name__=='__main__':
    os.umask(0o077)
    c=argparse.ArgumentParser(description=__doc__);c.add_argument('photo',type=Path);c.add_argument('new_receipt',type=Path)
    c.add_argument('corners',nargs=8,type=float);a=c.parse_args();quad=list(zip(a.corners[::2],a.corners[1::2]))
    raw,report=inspect(a.photo,quad)
    report.update(photo_sha256=hashlib.sha256(a.photo.read_bytes()).hexdigest(),corners=quad,
                  blind_decoded_hex=raw.hex(),expected_id_consulted=False)
    with a.new_receipt.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    print('Blind color read and CRC verified. The private receipt contains the decoded bytes.')
