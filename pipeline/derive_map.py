# -*- coding: utf-8 -*-
# Derive the shuffled->standard opcode map by aligning decrypted stdlib .nxs files
# against reference pycs compiled with the real CPython 2.7.3.
import sys, json, struct, os, subprocess
from collections import defaultdict
from xdis import load_module

HAVE_ARG = 90
DEC = 'out/decrypted'
GT = 'out/gtref'
LIB = 'Python-2.7.3/Lib'
PY273 = 'Python-2.7.3/python'
HDR = b'\x03\xf3\x0d\x0a\x00\x00\x00\x00'
TMP = '/tmp/_hdr_%d.pyc' % os.getpid()

def xload(path, raw=False):
    if raw:
        body = open(path, 'rb').read()
        open(TMP, 'wb').write(HDR + body)
        path = TMP
    ret = load_module(path)
    for item in ret:
        if hasattr(item, 'co_code'):
            return item
    raise ValueError('no code')

def collect(m, acc):
    acc.append(m)
    for k in m.co_consts:
        if hasattr(k, 'co_code'):
            collect(k, acc)
    return acc

def walk_std(code):
    c = 0; n = len(code); out = []
    while c < n:
        op = code[c]; out.append((c, op)); c += 1 if op < HAVE_ARG else 3
    if c != n: raise ValueError('overrun')
    return out

def b(x): return x if isinstance(x, bytes) else x.encode('latin-1')

def main():
    os.makedirs(GT, exist_ok=True)
    # 1. compile ground truth for every decrypted file that has a Lib source
    pairs = []
    for root, dirs, fs in os.walk(DEC):
        for f in fs:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, DEC).replace(os.sep, '/')
            if not rel.endswith('.nxs'): continue
            py = rel[:-4] + '.py'
            if os.path.exists(os.path.join(LIB, py)):
                pairs.append((rel, py))
    print('ground-truth candidates: %d' % len(pairs))
    compiled = []
    for rel, py in pairs:
        key = rel.replace('/', '_')[:-4]
        dst = GT + '/' + key + '.pyc'
        try:
            subprocess.check_call([PY273, '-OO', '-c',
                "import py_compile; py_compile.compile(%r, %r, %r)" % (
                    os.path.join(LIB, py), dst, 'lib/' + py)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            compiled.append((rel, dst))
        except Exception:
            pass
    print('compiled: %d' % len(compiled))

    # 2. align
    cnt = defaultdict(int)
    used = 0
    for rel, rp in compiled:
        try:
            R = collect(xload(rp), [])
            O = collect(xload(DEC + '/' + rel, raw=True), [])
        except Exception:
            continue
        if len(R) != len(O): continue
        good = True
        for r, o in zip(R, O):
            rc, oc = b(r.co_code), b(o.co_code)
            if len(rc) != len(oc):
                good = False; break
            try:
                for (c, std) in walk_std(rc):
                    cnt[(oc[c], std)] += 1
            except Exception:
                good = False; break
        if good: used += 1
    print('aligned files: %d, distinct pairs: %d' % (used, len(cnt)))
    best = {}
    for (sh, std), n in cnt.items():
        if sh not in best or n > best[sh][1]:
            best[sh] = (std, n)
    INV = {sh: v[0] for sh, v in best.items()}
    losing = sum(1 for (sh, std) in cnt if std != INV[sh])
    print('final INV: %d opcodes, losing-vote pairs: %d' % (len(INV), losing))
    json.dump(INV, open('out/opmap_final.json', 'w'))
    if len(INV) < 60:
        raise SystemExit('opcode map suspiciously small!')

if __name__ == '__main__':
    main()
