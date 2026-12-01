# -*- coding: utf-8 -*-
# Fix shuffled opcodes in all decrypted marshal files, write pycs, decompile with uncompyle6
import sys, json, struct, os, time
from xdis import load_module
import multiprocessing

HAVE_ARG = 90
DEC = 'out/decrypted'
PYC_OUT = 'out/pyc'
PY_OUT = 'out/py_src'
HDR = b'\x03\xf3\x0d\x0a\x00\x00\x00\x00'
TMP = '/tmp/_hdr_tmp.pyc'
INV = {int(k): v for k, v in json.load(open('out/opmap_final.json')).items()}

def xload_body(body):
    open(TMP, 'wb').write(HDR + body)
    ret = load_module(TMP)
    for item in ret:
        if hasattr(item, 'co_code'):
            return item
    raise ValueError('no code')

def fixcode(cb):
    cb = cb if isinstance(cb, bytes) else cb.encode('latin-1')
    out = bytearray(cb); c = 0; n = len(out)
    while c < n:
        std = INV.get(out[c])
        if std is None:
            raise ValueError('unknown opcode %d @ %d' % (out[c], c))
        out[c] = std
        c += 1 if std < HAVE_ARG else 3
    return bytes(out)

class MW(object):
    def __init__(self): self.o = bytearray()
    def w(self, x): self.o += x
    def lng(self, v): self.o += struct.pack('<I', v & 0xFFFFFFFF)
    def obj(self, v):
        if v is None: self.w(b'N')
        elif v is True: self.w(b'T')
        elif v is False: self.w(b'F')
        elif isinstance(v, int):
            if -2147483648 <= v <= 2147483647: self.w(b'i'); self.lng(v)
            else:
                self.w(b'l'); neg = v < 0; u = -v if neg else v
                ds = []
                while u: ds.append(u & 0x7FFF); u >>= 15
                if not ds: ds = [0]
                self.lng(len(ds) if not neg else -len(ds))
                for d in ds: self.o += struct.pack('<H', d)
        elif isinstance(v, float): self.w(b'g'); self.o += struct.pack('<d', v)
        elif isinstance(v, complex): self.w(b'y'); self.o += struct.pack('<dd', v.real, v.imag)
        elif isinstance(v, bytes): self.w(b's'); self.lng(len(v)); self.w(v)
        elif isinstance(v, str):
            d = v.encode('utf-8'); self.w(b's'); self.lng(len(d)); self.w(d)
        elif isinstance(v, tuple): self.w(b'('); self.lng(len(v))
        elif isinstance(v, list): self.w(b'['); self.lng(len(v))
        elif isinstance(v, set): self.w(b'<'); self.lng(len(v))
        elif isinstance(v, frozenset): self.w(b'>'); self.lng(len(v))
        elif isinstance(v, dict):
            self.w(b'{')
            for kk, vv in v.items(): self.obj(kk); self.obj(vv)
            self.w(b'0')
        elif hasattr(v, 'co_code'): self.code(v)
        else: raise TypeError('unhandled %r' % type(v))
        if isinstance(v, (tuple, list, set, frozenset)):
            for x in v: self.obj(x)
    def code(self, c):
        self.w(b'c')
        self.lng(c.co_argcount); self.lng(c.co_nlocals); self.lng(c.co_stacksize); self.lng(c.co_flags)
        self.obj(fixcode(c.co_code))
        self.obj(c.co_consts); self.obj(c.co_names); self.obj(c.co_varnames)
        self.obj(c.co_freevars); self.obj(c.co_cellvars)
        self.obj(c.co_filename); self.obj(c.co_name)
        self.lng(c.co_firstlineno); self.obj(c.co_lnotab)

def work(rel):
    relpy = rel[:-4] + '.py'
    pycpath = os.path.join(PYC_OUT, relpy + 'c')
    pypath = os.path.join(PY_OUT, relpy)
    if os.path.exists(pypath) and os.path.getsize(pypath) > 50:
        return (rel, 'ok', 'cached')
    body = open(os.path.join(DEC, rel), 'rb').read()
    try:
        os.makedirs(os.path.dirname(pycpath), exist_ok=True)
        m = xload_body(body)
        w = MW(); w.obj(m)
        open(pycpath, 'wb').write(HDR + bytes(w.o))
    except Exception as ex:
        return (rel, 'pyc-fail', '%s: %s' % (type(ex).__name__, str(ex)[:90]))
    try:
        os.makedirs(os.path.dirname(pypath), exist_ok=True)
        from uncompyle6.main import decompile_file
        with open(pypath, 'w', encoding='utf-8') as fh:
            try:
                decompile_file(pycpath, outstream=fh)
            except TypeError:
                decompile_file(pycpath, fh)
        return (rel, 'ok', '')
    except Exception as ex:
        return (rel, 'decomp-fail', '%s: %s' % (type(ex).__name__, str(ex)[:90]))

def main():
    rels = []
    for root, dirs, fs in os.walk(DEC):
        for f in fs:
            if f.endswith('.nxs'):
                rels.append(os.path.relpath(os.path.join(root, f), DEC).replace(os.sep, '/'))
    print('files:', len(rels))
    t0 = time.time()
    nw = max(1, min(4, os.cpu_count() or 1))
    if nw > 1:
        pool = multiprocessing.Pool(nw)
        results = pool.map(work, rels, chunksize=4)
        pool.close(); pool.join()
    else:
        results = [work(r) for r in rels]
    dt = time.time() - t0
    ok = [r for r in results if r[1] == 'ok']
    pycfail = [r for r in results if r[1] == 'pyc-fail']
    decfail = [r for r in results if r[1] == 'decomp-fail']
    print('done in %.1fs: ok=%d pyc-fail=%d decomp-fail=%d' % (dt, len(ok), len(pycfail), len(decfail)))
    with open('out/report.txt', 'w') as fh:
        for rel, st, err in results:
            if st != 'ok':
                fh.write('%s\t%s\t%s\n' % (rel, st, err))
    print('== pyc-fail sample ==')
    for r in pycfail[:10]: print('  ', r[0], r[2])
    print('== decomp-fail sample ==')
    for r in decfail[:10]: print('  ', r[0], r[2])

if __name__ == '__main__':
    main()
