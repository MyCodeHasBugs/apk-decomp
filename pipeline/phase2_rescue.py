# -*- coding: utf-8 -*-
# Phase 2: rescue files that failed in batch_decomp.
import sys, json, struct, os, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xdis import load_module
from xdis.opcodes import opcode_27 as opc
import batch_decomp as bd

HAVE_ARG = 90
DEC = bd.DEC
PY273 = 'Python-2.7.3/python'
LIB = 'Python-2.7.3/Lib'
HDR = bd.HDR
TMP = '/tmp/_ph2_%d.pyc' % os.getpid()

A = dict(bd.INV)
ALL_STD = sorted(set(STD_NAME := dict(opc.opmap)).values()) if False else sorted(set(opc.opmap.values()) - {0})

def xload_body(body):
    open(TMP, 'wb').write(HDR + body)
    ret = load_module(TMP)
    for it in ret:
        if hasattr(it, 'co_code'):
            return it
    raise ValueError('no code')

def xload_pyc(path):
    ret = load_module(path)
    for it in ret:
        if hasattr(it, 'co_code'):
            return it
    raise ValueError('no code')

def b2(x): return x if isinstance(x, bytes) else x.encode('latin-1')

def collect(m, acc):
    acc.append(m)
    for k in m.co_consts:
        if hasattr(k, 'co_code'):
            collect(k, acc)
    return acc

fails = []
for line in open('out/report.txt'):
    parts = line.rstrip('\n').split('\t')
    if parts and parts[0]:
        fails.append(parts[0])
print('rescue targets: %d' % len(fails))

# ---------- step 1: canonicalize files xdis cannot parse ----------
canon = 0
for rel in fails:
    p = os.path.join(DEC, rel)
    try:
        xload_body(open(p, 'rb').read())
        continue
    except Exception:
        pass
    open('/tmp/canon_in.bin', 'wb').write(open(p, 'rb').read())
    try:
        subprocess.check_call([PY273, '-c',
            "import marshal;"
            "d=marshal.loads(open('/tmp/canon_in.bin','rb').read());"
            "open('/tmp/canon_out.bin','wb').write(marshal.dumps(d))"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        open(p, 'wb').write(open('/tmp/canon_out.bin', 'rb').read())
        canon += 1
        print('  canonicalized: %s' % rel)
    except Exception as ex:
        print('  canonicalize FAILED %s: %s' % (rel, str(ex)[:70]))
print('canonicalized: %d' % canon)

# ---------- step 2: derive table B from failing files that have Lib sources ----------
Bcnt = {}
anchors = 0
for rel in fails:
    py = rel[:-4] + '.py'
    if not os.path.exists(os.path.join(LIB, py)):
        continue
    key = rel.replace('/', '_')[:-4]
    dst = 'out/gtref/%s.pyc' % key
    os.makedirs('out/gtref', exist_ok=True)
    try:
        subprocess.check_call([PY273, '-OO', '-c',
            "import py_compile; py_compile.compile(%r, %r, %r)" % (
                os.path.join(LIB, py), dst, 'lib/' + py)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        R = collect(xload_pyc(dst), [])
        O = collect(xload_body(open(os.path.join(DEC, rel), 'rb').read()), [])
        if len(R) != len(O):
            print('  anchor %s: tree mismatch' % rel); continue
        good = True
        for r, o in zip(R, O):
            rc, oc = b2(r.co_code), b2(o.co_code)
            if len(rc) != len(oc):
                good = False; break
            c = 0
            while c < len(rc):
                op = rc[c]
                Bcnt[(oc[c], op)] = Bcnt.get((oc[c], op), 0) + 1
                c += 1 if op < HAVE_ARG else 3
        if good:
            anchors += 1
            print('  anchor OK: %s' % rel)
    except Exception as ex:
        print('  anchor %s: %s' % (rel, str(ex)[:70]))
B = {}
for (sh, std), n in Bcnt.items():
    if sh not in B or n > B[sh][1]:
        B[sh] = (std, n)
B = {sh: v[0] for sh, v in B.items()}
print('anchors: %d, table B entries: %d' % (anchors, len(B)))

# ---------- constraint helpers ----------
def arg_ok(s, code, c, co):
    if s >= HAVE_ARG:
        if c + 3 > len(code): return False
        arg = code[c+1] | (code[c+2] << 8)
    else:
        if c + 1 > len(code): return False
        arg = None
    if s in opc.hasconst and (arg is None or arg >= len(co.co_consts)): return False
    if s in opc.hasname and (arg is None or arg >= len(co.co_names)): return False
    if s in opc.haslocal and (arg is None or arg >= co.co_nlocals): return False
    if s in opc.hasfree and (arg is None or arg >= len(co.co_cellvars) + len(co.co_freevars)): return False
    if s in opc.hascompare and (arg is None or arg >= len(opc.cmp_op)): return False
    return True

def jump_ok(s, code, c, nxt):
    if s in opc.hasjrel:
        if c + 3 > len(code): return False
        arg = code[c+1] | (code[c+2] << 8)
        if nxt + arg > len(code): return False
    if s in opc.hasjabs:
        if c + 3 > len(code): return False
        arg = code[c+1] | (code[c+2] << 8)
        if arg > len(code): return False
    return True

def walk_complete(co, M):
    code = b2(co.co_code)
    c = 0
    while c < len(code):
        byte = code[c]
        if byte not in M: return False
        s = M[byte]
        if not arg_ok(s, code, c, co): return False
        if not jump_ok(s, code, c, c + (1 if s < HAVE_ARG else 3)): return False
        c += 1 if s < HAVE_ARG else 3
    return c == len(code)

def walk_try(co, M, budget, sols):
    code = b2(co.co_code)

    def rec(c, M):
        if budget[0] <= 0 or len(sols) >= 4: return
        if c == len(code):
            sols.append(dict(M)); return
        if c > len(code): return
        byte = code[c]
        if byte in M:
            s = M[byte]
            if arg_ok(s, code, c, co):
                nxt = c + (1 if s < HAVE_ARG else 3)
                if jump_ok(s, code, c, nxt):
                    rec(nxt, M)
            return
        for s in ALL_STD:
            budget[0] -= 1
            if budget[0] <= 0 or len(sols) >= 4: return
            if not arg_ok(s, code, c, co): continue
            nxt = c + (1 if s < HAVE_ARG else 3)
            if not jump_ok(s, code, c, nxt): continue
            M[byte] = s
            rec(nxt, M)
            del M[byte]
    rec(0, M)

def solve(rel, start_map):
    try:
        m = xload_body(open(os.path.join(DEC, rel), 'rb').read())
        codes = collect(m, [])
        budget = [200000]
        sols = [dict(start_map)]
        for co in codes:
            newsols = []
            for M in sols:
                try:
                    walk_try(co, M, budget, newsols)
                except RecursionError:
                    print('  [solver] recursion limit in %s' % rel, flush=True)
                    return None
            sols = newsols[:4]
            if not sols:
                return None
        return sols[0]
    except Exception as ex:
        print('  [solver] error %s: %s' % (rel, str(ex)[:80]), flush=True)
        return None

# ---------- step 3: rescue loop ----------
from uncompyle6.main import decompile_file

def attempt(rel, mapping):
    bd.INV = dict(mapping)
    pycpath = os.path.join(bd.PYC_OUT, rel[:-4] + '.pyc')
    pypath = os.path.join(bd.PY_OUT, rel[:-4] + '.py')
    os.makedirs(os.path.dirname(pycpath), exist_ok=True)
    os.makedirs(os.path.dirname(pypath), exist_ok=True)
    m = xload_body(open(os.path.join(DEC, rel), 'rb').read())
    w = bd.MW(); w.obj(m)
    open(pycpath, 'wb').write(HDR + bytes(w.o))
    with open(pypath, 'w', encoding='utf-8') as fh:
        try:
            decompile_file(pycpath, outstream=fh)
        except TypeError:
            decompile_file(pycpath, fh)
    return os.path.getsize(pypath) > 50

B2 = dict(B)
rescued = []; still = []
for rel in fails:
    done = False
    M1 = dict(A)
    M2 = dict(A); M2.update(B2)
    for tag, M in (('A', M1), ('A+B', M2)):
        try:
            codes = collect(xload_body(open(os.path.join(DEC, rel), 'rb').read()), [])
            if all(walk_complete(co, M) for co in codes):
                if attempt(rel, M):
                    print('  rescued [%s]: %s' % (tag, rel))
                    rescued.append(rel); done = True; break
        except Exception:
            continue
    if done: continue
    sol = solve(rel, M2)
    if sol is not None:
        try:
            if attempt(rel, sol):
                print('  rescued [solved]: %s' % rel)
                rescued.append(rel)
                for k, v in sol.items():
                    if k not in A or A[k] != v:
                        B2[k] = v
                continue
        except Exception:
            pass
    still.append(rel)
    print('  still failing: %s' % rel)

print('RESCUE RESULT: rescued=%d still=%d' % (len(rescued), len(still)))
# rewrite report with what remains
with open('out/report.txt', 'w') as fh:
    for rel in still:
        fh.write('%s\tunsolved\tsee phase2 log\n' % rel)
json.dump({str(k): v for k, v in B2.items()}, open('out/opmap_tableB.json', 'w'))

