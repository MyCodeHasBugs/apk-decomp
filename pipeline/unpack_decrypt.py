# -*- coding: utf-8 -*-
# Extract script.npk from the trimmed APK, parse NXPK, decrypt all entries (rotor+zlib+unflip)
import struct, zlib, os, sys, zipfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rotor as rotormod
import lz4dec

ASDF_DN = 'j2h56ogodh3se'
ASDF_DT = '=dziaq.'
ASDF_DF = '|os=5v7!"-234'
ASDF_TM = ASDF_DN*4 + (ASDF_DT + ASDF_DN + ASDF_DF)*5 + '!' + '#' + ASDF_DT*7 + ASDF_DF*2 + '*' + '&' + "'"

data = None  # npk bytes, injected into workers via Pool initializer

def _init(d):
    global data
    data = d

def unflip(s):
    b = bytearray(s)
    n = min(128, len(b))
    for i in range(n):
        b[i] ^= 154
    b.reverse()
    return bytes(b)

def work(job):
    name, off, zs, flags = job
    blob = data[off:off+zs]
    try:
        if flags == 2:
            body = lz4dec.decompress(blob)
        else:
            rt = rotormod.newrotor(ASDF_TM)
            body = unflip(zlib.decompress(rt.decrypt(blob)))
        return (name, body, None)
    except Exception as ex:
        return (name, None, '%s: %s' % (type(ex).__name__, str(ex)[:80]))

def main():
    apk = 'work/zzsz_trimmed.apk'
    out = 'out/decrypted'
    os.makedirs(out, exist_ok=True)
    z = zipfile.ZipFile(apk)
    data = z.read('assets/script.npk')
    cnt, = struct.unpack_from('<I', data, 4)
    idx, = struct.unpack_from('<I', data, 0x14)
    ents = [struct.unpack_from('<7I', data, idx+k*28) for k in range(cnt)]
    ns = idx + cnt*28
    names = [x.decode('utf-8', 'replace') for x in data[ns:].split(b'\x00') if x]
    print('NXPK entries=%d names=%d' % (cnt, len(names)))
    assert len(names) == cnt

    jobs = [(names[i], ents[i][1], ents[i][2], ents[i][6]) for i in range(cnt)]

    import multiprocessing
    nw = max(1, min(8, os.cpu_count() or 1))
    t0 = time.time()
    ctx = multiprocessing.get_context('forkserver')
    pool = ctx.Pool(nw, initializer=_init, initargs=(data,))
    results = pool.map(work, jobs, chunksize=16)
    pool.close(); pool.join()
    ok = 0; fail = []
    for name, body, err in results:
        if body is None:
            fail.append((name, err)); continue
        rel = name.replace('\\', '/').lstrip('/')
        if '..' in rel.split('/'):
            rel = '_unsafe/' + rel.replace('..', '__')
        dst = os.path.join(out, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        open(dst, 'wb').write(body)
        ok += 1
    print('decrypted %d/%d in %.1fs, failed %d' % (ok, len(jobs), time.time()-t0, len(fail)))
    for f in fail[:20]:
        print('  FAIL %s %s' % f)
    if ok < cnt * 0.9:
        raise SystemExit('decrypt success rate too low: %d/%d' % (ok, cnt))
    with open('out/unpack_report.txt', 'w') as fh:
        for f in fail:
            fh.write('%s\t%s\n' % f)

if __name__ == '__main__':
    main()
