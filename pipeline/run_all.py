# -*- coding: utf-8 -*-
import subprocess, sys, os

steps = [
    ('unpack+decrypt', 'pipeline/unpack_decrypt.py'),
    ('derive opmap',   'pipeline/derive_map.py'),
    ('batch decompile','pipeline/batch_decomp.py'),
    ('phase2 rescue',  'pipeline/phase2_rescue.py'),
]
for name, script in steps:
    print('=' * 20, name, '=' * 20, flush=True)
    r = subprocess.call([sys.executable, '-u', script])
    if r != 0:
        print('STEP FAILED:', name, 'exit', r)
        sys.exit(r)
print('ALL DONE')
