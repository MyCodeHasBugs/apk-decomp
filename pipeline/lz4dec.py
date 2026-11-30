def decompress(src):
    dst = bytearray(); i = 0; n = len(src)
    while i < n:
        token = src[i]; i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = src[i]; i += 1; lit += b
                if b != 255: break
        dst += src[i:i+lit]; i += lit
        if i >= n: break
        off = src[i] | (src[i+1] << 8); i += 2
        ml = (token & 0xF) + 4
        if (token & 0xF) == 15:
            while True:
                b = src[i]; i += 1; ml += b
                if b != 255: break
        s = len(dst) - off
        if off == 0 or s < 0: raise ValueError('bad lz4 offset')
        for j in range(ml):
            dst.append(dst[s + j])
    return bytes(dst)
