# Ghidra headless post-script (Jython): hunt the network module functions
# @category Analysis
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

TARGETS = ['set_rc4_seed', 'set_rc4_seed_udp', 'enable_crypto', 'enable_crypto_udp',
           'enable_send_proto', 'enable_fec', 'enable_fec_s', 'init_message_parser',
           'regist_one_call', 'regist_one_make', 'regist_one_table', 'connect',
           'new_net', 'switch_udp', 'set_protocol_parser', 'enable_save_proto',
           'add_special_proto_id', 'set_disconnect_func', 'update_one_make',
           'enable_compress', 'set_batch_size', 'enable_network_debug',
           'init_udp', 'reconnect', 'set_kcp_mtu', 'get_kcp_status',
           'is_connected', 'disconnect', 'pause_net', 'set_log_message']

monitor = ConsoleTaskMonitor()
di = DecompInterface()
di.openProgram(currentProgram)
fm = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
refMgr = currentProgram.getReferenceManager()
mem = currentProgram.getMemory()

targets = {}
cnt = 0
di_data = listing.getDefinedData(True)
for d in di_data:
    cnt += 1
    try:
        v = d.getValue()
        s = str(v)
    except Exception:
        continue
    if s in TARGETS:
        targets.setdefault(s, []).append(d.getAddress())
print('scanned %d defined data; target strings found: %s' % (cnt, dict((k, len(v)) for k, v in targets.items())))

out = []
done = set()

def decompile_by_addr(addr, tag):
    key = str(addr)
    if key in done:
        return
    done.add(key)
    try:
        f = fm.getFunctionContaining(addr)
        if f is None:
            disassemble(addr)
            f = createFunction(addr, None)
        if f is None:
            out.append('==== %s @ %s : NO FUNCTION ====\n' % (tag, addr))
            return
        res = di.decompileFunction(f, 180, monitor)
        if res.decompileCompleted():
            out.append('==== %s @ %s [%s] ====\n%s\n' % (f.getName(), f.getEntryPoint(), tag,
                        res.getDecompiledFunction().getC()))
        else:
            out.append('==== %s @ %s [%s] : decompile failed: %s ====\n' % (
                f.getName(), f.getEntryPoint(), tag, res.getErrorMessage()))
    except Exception as ex:
        out.append('==== %s @ %s [%s] : ERROR %s ====\n' % (tag, addr, ex))

for t in TARGETS:
    for sa in targets.get(t, []):
        refs = refMgr.getReferencesTo(sa)
        n = 0
        for ref in refs:
            fa = ref.getFromAddress()
            f = fm.getFunctionContaining(fa)
            if f is not None:
                decompile_by_addr(f.getEntryPoint(), 'code->%s' % t)
            else:
                # data ref: likely PyMethodDef {name*, func*, flags, doc*}
                try:
                    base = fa
                    b = bytes(mem.getBytes(base, 48))
                    hexs = ' '.join('%02x' % c for c in b)
                    out.append('==== DATAREF %s @ %s ====\n%s\n' % (t, fa, hexs))
                    import struct
                    funcptr = struct.unpack('<Q', bytes(mem.getBytes(fa.add(8), 8)))[0]
                    if funcptr > 0x1000:
                        decompile_by_addr(toAddr(funcptr), 'methdef->%s' % t)
                except Exception as ex:
                    out.append('==== DATAREF %s @ %s : ERR %s ====\n' % (t, fa, ex))
            n += 1
            if n >= 6:
                break

txt = '\n\n'.join(out)
f_out = open('network_funcs.c', 'w')
f_out.write(txt)
f_out.close()
print('DONE: wrote %d chars, %d functions/refs' % (len(txt), len(done)))
