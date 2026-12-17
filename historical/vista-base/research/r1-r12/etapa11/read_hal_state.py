"""Read a small set of HAL diagnostic fields from the verified trial process."""
import ctypes as C
from ctypes import wintypes as W
from datetime import datetime, timezone
import json
import argparse
from pathlib import Path
import struct

RUN = Path(__file__).resolve().parents[2] / 'ejecuciones/20261128-I486-advanced-first'
parser = argparse.ArgumentParser()
parser.add_argument('--revision', choices=['r2', 'r3', 'r4', 'r6', 'r7', 'r8', 'r9','r10','r11'], default='r2')
revision = parser.parse_args().revision
proof = json.loads((RUN / f'{revision}-process-identity.json').read_text(encoding='utf-8-sig'))
metadata = json.loads((RUN / f'{revision}-loaded-images.json').read_text(encoding='utf-8-sig'))
assert len(metadata['guest_ram_candidates']) == 1
ram = metadata['guest_ram_candidates'][0]
host_base = int(ram['host_ram_base'], 16)
hal = next((r for r in ram['physical_pe_headers'] if r['pdb_names'] == ['halacpi.pdb']), None)
if hal is None:
    print(json.dumps({'revision':revision,'status':'hal_not_loaded_in_latest_scan','read_only':True}))
    raise SystemExit(0)
physical = int(hal['physical'], 16)
api = C.WinDLL('kernel32', use_last_error=True)
api.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
api.OpenProcess.restype = W.HANDLE
api.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD)]
api.ReadProcessMemory.argtypes = [W.HANDLE, C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
api.CloseHandle.argtypes = [W.HANDLE]
api.GetProcessTimes.argtypes = [W.HANDLE, C.POINTER(W.FILETIME), C.POINTER(W.FILETIME), C.POINTER(W.FILETIME), C.POINTER(W.FILETIME)]
handle = api.OpenProcess(0x410, False, proof['pid'])
if not handle:
    raise C.WinError(C.get_last_error())


def read(offset, length):
    if not 0 <= offset <= 256 * 1024 * 1024 - length or length > 4096:
        raise ValueError('Outside bounded guest read')
    buffer, count = C.create_string_buffer(length), C.c_size_t()
    if not api.ReadProcessMemory(handle, host_base + offset, buffer, length, C.byref(count)) or count.value != length:
        raise C.WinError(C.get_last_error())
    return buffer.raw


try:
    path, size = C.create_unicode_buffer(4096), W.DWORD(4096)
    assert api.QueryFullProcessImageNameW(handle, 0, path, C.byref(size))
    assert Path(path.value).resolve() == Path(proof['executable']).resolve()
    times = [W.FILETIME() for _ in range(4)]
    assert api.GetProcessTimes(handle, *(C.byref(t) for t in times))
    created = ((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime) / 1e7 - 11644473600
    assert abs(created - datetime.fromisoformat(proof['created_utc'].replace('Z', '+00:00')).timestamp()) < 0.01
    assert read(0x90000, 4) == b'FACS'
    assert read(physical, 2) == b'MZ'
    fields = {'clock_source': 0x13ec4, 'phase0_clock_interrupt_count': 0x13eec,
              'clock_interrupt_handler': 0x1416c, 'current_clock_increment_100ns': 0x13ec8,
              'pit0_reload': 0x130d0}
    fields.update({'import_KeQueryInterruptTime': 0x1250, 'import_KeUpdateSystemTime': 0x1254,
                   'import_KeBugCheckEx': 0x125c})
    values = {name: struct.unpack('<I', read(physical + rva, 4))[0] for name, rva in fields.items()}
    values['paired_clock_state_dwords'] = list(struct.unpack('<16I', read(physical + 0x3a000, 64)))
    values['clock_update_hook'] = read(physical + 0x38000, 5).hex()
    values['initialize_clock_hook'] = read(physical + 0xb3a6, 5).hex()
    values['crt_decoder_hook'] = read(physical + 0x3d2cb, 5).hex()
    values['period_verifier_hook'] = read(physical + 0x3d204, 6).hex()
    if revision in ['r8','r9','r10','r11']:
        fix=json.loads((RUN/'pit-r8-components.json').read_text())
        expected=next(r for r in fix['replacements'] if r['component']=='hal')
        destination=int(expected['new_labels']['period_verify'],16)
        assert values['period_verifier_hook']==(b'\xe9'+struct.pack('<i',destination-0x3d204-5)+b'\x90').hex()
        values['r8_period_hook_identity_checked']=True
        if revision in ['r9','r10','r11']:
            boundary=json.loads((RUN/'pit-r9-components.json').read_text())
            entry=int(next(r for r in boundary['replacements'] if r['component']=='hal')['new_labels']['mode3_zero_guard'],16)
            values['mode3_boundary_guard_hook']=read(physical+0x3d1c6,10).hex()
            assert values['mode3_boundary_guard_hook']==(b'\xe9'+struct.pack('<i',entry-0x3d1c6-5)+b'\x90'*5).hex()
            values['r9_boundary_hook_identity_checked']=True
        if revision in ['r10','r11']:
            ranges=json.loads((RUN/'pit-r10-components.json').read_text())
            hooks=next(r for r in ranges['replacements'] if r['component']=='hal')['hooks']
            for hook in hooks:
                actual=read(physical+int(hook['site'],16),20).hex()
                assert actual==hook['after']
                values['r10_'+hook['name']+'_hook']=actual
            values['r10_mode2_hooks_identity_checked']=True
    kernel = next((r for r in ram['physical_pe_headers'] if r['pdb_names'] == ['ntkrnlmp.pdb']), None)
    if kernel:
        kernel_physical = int(kernel['physical'], 16)
        values['kernel_interrupt_template_tsc_bytes'] = read(kernel_physical+0x48757,8).hex()
        values['kernel_global_ud_hook'] = read(kernel_physical+0x5957e,6).hex()
        if revision in ['r6','r7','r8','r9','r10','r11']:
            direct=json.loads((RUN/'direct-cx8-r6.json').read_text())
            values['kernel_direct_cx8_cached_mode']=read(kernel_physical+direct['labels']['mode'],1)[0]
            values['kernel_slist_cx8_site_bytes']=read(kernel_physical+0x5b579,5).hex()
            symbols=json.loads((RUN.parents[1]/'evidencias/etapa5-simbolos.json').read_text())['components']['kernel']['symbols']
            bugcheck=symbols.get('KiBugCheckData') or symbols.get('KeBugCheckData')
            if bugcheck:values['kernel_bugcheck_data']=list(struct.unpack('<5I',read(kernel_physical+bugcheck['rva'],20)))
            for counter in ['MmAvailablePages','MmNumberOfPhysicalPages','MmTotalCommittedPages','MmTotalCommitLimit']:
                if counter in symbols:
                    values[counter]=struct.unpack('<I',read(kernel_physical+symbols[counter]['rva'],4))[0]
    result = {'observed_utc': datetime.now(timezone.utc).isoformat(), 'pid': proof['pid'],
              'read_only': True, 'hal_physical': hex(physical), 'values': values}
    (RUN / f'{revision}-hal-state.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    with (RUN / f'{revision}-hal-state-history.jsonl').open('a', encoding='utf-8') as history:
        history.write(json.dumps(result) + '\n')
    print(json.dumps(result))
finally:
    api.CloseHandle(handle)
