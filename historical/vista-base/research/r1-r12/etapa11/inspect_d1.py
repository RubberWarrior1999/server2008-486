"""Read-only non-PAE page-table and kernel-code inspection after the r3 STOP."""
import ctypes as C
from ctypes import wintypes as W
from datetime import datetime, timezone
import json
from pathlib import Path
import struct
import sys
import argparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import PLAN
import pefile
import capstone

RUN = PLAN / 'ejecuciones/20261128-I486-advanced-first'
parser = argparse.ArgumentParser()
parser.add_argument('--revision', choices=['r3','r4','r6','r7','r8','r9','r10'], default='r3')
parser.add_argument('--fault', type=lambda x:int(x,0), default=0x80a5a5d1)
parser.add_argument('--trap', type=lambda x:int(x,0), default=0)
parser.add_argument('--exception-pointers', type=lambda x:int(x,0), default=0)
parser.add_argument('--stop', default='0xd1')
arguments = parser.parse_args()
revision = arguments.revision
proof = json.loads((RUN / f'{revision}-process-identity.json').read_text(encoding='utf-8-sig'))
meta = json.loads((RUN / f'{revision}-loaded-images.json').read_text(encoding='utf-8-sig'))
assert len(meta['guest_ram_candidates']) == 1
ram_base = int(meta['guest_ram_candidates'][0]['host_ram_base'], 16)
api = C.WinDLL('kernel32', use_last_error=True)
api.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
api.OpenProcess.restype = W.HANDLE
api.ReadProcessMemory.argtypes = [W.HANDLE, C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
api.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD)]
api.GetProcessTimes.argtypes = [W.HANDLE, C.POINTER(W.FILETIME), C.POINTER(W.FILETIME), C.POINTER(W.FILETIME), C.POINTER(W.FILETIME)]
api.CloseHandle.argtypes = [W.HANDLE]
handle = api.OpenProcess(0x410, False, proof['pid'])
if not handle:
    raise C.WinError(C.get_last_error())
try:
    path, size = C.create_unicode_buffer(4096), W.DWORD(4096)
    assert api.QueryFullProcessImageNameW(handle, 0, path, C.byref(size))
    assert Path(path.value).resolve() == Path(proof['executable']).resolve()
    times = [W.FILETIME() for _ in range(4)]
    assert api.GetProcessTimes(handle, *(C.byref(t) for t in times))
    created = ((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime) / 1e7 - 11644473600
    assert abs(created-datetime.fromisoformat(proof['created_utc'].replace('Z', '+00:00')).timestamp()) < 0.01
    memory = C.create_string_buffer(256*1024*1024)
    count = C.c_size_t()
    assert api.ReadProcessMemory(handle, ram_base, memory, len(memory), C.byref(count)) and count.value == len(memory)
    data = memory.raw
    assert data[0x90000:0x90004] == b'FACS'
finally:
    api.CloseHandle(handle)


def dword(offset):
    if not 0 <= offset <= len(data)-4:
        raise ValueError('Physical address outside guest RAM')
    return struct.unpack_from('<I', data, offset)[0]


def translate(directory, address):
    pde = dword(directory+(address >> 22)*4)
    if not pde & 1:
        return None
    if pde & 0x80:
        result = (pde & 0xffc00000) + (address & 0x3fffff)
    else:
        table = pde & 0xfffff000
        if table >= len(data):
            return None
        pte = dword(table+((address >> 12) & 1023)*4)
        if not pte & 1:
            return None
        result = (pte & 0xfffff000)+(address & 4095)
    return result if result < len(data) else None


kernel_files={'r3':'pe-normalized/nt486krn.exe','r4':'nt486krn.interrupt-template-r4.exe','r6':'nt486krn.direct-cx8-r6.exe','r7':'nt486krn.direct-cx8-r6.exe','r8':'nt486krn.direct-cx8-r6.exe','r9':'nt486krn.direct-cx8-r6.exe','r10':'nt486krn.direct-cx8-r6.exe'}
kernel = pefile.PE(str(RUN/kernel_files[revision]))
symbols = json.loads((PLAN / 'evidencias/etapa5-simbolos.json').read_text())['components']['kernel']['symbols']
bridge = json.loads((PLAN / 'implementacion/informes/etapa7-puente-ud.json').read_text())
for name, rva in bridge['labels'].items():
    symbols['UD_bridge_'+name] = {'rva': rva}
if revision in ['r6','r7','r8','r9','r10']:
    direct=json.loads((RUN/'direct-cx8-r6.json').read_text())
    for name,rva in direct['labels'].items():symbols['DIRECT_CX8_'+name]={'rva':rva}
fault = arguments.fault
directories = []
for directory in range(4096, len(data), 4096):
    self_entry = dword(directory+768*4)
    if self_entry & 1 and self_entry & 0xfffff000 == directory:
        physical = translate(directory, fault)
        if physical is not None:
            directories.append((directory, physical))
findings = []
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
cpu = json.loads((RUN / f'{revision}-cpu-crash.json').read_text(encoding='utf-8-sig'))['samples'][0]
hal_symbols = json.loads((PLAN / 'evidencias/etapa5-simbolos.json').read_text())['components']['hal']['symbols']
pit_labels=json.loads((PLAN/'implementacion/informes/etapa7-candidatos.json').read_text())['components']['hal']['dual_labels']
for label,rva in pit_labels.items():hal_symbols['PAIRED_PIT_'+label]={'rva':int(rva,16)}
if revision in ['r8','r9','r10']:
    fix=json.loads((RUN/'pit-r8-components.json').read_text())
    for label,rva in next(r for r in fix['replacements'] if r['component']=='hal')['new_labels'].items():
        hal_symbols['PIT_R8_'+label]={'rva':int(rva,16)}
if revision in ['r9','r10']:
    fix=json.loads((RUN/'pit-r9-components.json').read_text())
    for label,rva in next(r for r in fix['replacements'] if r['component']=='hal')['new_labels'].items():
        hal_symbols['PIT_R9_'+label]={'rva':int(rva,16)}
if revision=='r10':
    fix=json.loads((RUN/'pit-r10-components.json').read_text())
    for label,rva in next(r for r in fix['replacements'] if r['component']=='hal')['new_labels'].items():
        hal_symbols['PIT_R10_'+label]={'rva':int(rva,16)}
hal_state = json.loads((RUN / f'{revision}-hal-state.json').read_text())['values']
hal_base = hal_state['clock_interrupt_handler']-0x124ec
for directory, fault_physical in directories:
    modules = []
    for virtual in range(0x80000000, 0x90000000, 4096):
        physical = translate(directory, virtual)
        if physical is None or data[physical:physical+2] != b'MZ':
            continue
        nt = dword(physical+0x3c)
        if nt > 0x300 or data[physical+nt:physical+nt+4] != b'PE\0\0':
            continue
        image_bytes = dword(physical+nt+0x50)
        if image_bytes != kernel.OPTIONAL_HEADER.SizeOfImage:
            continue
        sections = struct.unpack_from('<H', data, physical+nt+6)[0]
        if sections != len(kernel.sections):
            continue
        modules.append({'virtual': hex(virtual), 'physical': hex(physical), 'bytes': image_bytes})
    if not modules:
        inferred = hal_state['import_KeQueryInterruptTime']-symbols['KeQueryInterruptTime']['rva']
        hook = translate(directory,inferred+0x5957e)
        expected = kernel.get_data(0x5957e,6)
        if hook is None or data[hook:hook+6] != expected:
            continue
        modules.append({'virtual':hex(inferred),'physical':hex(translate(directory,inferred) or 0),
                        'bytes':kernel.OPTIONAL_HEADER.SizeOfImage,'identity':'HAL IAT plus exact global UD hook'})
    containing = [m for m in modules if int(m['virtual'], 16) <= fault < int(m['virtual'], 16)+m['bytes']]
    row = {'page_directory': hex(directory), 'fault_physical': hex(fault_physical), 'kernel_aliases': modules,
           'fault_bytes': data[fault_physical:fault_physical+24].hex()}
    if containing:
        base = int(containing[0]['virtual'], 16)
        rva = fault-base
        symbol_rva, symbol = max((v['rva'], n) for n, v in symbols.items() if v['rva'] <= rva)
        row.update({'kernel_base': hex(base), 'fault_rva': hex(rva), 'function': symbol,
                    'function_offset': rva-symbol_rva,
                    'instructions': [{'address': hex(x.address), 'asm': x.mnemonic+' '+x.op_str}
                                     for x in decoder.disasm(data[fault_physical:fault_physical+40], fault)]})
    kernel_base = int(modules[0]['virtual'], 16) if modules else None
    def vd(address):
        physical = translate(directory, address)
        return dword(physical) if physical is not None else None

    loaded = []
    if kernel_base is not None and 'PsLoadedModuleList' in symbols:
        head = kernel_base+symbols['PsLoadedModuleList']['rva']
        item = vd(head)
        visited = set()
        while item and item != head and item not in visited and len(loaded) < 128:
            visited.add(item)
            length = vd(item+0x2c)
            ptr = vd(item+0x30)
            name = ''
            if length is not None and ptr is not None:
                raw = bytearray()
                for j in range(min(length & 0xffff, 512)):
                    physical = translate(directory, ptr+j)
                    if physical is None: break
                    raw.append(data[physical])
                name = bytes(raw).decode('utf-16-le', errors='replace')
            loaded.append({'entry': hex(item), 'base': hex(vd(item+0x18) or 0),
                           'size': hex(vd(item+0x20) or 0), 'name': name})
            item = vd(item)
    row['loaded_module_list'] = loaded
    row['fault_pointer_locations'] = []
    needle = struct.pack('<I', fault)
    at = data.find(needle)
    while at >= 0 and len(row['fault_pointer_locations']) < 64:
        row['fault_pointer_locations'].append(hex(at))
        at = data.find(needle, at+1)
    row['hal_dispatch_table'] = []
    for start, length in [(hal_base+0x130b0, 0xa0), (hal_base+0xa590, 0x90), (0x80a5a590,0x90)]:
        values = []
        for a in range(start,start+length,4): values.append(hex(vd(a) or 0))
        row['hal_dispatch_table'].append({'start':hex(start),'dwords':values})
    row['hal_relocation_mismatches'] = []
    hal_pe = pefile.PE(str(RUN/'hal486.phase-tolerant-r3.dll'))
    for block in getattr(hal_pe, 'DIRECTORY_ENTRY_BASERELOC', []):
        for reloc in block.entries:
            if reloc.type != 3: continue
            old = struct.unpack('<I',hal_pe.get_data(reloc.rva,4))[0]
            expected = (old+hal_base-hal_pe.OPTIONAL_HEADER.ImageBase)&0xffffffff
            actual = vd(hal_base+reloc.rva)
            if actual != expected:
                row['hal_relocation_mismatches'].append({'rva':hex(reloc.rva),'old':hex(old),'expected':hex(expected),'actual':hex(actual or 0)})
    row['target_disassembly'] = []
    for start,length in [(0x81bdf320,0xa0),(hal_base+0x2f68,0x50)]:
        physical = translate(directory,start)
        if physical is not None:
            row['target_disassembly'].append({'start':hex(start),'instructions':[
                {'address':hex(x.address),'asm':x.mnemonic+' '+x.op_str} for x in decoder.disasm(data[physical:physical+length],start)]})
    pcr = kernel_base+symbols['KiInitialPCR']['rva']
    idt = vd(pcr+0x38)
    row['pcr'] = {'base':hex(pcr),'irql':hex(vd(pcr+0x24) or 0),'idt':hex(idt or 0)}
    if idt:
        row['idt_handlers'] = []
        for vector in range(256):
            lo,hi = vd(idt+vector*8),vd(idt+vector*8+4)
            if lo is None or hi is None: continue
            handler=(lo&0xffff)|(hi&0xffff0000)
            row['idt_handlers'].append({'vector':hex(vector),'handler':hex(handler)})

    def describe(address):
        if kernel_base is not None and kernel_base <= address < kernel_base+kernel.OPTIONAL_HEADER.SizeOfImage:
            rva, table, module = address-kernel_base, symbols, 'kernel'
        elif hal_base <= address < hal_base+0x40000:
            rva, table, module = address-hal_base, hal_symbols, 'HAL'
        else:
            return None
        candidates = [(v['rva'], n) for n, v in table.items() if v['rva'] <= rva]
        if not candidates:
            return None
        start, name = max(candidates)
        return {'module': module, 'function': name, 'delta': rva-start, 'rva': hex(rva)}

    stack = int(cpu['registers']['esp'], 16)
    returns = []
    for offset in range(0, 2048, 4):
        where = translate(directory, stack+offset)
        if where is None:
            continue
        value = dword(where)
        label = describe(value)
        if label:
            returns.append({'stack_offset': hex(offset), 'value': hex(value), **label})
    row['stack_code_pointers_heuristic'] = returns
    frames = []
    trap_offsets = {'edx': 0x3c, 'ecx': 0x40, 'eax': 0x44, 'edi': 0x54, 'esi': 0x58,
                    'ebx': 0x5c, 'ebp': 0x60, 'error': 0x64, 'eip': 0x68, 'cs': 0x6c,
                    'eflags': 0x70, 'hardware_esp': 0x74, 'hardware_ss': 0x78}
    for offset in range(0, 4096-0x7c, 4):
        where = translate(directory, stack+offset)
        if where is None or where+0x7c > len(data):
            continue
        eip = dword(where+0x68)
        cs = dword(where+0x6c)
        flags = dword(where+0x70)
        if eip != fault or cs & 0xffff != 8 or not flags & 2:
            continue
        frames.append({'virtual': hex(stack+offset), 'fields': {n: hex(dword(where+o)) for n,o in trap_offsets.items()},
                       'words_before': [hex(dword(where-32+i*4)) for i in range(8)]})
    row['matching_fault_trap_frames'] = frames
    if arguments.trap:
        trap = translate(directory,arguments.trap)
        row['specified_trap_frame'] = {'virtual':hex(arguments.trap),
             'fields':{n:hex(dword(trap+o)) for n,o in trap_offsets.items()}}
        operand = dword(trap+0x60)
        row['cx8_operand'] = {'virtual':hex(operand),'physical':hex(translate(directory,operand) or 0),
            'pde':hex(vd(0xc0300000+(operand>>22)*4) or 0),
            'pte':hex(vd(0xc0000000+(operand>>12)*4) or 0)}
        row['bridge_admission_state'] = {'cpu_count':vd(kernel_base+symbols['KeNumberProcessors']['rva']),
            'trap_pte':hex(vd(0xc0000000+(fault>>12)*4) or 0)}
    row['all_kernel_trap_candidates'] = []
    for offset in range(0, 4096-0x7c, 4):
        where = translate(directory, stack+offset)
        if where is None: continue
        eip, cs, flags = dword(where+0x68), dword(where+0x6c), dword(where+0x70)
        if 0x80000000 <= eip < 0xc0000000 and cs & 0xffff == 8 and flags & 2 and flags < 0x400000:
            row['all_kernel_trap_candidates'].append({'virtual': hex(stack+offset),
                'fields': {n: hex(dword(where+o)) for n,o in trap_offsets.items()}, 'function': describe(eip)})
    row['stack_words_around_fault'] = [{'address': hex(a), 'value': hex(vd(a) or 0)}
                                     for a in range(stack+0x400, stack+0x680, 4)]
    linked = []
    frame = int(cpu['registers']['ebp'], 16)
    seen = set()
    for _ in range(32):
        where = translate(directory, frame)
        if where is None or frame in seen:
            break
        seen.add(frame)
        previous_frame, ret = dword(where), dword(where+4)
        linked.append({'ebp': hex(frame), 'return': hex(ret), 'function': describe(ret),
                       'arguments': [hex(dword(where+8+i*4)) for i in range(5)]})
        if not frame < previous_frame < stack+0x4000:
            break
        frame = previous_frame
    row['frame_pointer_chain'] = linked
    row['live_cpu'] = {**cpu, 'function': describe(int(cpu['pc'], 16))}
    if arguments.exception_pointers:
        pointers=translate(directory,arguments.exception_pointers)
        record_address,context_address=struct.unpack_from('<II',data,pointers)
        record=translate(directory,record_address)
        context=translate(directory,context_address)
        layout=json.loads((PLAN/'implementacion/informes/etapa3-simbolos-kernel.json').read_text())['types']
        er=layout['_EXCEPTION_RECORD']['members'];ctx=layout['_CONTEXT']['members']
        exception={n:hex(dword(record+er[n]['offset'])) for n in ['ExceptionCode','ExceptionFlags','ExceptionAddress','NumberParameters']}
        address=int(exception['ExceptionAddress'],16)
        location=translate(directory,address)
        registers={n:hex(dword(context+ctx[n]['offset'])) for n in ['Eax','Ebx','Ecx','Edx','Esi','Edi','Ebp','Esp','Eip','EFlags']}
        row['phase0_exception']={'pointers':hex(arguments.exception_pointers),'record':hex(record_address),
            'context':hex(context_address),'exception':exception,'registers':registers,'function':describe(address),
            'code_bytes':data[location:location+32].hex() if location is not None else None,
            'instructions':[{'address':hex(x.address),'asm':x.mnemonic+' '+x.op_str}
                for x in decoder.disasm(data[location:location+32],address)] if location is not None else []}
        exception_esp=int(registers['Esp'],16)
        row['phase0_exception']['stack_dwords']=[hex(vd(exception_esp+i*4) or 0) for i in range(24)]
    if kernel_base is not None:
        bug_data = symbols.get('KiBugCheckData') or symbols.get('KeBugCheckData')
        if bug_data:
            where = translate(directory, kernel_base+bug_data['rva'])
            if where is not None:
                row['bugcheck_data'] = [hex(x) for x in struct.unpack_from('<5I', data, where)]
    findings.append(row)
result = {'observed_utc': datetime.now(timezone.utc).isoformat(), 'pid': proof['pid'], 'read_only': True,
          'stop': arguments.stop, 'fault_address': hex(fault), 'page_table_findings': findings}
(RUN / f'{revision}-{arguments.stop[2:]}-page-tables.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
print(json.dumps(result))
