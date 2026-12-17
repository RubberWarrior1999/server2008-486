"""Retained Vista BMCI/LZNT1 bootmgr overlay, with separate PE/packed outputs.

Preserves the original 16-bit/A20 prefix; does not alter any image or medium.
"""
import ctypes as C,struct
from common import *
from pe_stage4 import Overlay
from vista_cx8_bridge import Code
import build_stage4 as stage4
import build_stage5 as stage5
import pit_hal_backend5 as clock
import cycle_scale5 as scale
import pefile

SOURCE=PLAN/'fuentes-etapa5/BOOTMGR.retained'
SOURCE_SHA='2ade4419f61ebcfe6e5ebc74516fab76ffdeed1419d36f9c0744414aa32bf412'
APP=PLAN/'fuentes-etapa5/bootmgr-embedded.retained.exe'
APP_SHA='b9bc1cf550aaa2b120be678837e47f06876bb3e922c894ca56d293d9e2cfe347'


def unpack(raw):
    header=raw.index(b'BMCI');magic,compressed,expanded,offset=struct.unpack_from('<4I',raw,header)
    start=header+offset;assert 0<expanded<4*1024*1024 and start+compressed<=len(raw)
    src=C.create_string_buffer(raw[start:start+compressed]);out=C.create_string_buffer(expanded);size=C.c_ulong()
    dll=C.WinDLL('ntdll');fn=dll.RtlDecompressBuffer
    fn.argtypes=[C.c_ushort,C.c_void_p,C.c_ulong,C.c_void_p,C.c_ulong,C.POINTER(C.c_ulong)];fn.restype=C.c_long
    status=fn(2,out,expanded,src,compressed,C.byref(size));assert status==0 and size.value==expanded
    return out.raw[:size.value],{'header':header,'compressed_bytes':compressed,'expanded_bytes':expanded,'start':start}


def repack(template,app):
    _,meta=unpack(template);dll=C.WinDLL('ntdll');ws,fragment=C.c_ulong(),C.c_ulong()
    get=dll.RtlGetCompressionWorkSpaceSize;get.argtypes=[C.c_ushort,C.POINTER(C.c_ulong),C.POINTER(C.c_ulong)];get.restype=C.c_long
    assert get(0x102,C.byref(ws),C.byref(fragment))==0
    workspace=C.create_string_buffer(ws.value);src=C.create_string_buffer(app);out=C.create_string_buffer(len(app)*2);size=C.c_ulong()
    fn=dll.RtlCompressBuffer;fn.argtypes=[C.c_ushort,C.c_void_p,C.c_ulong,C.c_void_p,C.c_ulong,C.c_ulong,C.POINTER(C.c_ulong),C.c_void_p];fn.restype=C.c_long
    assert fn(0x102,src,len(app),out,len(out),4096,C.byref(size),workspace)==0
    prefix=bytearray(template[:meta['start']]);struct.pack_into('<II',prefix,meta['header']+4,size.value,len(app))
    result=bytes(prefix)+out.raw[:size.value]+b'\0'
    recovered,newmeta=unpack(result);assert recovered==app
    allowed=set(range(meta['header']+4,meta['header']+12))
    assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(template[:meta['start']],prefix)))
    return result,newmeta


def build_app(raw):
    source=raw;raw=stage5.ensure_header_slots(raw,2);o=Overlay(raw);c=Code(o.rva);state=o.rva+0x10000
    clock.emit(c,state);c.label('virtual_cycles');c.emit('9c516a00');c.branch('e8','qpc')
    c.branch('e8','scale_cycles');c.emit('599dc20400');scale.emit(c)
    sites=[]
    def cycles(code,_):code.emit('9c516a00');code.branch('e8','virtual_cycles');code.emit('599d')
    for ins in list(o.instructions.values()):
        kind=ins.mnemonic
        if kind not in ['rdtsc','cpuid'] and 'cr4' not in ins.op_str:continue
        if kind=='mov' and ins.op_str.endswith(', cr4'):
            reg=ins.bytes[-1]&7;o.edit(ins.address,bytes(ins.bytes),b'\x6a\x00'+bytes([0x58+reg]),'no_cr4_read_zero')
            sites.append({'site':hex(ins.address),'label':'no_cr4_read_zero','length':3});continue
        if kind=='mov':
            reg=ins.bytes[-1]&7
            def body(code,_,reg=reg):
                label='cr4_zero_'+str(len(code.data));code.emit('9c85');code.data.append(0xc0|(reg<<3)|reg)
                code.branch('0f84',label);code.emit('0f0b');code.label(label);code.emit('9d')
            label='no_cr4_write_guard'
        else:body=cycles if kind=='rdtsc' else stage4.cpuid_body;label=kind
        failures=[]
        for method in [o.detour,o.short_detour,o.backward_detour]:
            saved=(bytes(c.data),dict(c.labels),list(c.fixups),list(o.edits),list(o.relocations),set(o.removed_relocations))
            try:sites.append(method(c,ins.address,body,label));break
            except ValueError as error:
                data,labels,fixups,edits,relocations,removed=saved
                c.data=bytearray(data);c.labels=labels;c.fixups=fixups;o.edits=edits;o.relocations=relocations;o.removed_relocations=removed
                failures.append(str(error))
        else:raise ValueError((hex(ins.address),failures))
    code=c.finish();assert len(code)<0x10000
    result=stage5.append_state(o.finish(code,name=b'.v486c',writable=False),state)
    return result,{'source_sha256':sha256(source),'candidate_sha256':sha256(result),'bytes':len(result),
        'code_rva':hex(o.rva),'state_rva':hex(state),'labels':{k:hex(v) for k,v in c.labels.items()},
        'sites':sites,'edits':o.edits,'rewritten_cycle_sites':[s['site'] for s in sites if s['label']=='rdtsc'],
        'required_image_base':'0x400000','original_relocation_directory_present':False,
        'new_clock_sections_wx_separated':True,'all_early_paths_validated':False}


def main():
    raw=SOURCE.read_bytes();app=APP.read_bytes()
    if sha256(raw)!=SOURCE_SHA or sha256(app)!=APP_SHA:raise ValueError('Retained bootmgr identity mismatch')
    recovered,_=unpack(raw);assert recovered==app
    result,report=build_app(app);target=stage5.DEST/'bootmgr-app.486-stage5.experimental.exe';target.write_bytes(result)
    report['path']=str(target)
    packed,compression=repack(raw,result);packed_path=stage5.DEST/'BOOTMGR.486-stage5.experimental';packed_path.write_bytes(packed)
    report['packed_bootmgr']={'path':str(packed_path),'sha256':sha256(packed),'bytes':len(packed),'compression':compression,
        'original_16bit_prefix_preserved_except_lengths':True,'native_bootstrap_decompression_validated':False}
    metadata=json.loads((REPORTS/'etapa5-candidatos.json').read_text());metadata['components']['bootmgr']=report
    write_json('etapa5-candidatos.json',metadata)
    print(json.dumps({'bootmgr_app_bytes':len(result),'packed_bytes':len(packed),'sites':len(report['sites']),'roundtrip':'pass'}))


if __name__=='__main__':main()
