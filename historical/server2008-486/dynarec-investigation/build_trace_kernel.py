"""Diagnostic-only LSASS AV logging; preserve native instruction semantics.

On a requested AV termination, hold the diagnostic UP VM before destroying the
address space. This binary is never an installation payload or a release kernel.
"""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from build_support import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from common import Code

HERE=Path(os.environ.get('S08_TRACE_DIR',Path(__file__).resolve().parent)).resolve()
HERE.mkdir(exist_ok=True)
spec=importlib.util.spec_from_file_location('s08_overlay',VISTA/'pe_overlay.py')
overlay=importlib.util.module_from_spec(spec);spec.loader.exec_module(overlay)
spec=importlib.util.spec_from_file_location('s08_stage_helpers',VISTA/'stage2lib.py')
stage=importlib.util.module_from_spec(spec);spec.loader.exec_module(stage)

def main():
    source=ROOT/'inputs/install-2/Windows/System32/ntoskrnl.exe'
    raw=source.read_bytes();assert hashlib.sha256(raw).hexdigest()=='45c9cb0604b9da7ba15e8824ff4b446064ab40ffa8412679a49ec16eaf36f7fc'
    symbols=json.loads((VISTA/'reports/symbols-ntoskrnl.exe.json').read_text())
    assert symbols['source_sha256']==hashlib.sha256(raw).hexdigest()
    types=json.loads((VISTA/'vista-process-types.json').read_text())['types']
    wait=json.loads((VISTA/'vista-wait-types.json').read_text())['types']
    process_offset=wait['_KTHREAD']['members']['Process']
    image_offset=types['_EPROCESS']['members']['ImageFileName']
    pid_offset=types['_EPROCESS']['members']['UniqueProcessId']
    tid_offset=wait['_ETHREAD']['members']['Cid']+4
    teb_offset=symbols['types']['_KTHREAD']['members']['Teb']['offset']
    trap_offset=wait['_KTHREAD']['members']['TrapFrame']
    assert types['_EPROCESS']['members']['Pcb']==0
    o=overlay.Overlay(stage.ensure_slots(raw,1))
    state=o.rva+0x1000;c=Code(o.rva);hooks=[]
    def d(value):return struct.pack('<I',value).hex()
    for event,name in [(1,'KiDispatchException'),(2,'NtTerminateProcess'),(3,'NtTerminateThread')]:
        site=symbols['symbols'][name]['rva'];rows=[];length=0
        for ins in Cs(CS_ARCH_X86,CS_MODE_32).disasm(o.pe.get_data(site,32),site):
            rows.append(ins);length+=ins.size
            if length>=5:break
        assert length==5,(name,length)
        prefix=name+'_';start=c.rva+len(c.data)
        c.label(prefix+'entry');c.emit('9c60fa8d6c2424') # flags, registers, CLI, EBP=original ESP
        if event==1:
            c.emit('8b7504813e000000c0');c.branch('0f82',prefix+'done')
            c.emit('807d1001');c.branch('0f85',prefix+'done')
        else:
            c.emit('817d08000000c0');c.branch('0f82',prefix+'done')
        c.emit('64a1240100008b90'+d(process_offset))
        c.emit('81ba'+d(image_offset)+d(int.from_bytes(b'lsas','little')));c.branch('0f85',prefix+'done')
        c.emit('80ba'+d(image_offset+4)+'73');c.branch('0f85',prefix+'done')
        c.address(state);c.emit('89c78b4f048d410189470489ca83e23fc1e2088d5c1720c7030000000057')
        # EBX=record, [ESP]=state pointer. EBP remains original hook-entry ESP.
        c.emit('c74304'+d(event)+'8b45108943088b450089430c')
        c.emit('64a1240100008943108b90'+d(process_offset)+'895314')
        c.emit('8b8a'+d(pid_offset)+'894b188b88'+d(tid_offset)+'894b1c')
        c.emit('8b88'+d(teb_offset)+'898be8000000')
        c.emit('8db2'+d(image_offset)+'8d7b20b904000000fcf3a5')
        if event==1:
            c.emit('8b75048d7b30b907000000fcf3a58b750c8d7b4cb923000000fcf3a5')
        else:
            c.emit('8b45088943308b45048943348b450089433c')
            c.emit('64a1240100008bb0'+d(trap_offset)+'81fe00000080');c.branch('0f82',prefix+'no_trap')
            c.emit('8d7b4cb923000000fcf3a5')
            c.label(prefix+'no_trap')
        c.emit('8b45fc8983f00000000f20d08983e00000000f20d88983f400000089abf8000000')
        c.address(symbols['symbols']['KeTickCount']['rva']);c.emit('8b008983ec000000')
        c.emit('5f8b47048903') # restore state pointer, commit sequence last
        if event!=1:
            c.emit('c74708'+d(event))
            c.label(prefix+'hold');c.emit('837f0800');c.branch('0f85',prefix+'hold')
        c.label(prefix+'done');c.emit('619d')
        o.replay(c,rows);c.branch('e9',site+length)
        o.edit(site,o.pe.get_data(site,length),b'\xe9'+struct.pack('<i',start-site-5),name+'_diagnostic')
        o.removed_relocations.update(r for r in o.old_relocs if site<=r<site+length)
        hooks.append({'event':event,'name':name,'rva':site,'trampoline':start,'length':length,'before':o.pe.get_data(site,length).hex()})
    payload=bytearray(c.finish());assert len(payload)<0x1000
    payload.extend(bytes(0x1000-len(payload)))
    payload.extend(struct.pack('<8I',0x58383053,0,0,256,64,0,0,0)+bytes(64*256))
    result=o.finish(bytes(payload),name=b'.s08exc',writable=True)
    result,gaps=stage.normalize(result)
    path=write_once(HERE/'ntoskrnl-lsass-trace.exe',result)
    meta={'status':'built','source_sha256':hashlib.sha256(raw).hexdigest(),'path':str(path),
          'sha256':digest(path),'code_rva':o.rva,'state_rva':state,'record_bytes':256,'capacity':64,
          'hooks':hooks,'labels':c.labels,'removed_raw_gaps':gaps,'diagnostic_only':True,
          'original_CPU_paths_preserved':True,'hold_before_error_termination_only':True,
          'source_OS_or_release_ISO_modified':False,'UP_non_PAE_only':True,
          'offsets':{'process':process_offset,'image':image_offset,'pid':pid_offset,'tid':tid_offset,'teb':teb_offset,'trap_frame':trap_offset}}
    (HERE/'trace-kernel.json').write_text(json.dumps(meta,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:meta[k] for k in ('status','path','sha256','state_rva')}),flush=True)

if __name__=='__main__':main()
