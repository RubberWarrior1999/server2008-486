"""Direct Vista kernel CAS64, W2K-style UP critical section and CPU dispatch.

Keep native CX8 for family >=5 with CPUID.CX8. Resident RAM software calls
avoid #UD. The existing handler remains for user mode and rejected slow cases.
"""
from pathlib import Path
import json
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN, REPORTS, sha256, utc_now
from pe_stage4 import Overlay
from build_stage5 import ensure_header_slots
from vista_cx8_bridge import Code
import cx8_primitive_v2 as primitive
from normalize_pe import native_file_checksum
import pefile

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'


def build():
    source=RUN/'nt486krn.kernel-alignment-r5.exe'
    raw=source.read_bytes()
    assert sha256(raw)=='a7d4dc63eacf921ed28351fcec4725e01c66dc48b304674214116cbc55fd9119'
    overlay=Overlay(ensure_header_slots(raw,1))
    meta=json.loads((REPORTS/'etapa7-puente-ud.json').read_text())
    symbols=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']['kernel']['symbols']
    overlay.targets.update(v['rva'] for v in symbols.values())
    c=Code(overlay.rva)
    c.label('dispatch')
    c.emit('9c fa 60') # Original EFLAGS and all GPRs; no scheduling during admission.
    c.address('mode');c.emit('89c6 803e00');c.branch('0f85','known_mode')
    c.emit('9c58 89c1 3500002000 509d')
    c.label('id_readback');c.emit('9c58 31c8 519d a900002000');c.branch('0f84','use_software')
    c.emit('31c0 0fa2 83f801');c.branch('0f82','use_software')
    c.emit('b801000000 0fa2 89c1 c1e908 83e10f 83f905');c.branch('0f82','use_software')
    c.emit('f7c200010000');c.branch('0f84','use_software')
    c.emit('c60601');c.branch('e9','known_mode')
    c.label('use_software');c.emit('c60602')
    c.label('known_mode');c.emit('803e01');c.branch('0f84','native')
    c.address(symbols['KeNumberProcessors']['rva']);c.emit('803801');c.branch('0f85','native')
    c.emit('f7c703000000');c.branch('0f85','native')
    c.emit('81ff00000080');c.branch('0f82','native')
    c.emit('89f8 25ff0f0000 3df80f0000');c.branch('0f87','native')
    c.emit('89f8 c1e814 25fc0f0000 05000030c0 8b00 a901000000');c.branch('0f84','native')
    c.emit('a980000000');c.branch('0f85','native')
    c.emit('89f8 c1e80a 25fcff3f00 05000000c0 8b00 a918000000');c.branch('0f85','native')
    c.emit('83e003 83f803');c.branch('0f85','native')
    c.label('software');c.emit('61') # IF remains zero until the complete pair commits.
    c.branch('e8','atomic')
    c.emit('50 9c58 83e040 83642404bf 09442404 58 9d c3')
    c.label('native');c.emit('61 9d')
    c.label('native_cx8');c.emit('f00fc70f c3')
    c.label('atomic');atomic,atomic_labels=primitive.build();c.data.extend(atomic)
    c.label('mode');c.emit('00')
    changes=[]
    forms={bytes.fromhex('f00fc70e'):'esi',bytes.fromhex('f00fc70f'):'edi',bytes.fromhex('f00fc74d00'):'ebp'}
    for key,row in sorted(meta['kernel_sites'].items(),key=lambda x:int(x[0],16)):
        site=int(key,16);instruction=bytes.fromhex(row['bytes'])
        assert instruction in forms and not 0x486cb<=site<0x488e7
        assert overlay.pe.get_data(site,len(instruction))==instruction
        for item in overlay.decoder.disasm(overlay.pe.get_data(site,32),site):
            overlay.instructions[item.address]=item
        def body(code,ins):
            code.emit('57')
            code.emit({'esi':'89f7','edi':'89ff','ebp':'89ef'}[forms[instruction]])
            code.branch('e8','dispatch')
            code.emit('5f')
        try:change=overlay.detour(c,site,body,'direct_kernel_cx8')
        except ValueError as err:
            # Do not retain a partial trampoline if conservative edge checks fail.
            if str(err) not in ['Incoming edge inside hook','Internal transfer in stolen block']:
                raise
            change=overlay.short_detour(c,site,body,'direct_kernel_cx8')
        change['operand']=forms[instruction]
        changes.append(change)
    payload=c.finish()
    fixed=overlay.finish(payload,name=b'.cx8dir',writable=True)
    assert native_file_checksum(fixed)[0]==native_file_checksum(fixed)[1]
    pe=pefile.PE(data=fixed)
    assert pe.get_data(0x486cb,0x21c)==overlay.pe.get_data(0x486cb,0x21c)
    destination=RUN/'nt486krn.direct-cx8-r6.exe'
    destination.write_bytes(fixed)
    report={'generated_utc':utc_now(),'status':'candidate_awaiting_isolated_tests',
        'source':str(source),'source_sha256':sha256(raw),'destination':str(destination),
        'sha256':sha256(fixed),'bytes':len(fixed),'code_rva':overlay.rva,'labels':c.labels,
        'atomic_labels':{k:c.labels['atomic']+v for k,v in atomic_labels.items()},
        'changes':changes,'edits':overlay.edits,'cpu_policy':'Native iff CPUID exists, family >=5, and EDX.CX8; cache once per image load',
        'software_contract':'UP CPL0; aligned 4-byte operand wholly within a present writable cached non-PAE ordinary RAM page; IF=0 throughout admission and both stores',
        'native_cx8_retained':True,'user_mode_and_rejected_memory_use_existing_ud_backend':True,
        'copied_interrupt_template_unchanged':True,'runtime_boot_validated':False}
    (RUN/'direct-cx8-r6.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({k:report[k] for k in ['status','destination','sha256']}))
    print('Direct kernel sites:',len(changes))
    return fixed,report


if __name__=='__main__':build()
