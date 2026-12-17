"""Read-only loaded-image identities and CI state in the repaired diagnostic copy."""
import sys,json,struct
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,sha256,utc_now
from kernel_progress import snapshot
import kernel_progress
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

RUN=PLAN/'ejecuciones/20261129-r12-signature-probe'
SOURCE=PLAN/'ejecuciones/20261128-I486-advanced-first/winload.signature-r12.exe'
def replay_options(ram,base):
    # Entirely offline replay on a copy; no guest code is called in the running VM.
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(0,len(ram));u.mem_write(0,ram)
    stack,data,stop=0x30000000,0x31000000,0x32000000
    for p in [stack,data,stop]:u.mem_map(p,4096)
    u.mem_write(data,b'\xcc\xcc');u.mem_write(stack+0x800,struct.pack('<3I',stop,data,data+1))
    u.reg_write(UC_X86_REG_ESP,stack+0x800);u.reg_write(UC_X86_REG_EAX,base+0x7fc20)
    requests=[];pending={}
    def trace(m,addr,size,unused):
        if addr==base+0x1eb07:
            sp=m.reg_read(UC_X86_REG_ESP);ret,options,kind,out=struct.unpack('<4I',m.mem_read(sp,16))
            row={'type':hex(kind),'options_pointer':hex(options),'output_pointer':hex(out)}
            requests.append(row);pending[ret]=(row,out)
        if addr in pending:
            row,out=pending.pop(addr);row.update({'status':hex(m.reg_read(UC_X86_REG_EAX)),
                'boolean_byte':bytes(m.mem_read(out,1)).hex()})
    u.hook_add(UC_HOOK_CODE,trace)
    try:
        u.emu_start(base+0x215e8,stop,count=100000)
        assert u.reg_read(UC_X86_REG_EIP)==stop
        result={'completed':True,'native_outputs':list(u.mem_read(data,2)),'requests':requests}
    except Exception as e:result={'completed':False,'error':str(e),'eip':hex(u.reg_read(UC_X86_REG_EIP)),'requests':requests}
    return result
def main():
    kernel_progress.RUN=RUN
    ram,proof=snapshot('r12')
    metadata=json.loads((RUN/'r12-loaded-images.json').read_text())
    # A loader may have been freed since the preceding scan.
    images=[r for r in metadata['guest_ram_candidates'][0]['physical_pe_headers']
        if ram[int(r['physical'],16):int(r['physical'],16)+2]==b'MZ']
    report={'observed_utc':utc_now(),'pid':proof['pid'],'read_only':True,'diagnostic_repaired_copy':True,
        'clean_install_validated':False,'images':images}
    winload=next((r for r in images if r['pdb_names']==['winload_prod.pdb']),None)
    if winload:
        base=int(winload['physical'],16);expected=pefile.PE(data=SOURCE.read_bytes())
        loaded=pefile.PE(data=ram[base:base+expected.OPTIONAL_HEADER.SizeOfImage],fast_load=True)
        assert loaded.OPTIONAL_HEADER.CheckSum==expected.OPTIONAL_HEADER.CheckSum
        assert ram[base+0x21d42:base+0x21d46]==bytes.fromhex('33c9eb21')
        report['winload']={'identity_and_patch_checked':True,'physical':hex(base),
            'checksum':hex(loaded.OPTIONAL_HEADER.CheckSum),'patched_bytes':'33c9eb21',
            'LoadIntegrityCheckPolicy':struct.unpack_from('<I',ram,base+0x7b69c)[0],
            'BlImgCodeIntegrityInitialized':struct.unpack_from('<I',ram,base+0x7ba68)[0],
            'BlImgCodeIntegrityInitializationAttempts':struct.unpack_from('<I',ram,base+0x7ba6c)[0],
            'application_entry_hex':ram[base+0x7fc20:base+0x7fc40].hex()}
        report['native_boot_options_offline_replay']=replay_options(ram,base)
        saved=RUN/'native-policy-replay-verified.json'
        if report['native_boot_options_offline_replay'].get('completed') and not saved.exists():
            saved.write_text(json.dumps({'observed_utc':report['observed_utc'],
                'winload':report['winload'],'replay':report['native_boot_options_offline_replay'],
                'read_only':True,'guest_code_invoked':False},indent=2),encoding='utf-8')
    kernel=next((r for r in images if r['pdb_names']==['ntkrnlmp.pdb']),None)
    hal=next((r for r in images if r['pdb_names']==['halacpi.pdb']),None)
    if hal:
        base=int(hal['physical'],16)
        report['hal']={'physical':hex(base),'pit0_reload':struct.unpack_from('<I',ram,base+0x130d0)[0],
            'paired_clock_state_dwords':list(struct.unpack_from('<16I',ram,base+0x3a000))}
    if kernel:
        base=int(kernel['physical'],16);report['kernel_header_present']=True
        symbols=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']['kernel']['symbols']
        values={}
        bug=symbols.get('KiBugCheckData') or symbols.get('KeBugCheckData')
        if bug:values['bugcheck_data']=list(struct.unpack_from('<5I',ram,base+bug['rva']))
        for name in ['MmAvailablePages','MmNumberOfPhysicalPages','MmTotalCommittedPages','MmTotalCommitLimit']:
            if name in symbols:values[name]=struct.unpack_from('<I',ram,base+symbols[name]['rva'])[0]
        direct=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/direct-cx8-r6.json').read_text())
        values['cached_software_cx8_mode']=ram[base+direct['labels']['mode']]
        report['kernel']=values
    (RUN/'runtime-state.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    with (RUN/'runtime-state-history.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(report)+'\n')
    print(json.dumps(report),flush=True)

if __name__=='__main__':main()
