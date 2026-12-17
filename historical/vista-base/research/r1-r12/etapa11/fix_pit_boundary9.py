"""Apply a bounded mode-3 zero retry to all three real early-clock consumers."""
import json,struct
from pathlib import Path
from fix_pit_reload8 import RUN,REPORTS,utc_now,sha256,Overlay,ensure_header_slots,Code
from fix_pit_reload8 import native_file_checksum,bootmgr_checksum,unpack,repack
import fix_pit_reload8 as pe_tests
from test_pit_boundary9 import BoundaryPit
import pit_reload8 as candidate
import pefile

def main():
    suite=json.loads((RUN/'pit-boundary-r9-tests.json').read_text())
    assert suite['status']=='isolated_zero_boundary_retry_pass'
    assert suite['zero_retry_termination']['constant_zero_rejected']
    parent=json.loads((RUN/'pit-r8-components.json').read_text())
    metadata=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components']
    targets={'hal':'hal486.pit-r9.dll','winload':'winload.pit-r9.exe','bootmgr':'BOOTMGR.pit-r9'}
    rows=[]
    for before in parent['replacements']:
        name=before['component'];source=Path(before['destination']);raw=source.read_bytes()
        assert sha256(raw)==before['sha256']
        app=unpack(raw)[0] if name=='bootmgr' else raw
        labels={k:int(v,16) for k,v in metadata[name]['dual_labels'].items()}
        o=Overlay(ensure_header_slots(app,1));c=Code(o.rva);candidate.zero_boundary_guard(c,labels)
        site=labels['pair_mode3'];old=o.pe.get_data(site,10)
        assert old==bytes.fromhex('837e38000f85')+struct.pack('<i',labels['clock_invalid']-site-10)
        o.edit(site,old,b'\xe9'+struct.pack('<i',c.rva-site-5)+b'\x90'*5,'mode3_zero_bounded_retry')
        fixed=o.finish(c.finish(),name=b'.pit9',writable=False)
        pe=pefile.PE(data=fixed)
        assert native_file_checksum(fixed)[0]==native_file_checksum(fixed)[1]==pe.generate_checksum()
        assert bootmgr_checksum(fixed)==pe.OPTIONAL_HEADER.CheckSum
        tests=[]
        for phase in [0,32768]:
            class ForcedBoundaryPit(BoundaryPit):
                def __init__(self,*args,**kwargs):
                    super().__init__(*args,**kwargs)
                    if self.mode==3:self.origin0=731-phase
            original=pe_tests.PhasePit;pe_tests.PhasePit=ForcedBoundaryPit
            try:cases=pe_tests.actual_pe_tests(fixed,metadata[name])
            finally:pe_tests.PhasePit=original
            tests.extend([{**r,'forced_first_phase':phase} for r in cases])
        embedded_sha=sha256(fixed)
        if name=='bootmgr':
            (RUN/'bootmgr-app.pit-r9.exe').write_bytes(fixed)
            fixed,compression=repack(raw,fixed)
            assert unpack(fixed)[0]==(RUN/'bootmgr-app.pit-r9.exe').read_bytes()
        destination=RUN/targets[name];destination.write_bytes(fixed)
        row={'component':name,'source':str(source),'source_sha256':sha256(raw),'destination':str(destination),
            'sha256':sha256(fixed),'embedded_sha256':embedded_sha,'bytes':len(fixed),
            'hook_rva':hex(site),'new_labels':{k:hex(v) for k,v in c.labels.items()},'actual_pe_tests':tests,
            'checksums':'ImageHlp, pefile and actual BOOTMGR routine agree','runtime_boot_validated':False}
        rows.append(row);print(json.dumps({'component':name,'sha256':row['sha256'],'actual_pe_calls':60}),flush=True)
    report={'generated_utc':utc_now(),'status':'pit_r9_components_tested','replacements':rows,
        'isolated_tests':'pit-boundary-r9-tests.json','actual_pe_calls':180,
        'scope':'Bounded retry only when BIOS mode 3 raw count is zero. Keep r8 period and CRT changes, budgets, HAL watchdog and all kernel/NTDLL bytes.',
        'runtime_boot_validated':False}
    (RUN/'pit-r9-components.json').write_text(json.dumps(report,indent=2),encoding='utf-8')

if __name__=='__main__':main()
