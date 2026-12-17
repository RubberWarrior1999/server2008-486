"""Integrate tested mode-2 boundary retries into HAL/Winload/BOOTMGR."""
import json,struct
from pathlib import Path
from fix_pit_reload8 import RUN,REPORTS,utc_now,sha256,Overlay,ensure_header_slots,Code
from fix_pit_reload8 import native_file_checksum,bootmgr_checksum,unpack,repack
import fix_pit_reload8 as pe_tests
from test_pit_boundary10 import BiasPit
import pit_boundary10 as candidate
import pefile

def main():
    suite=json.loads((RUN/'pit-boundary-r10-tests.json').read_text())
    assert suite['status']=='isolated_mode2_boundary_retry_pass'
    parent=json.loads((RUN/'pit-r9-components.json').read_text())
    metadata=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components']
    names={'hal':'hal486.pit-r10.dll','winload':'winload.pit-r10.exe','bootmgr':'BOOTMGR.pit-r10'}
    rows=[]
    for before in parent['replacements']:
        name=before['component'];source=Path(before['destination']);raw=source.read_bytes()
        assert sha256(raw)==before['sha256'];app=unpack(raw)[0] if name=='bootmgr' else raw
        labels={k:int(v,16) for k,v in metadata[name]['dual_labels'].items()}
        o=Overlay(ensure_header_slots(app,1));start=labels['read_pair']
        sites=candidate.find_sites(o.pe.get_data(start,labels['clock_invalid']+2-start),start,labels)
        c=Code(o.rva);candidate.emit(c,labels,sites)
        hooks=[]
        for label,site,reg,maximum in sites:
            old=candidate.check_bytes(reg,maximum,site,labels['clock_invalid'])
            replacement=b'\xe9'+struct.pack('<i',c.labels[label+'_boundary_retry']-site-5)+b'\x90'*15
            o.edit(site,old,replacement,'mode2_boundary_bounded_retry_'+label)
            hooks.append({'name':label,'site':hex(site),'before':old.hex(),'after':replacement.hex()})
        fixed=o.finish(c.finish(),name=b'.pit10',writable=False);pe=pefile.PE(data=fixed)
        assert native_file_checksum(fixed)[0]==native_file_checksum(fixed)[1]==pe.generate_checksum()
        assert bootmgr_checksum(fixed)==pe.OPTIONAL_HEADER.CheckSum
        tests=[]
        for scenario in ['biased_mode2','pit2_first_peak','pit0_first_boundary']:
            class ForcedPit(BiasPit):
                def __init__(self,*args,**kwargs):
                    super().__init__(*args,**kwargs)
                    if scenario=='pit2_first_peak':self.schedule=[65521,731]
                    if scenario=='pit0_first_boundary':self.origin0=731+self.pattern[0]
            original=pe_tests.PhasePit;pe_tests.PhasePit=ForcedPit
            try:cases=pe_tests.actual_pe_tests(fixed,metadata[name])
            finally:pe_tests.PhasePit=original
            tests.extend([{**r,'scenario':scenario} for r in cases])
        embedded_sha=sha256(fixed)
        if name=='bootmgr':
            (RUN/'bootmgr-app.pit-r10.exe').write_bytes(fixed)
            fixed,compression=repack(raw,fixed)
            assert unpack(fixed)[0]==(RUN/'bootmgr-app.pit-r10.exe').read_bytes()
        destination=RUN/names[name];destination.write_bytes(fixed)
        row={'component':name,'source':str(source),'source_sha256':sha256(raw),'destination':str(destination),
            'sha256':sha256(fixed),'embedded_sha256':embedded_sha,'bytes':len(fixed),'hooks':hooks,
            'new_labels':{k:hex(v) for k,v in c.labels.items()},'actual_pe_tests':tests,
            'checksums':'ImageHlp, pefile and real BOOTMGR agree','runtime_boot_validated':False}
        rows.append(row);print(json.dumps({'component':name,'sha256':row['sha256'],'actual_pe_calls':90}),flush=True)
    report={'generated_utc':utc_now(),'status':'pit_r10_components_tested','replacements':rows,
        'actual_pe_calls':270,'isolated_tests':'pit-boundary-r10-tests.json','kernel_and_ntdll_unchanged':True,
        'scope':'Bounded re-read of PIT2 and HAL-owned PIT0 mode-2 zero or reload+1 samples. Preserve all prior phase/period checks, mode-3 guard, watchdog and budgets.',
        'runtime_boot_validated':False}
    (RUN/'pit-r10-components.json').write_text(json.dumps(report,indent=2),encoding='utf-8')

if __name__=='__main__':main()
