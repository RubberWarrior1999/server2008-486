"""Admit only Intel P6+ to Vista's native microcode module's existing CPU route."""
from stage2lib import *

def build():
    source=json.loads((REPORTS/'native-profile-audit.json').read_text())['native_sources']['mcupdate']
    original=Path(source['path']).read_bytes();assert sha(original)==source['sha256']=='582c8264dba6a2324b2d47bbf726adae52a3a45ae0bb2371b72209bb52331f23'
    overlay=Overlay(ensure_slots(original,1));site=0x4066
    assert overlay.pe.get_data(site,5)==bytes.fromhex('9d5b5e5fc3')
    code=Code(overlay.rva);code.label('family_guard')
    # Native detector already checked CPUID and Intel vendor. A zero signature
    # selects its existing unsupported-CPU path at 0x4353 -> 0x447c, before MSRs.
    code.emit('51 89c1 c1e908 83e10f 83f906 59');code.branch('0f83','native')
    code.emit('31c0');code.label('native');code.emit('9d5b5e5fc3')
    overlay.edit(site,bytes.fromhex('9d5b5e5fc3'),b'\xe9'+struct.pack('<i',overlay.rva-site-5),'microcode_CPU_detector_return')
    candidate,gaps=normalize(overlay.finish(code.finish(),name=b'.vcpufam'))
    return candidate,{'source_sha256':sha(original),'sha256':sha(candidate),'bytes':len(candidate),
        'hook_rva':hex(site),'original_bytes':'9d5b5e5fc3','guard_rva':hex(overlay.rva),
        'detector_entry_rva':'0x4008','native_caller_rva':'0x434c','native_unsupported_branch_rva':'0x447c',
        'fault_WRMSR_rva':'0x4084','fault_MSR':'0x8b','rule':'base family <6: existing unsupported CPU path; base family >=6: original signature',
        'native_CPUID_preserved':True,'MSR_instructions_unmodified':True,'stale_certificate_gaps_removed':gaps,
        'source':'reports/native-p24t-0x78-analysis.json','runtime_validated':False}

if __name__=='__main__':
    raw,metadata=build();path=ROOT/'native/mcupdate_GenuineIntel.dll';assert not path.exists();path.write_bytes(raw)
    metadata['path']=str(path);report('native-microcode-guard.json',metadata);print(json.dumps(metadata))
