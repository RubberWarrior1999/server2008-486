"""Integrate the tested packed BOOTMGR envelope checksum in every selected copy."""
import json
import build_media_r8 as builder
from common import WORKSPACE,utc_now
from bootmgr_envelope11 import envelope
from build_bootmgr5 import unpack

builder.REVISION='r11';builder.PARENT='r10'
builder.WORK=builder.RUN/'media-r11'
builder.OUTPUT=WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r11.iso'
builder.FIX_REPORT='bootmgr-r11-components.json'
builder.FIX_STATUS='bootmgr_r11_envelope_tested'
builder.SCOPE='r10 runtime unchanged; finalize the packed BOOTMGR resource-envelope checksum required by Vista bfsvc. Replace root BOOTMGR, both boot WIM images, installed PCAT and WinSxS copies. Preserve all other payloads, compact boot WIM and boot index 2.'

def main():
    tests=json.loads((builder.RUN/'bootmgr-envelope-r11-tests.json').read_text())
    assert tests['status']=='bfsvc_envelope_checksum_tests_pass'
    source=builder.Path(tests['source']);destination=builder.Path(tests['destination'])
    assert builder.previous.digest(source)==tests['source_sha256']
    assert builder.previous.digest(destination)==tests['sha256']
    before=source.read_bytes();after=destination.read_bytes()
    assert len(before)==len(after) and unpack(before)[0]==unpack(after)[0]
    info=envelope(after);assert info['stored']==info['computed']
    changed=[i for i,(a,b) in enumerate(zip(before,after)) if a!=b]
    assert changed==tests['change']['changed_offsets']
    assert all(info['checksum_offset']<=i<info['checksum_offset']+4 for i in changed)
    assert len(tests['cases'])==10
    assert all(c['accepted']==(c['name'] in ['retained_original','r11_fixed_envelope']) for c in tests['cases'])
    report={'generated_utc':utc_now(),'status':builder.FIX_STATUS,
        'replacements':[{'component':'bootmgr','source':str(source),
            'source_sha256':tests['source_sha256'],'destination':str(destination),
            'sha256':tests['sha256'],'bytes':len(after),'change':tests['change']}],
        'validator_tests':'bootmgr-envelope-r11-tests.json','test_cases':len(tests['cases']),
        'runtime_setup_servicing_validated':False,'clean_install_validated':False}
    (builder.RUN/builder.FIX_REPORT).write_text(json.dumps(report,indent=2),encoding='utf-8')
    builder.main()

if __name__=='__main__':main()
