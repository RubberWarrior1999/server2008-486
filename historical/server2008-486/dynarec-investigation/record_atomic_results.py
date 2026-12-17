"""Summarize actual diskless probe observations, preserving executable identities."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent
def main():
    rows=[]
    for bits,engines in [(32,['interpreter','legacy','new','fixed','legacy-fixed','new-fixed-umc']),(16,['interpreter','new','fixed','legacy-fixed','new-fixed-umc'])]:
        folder=HERE/'atomic-regression/v2'
        if bits==16:folder=folder/'a16'
        build=json.loads((folder/'probe-build.json').read_text());pinned_file(build['image'],build['sha256'])
        for name in engines:
            trial=folder/name;proof=json.loads((trial/'process.json').read_text());result=json.loads((trial/'result.json').read_text())
            assert result['pid']==proof['pid'] and result['status'] in ('pass','fail') and proof['no_hard_disks']
            row={'engine':name,'address_bits':bits,'status':result['status'],'executable_sha256':proof['executable_sha256'],
                 'probe_sha256':build['sha256'],'observation':result['observations'][0],'result':str(trial/'result.json')}
            expected='fail' if name in ('new','legacy') else 'pass';assert row['status']==expected
            rows.append(row)
    result={'status':'fixed_candidate_passes_reproduced_regression','cases':len(rows),
            'guest':'Diskless protected-mode x86 assembly; 2000 calls warm the same CAS block, then its operand changes to a pre-unmapped page without flushing code',
            'scope':'Page-fault restart of CMPXCHG8B with 16/32-bit addressing; Windows LSASS validation is separate',
            'rows':rows,'source_patch':str(HERE/'engine-comparison/cmpxchg8b-abort.patch')}
    (HERE/'atomic-regression/results.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'status':result['status'],'cases':len(rows),'rows':[{k:r[k] for k in ('engine','address_bits','status')} for r in rows]},indent=2))
if __name__=='__main__':main()
