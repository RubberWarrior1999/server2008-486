"""Native retained bootstrap and LZNT1 -> mapped app entry, using BIOS fixtures."""
import itertools
from common import *
import build_bootmgr5 as b
from explore_bootstrap7 import run

def main():
    paired='--paired' in sys.argv
    m=json.loads((REPORTS/('etapa7-candidatos.json' if paired else 'etapa6-candidatos.json')).read_text())['components']['bootmgr']
    sources=[('original',b.SOURCE.read_bytes(),b.APP.read_bytes()),
        ('paired_candidate' if paired else 'stage5_candidate',Path(m['packed_bootmgr']['path']).read_bytes(),Path(m['path']).read_bytes())]
    assert sha256(sources[0][1])==b.SOURCE_SHA and sha256(sources[0][2])==b.APP_SHA
    assert sha256(sources[1][1])==m['packed_bootmgr']['sha256'] and sha256(sources[1][2])==m['candidate_sha256']
    results=[]
    for (name,raw,expected),ram,load,busy in itertools.product(sources,[32,256],[0x20000,0x30000],[0,3]):
        r=run(raw,expected,ram,load,busy)
        assert r['error'] is None and r['eip']=='0x401000' and r['reached_high_code'],r
        assert r['native_output_matches_expected_pe'],r
        r.pop('tail');r['variant']=name;results.append(r)
        print(json.dumps({'variant':name,'ram_mb':ram,'load_base':hex(load),'busy':busy,'mapped_pe':'match'}),flush=True)
    write_json('etapa7-pruebas-bootstrap-pareado.json' if paired else 'etapa7-pruebas-bootstrap.json',{'generated_utc':utc_now(),'status':'pass',
        'native_bootstrap_cases':len(results),'native_decompression_validated':True,
        'protected_mode_transfer_to_pe_entry_validated':True,'results':results,
        'vm_started':False,'disk_or_media_created':False,'full_windows_boot_validated':False,
        'limitations':['Initial RAM-loaded file, E820 replies and 8042/A20 responses are fixtures.',
            'A20 is already enabled in the memory model; no physical A20 line is proven.',
            'Execution stops at the first instruction of the bootmgr PE; no disk/BCD/Windows boot occurs.',
            'ISA oracle covers opcode candidates in the retained bootstrap prefix, not arbitrary generated code.']})
    print(json.dumps({'status':'pass','native_bootstrap_cases':len(results)}))

if __name__=='__main__':main()
