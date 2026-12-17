"""Verify exact direct-driver integration and classify remaining ISA candidates."""
from build_support import *

def main():
    plan = json.loads((REPORTS/'r1-integration-plan.json').read_text())
    payloads = json.loads((REPORTS/'r1-payloads.json').read_text())
    tests = json.loads((REPORTS/'r1-direct-driver-tests.json').read_text())
    assert tests['status']=='pass'
    original = json.loads((VISTA/'direct-driver-components.json').read_text())
    metadata = {r['source_sha256']:r for r in original['components']}
    used = {}
    for image in plan['images']:
        for op in image['operations']:
            if op['kind']!='direct_driver': continue
            assert image['profile']=='486'
            payload = next(r for r in payloads['drivers'] if r['sha256']==op['sha256'])
            pinned_file(payload['source'],payload['sha256'])
            used[payload['source_sha256']] = payload
    assert len(used)==tests['drivers']
    assert sum(r['direct_sites'] for r in used.values())==tests['direct_sites']
    # The original driver admission excludes modules with whole-image paging.
    for source_hash in used:
        raw = pinned_file(metadata[source_hash]['source'],source_hash).read_bytes()
        pe = pefile.PE(data=raw)
        imports = {entry.name for directory in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]) for entry in directory.imports}
        assert b'MmPageEntireDriver' not in imports
    isa_path = REPORTS/'enterprise-ISA-audit.json'
    classified = []
    if isa_path.exists():
        isa = json.loads(isa_path.read_text())
        assert isa['status']=='complete'
        for row in isa['components']:
            if row.get('mode')!='driver' or not row['sites']: continue
            name = row['locations'][0]['path'].replace('\\','/').rsplit('/',1)[-1]
            cas = [s for s in row['sites'] if s['category']=='cmpxchg8b']
            unsupported = [s for s in row['sites'] if s['category']!='cmpxchg8b']
            known = metadata.get(row['sha256'])
            installed = row['sha256'] in used
            classified.append({'name':name,'sha256':row['sha256'],'locations':row['locations'],
                'direct':len(known['changes']) if installed else 0,
                'CAS_candidates':len(cas),'other_ISA_candidates':unsupported,
                'retained_CAS_candidates':len(cas)-(len(known['changes']) if installed else 0),
                'linear_candidate_addresses_not_proof_of_runtime_reachability':True,
                'fallback':'Existing resident kernel #UD admission; unsupported contexts/forms remain rejected',
                'source':row.get('extracted_source')})
    result = {'status':'pass','scope':'Exact direct-driver integration, PE admission rule and emitted-code test gate',
        'direct_driver_count':len(used),'direct_sites':tests['direct_sites'],'emitted_code_test_cases':tests['cases'],
        'whole_image_pageable_driver_not_direct_patched':True,
        'native_profile_has_no_direct_driver_operations':True,
        'all_PE_ISA_audit_complete':isa_path.exists(),'all_PE_ISA_audit':'enterprise-ISA-audit.json',
        'driver_ISA_candidates':classified,'all_linear_candidates_claimed_safe':False,
        'roles_and_drivers_not_covered_by_runtime_installation_tests':True}
    save('r1-driver-coverage.json',result)
    print(json.dumps({k:result[k] for k in ('status','direct_driver_count','direct_sites','all_PE_ISA_audit_complete')}),flush=True)

if __name__=='__main__': main()
