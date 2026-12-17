"""Exercise the final PE-corrected driver dispatchers retained in Server r1."""
from build_support import *

def main():
    spec = importlib.util.spec_from_file_location('vista_driver_cases',VISTA/'test_driver_cas.py')
    cases = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cases)
    payloads = json.loads((REPORTS/'r1-payloads.json').read_text())
    original = json.loads((VISTA/'direct-driver-components.json').read_text())
    plan = json.loads((REPORTS/'r1-integration-plan.json').read_text())
    used = {op['sha256'] for image in plan['images'] if image['profile']=='486'
            for op in image['operations'] if op['kind']=='direct_driver'}
    results = []
    for payload in payloads['drivers']:
        if payload['sha256'] not in used: continue
        row = next(r.copy() for r in original['components'] if r['name']==payload['name'])
        row.update(path=payload['source'],sha256=payload['sha256'])
        samples = []
        for base in (0x82000000,0xa4000000):
            for success in (True,False):
                for exists,sig,cx8 in [(False,0x400,False),(True,0x480,True),(True,0x1532,True),
                                      (True,0x510,True),(True,0x650,False),(True,0x10f00,True)]:
                    samples.append(cases.case(row,base,exists,sig,cx8,success=success))
        for reject in ('SMP','PDE_not_present','large_page','uncached','readonly','user_page'):
            samples.append(cases.case(row,0x82000000,reject=reject))
        for off in (1,2,4092): samples.append(cases.case(row,0x82000000,offset=off))
        for flags in (0x46,0x246,0x40246): samples.append(cases.case(row,0x82000000,flags=flags))
        samples.append(cases.case(row,0x82000000,maximum=0,cx8=True,signature=0x530))
        results.append({'name':row['name'],'sha256':row['sha256'],'direct_sites':len(row['changes']),'cases':samples})
    result = {'status':'pass','drivers':len(results),'direct_sites':sum(r['direct_sites'] for r in results),
              'cases':sum(len(r['cases']) for r in results),'final_corrected_PE_bytes_executed':True,
              'memory_and_CPU_are_explicit_models_not_guest_runtime':True,'results':results}
    save('r1-direct-driver-tests.json',result)
    print(json.dumps({k:result[k] for k in ('status','drivers','direct_sites','cases')}),flush=True)

if __name__=='__main__': main()
