"""Record the preserved r7 phase-zero failure without changing guest state."""
from pathlib import Path
import json
RUN=Path(__file__).resolve().parents[2]/'ejecuciones/20261128-I486-advanced-first'
evidence=json.loads((RUN/'r7-78-page-tables.json').read_text())
exception=evidence['page_table_findings'][0]['phase0_exception']
assert exception['exception']['ExceptionAddress']=='0x89425202'
record=json.loads((RUN/'ejecucion.json').read_text(encoding='utf-8-sig'))
failure={'revision':'r7','observed_utc':evidence['observed_utc'],'stage':'HAL phase-zero paired-PIT initialization',
    'stop':'0x78','parameters':['0xc000001d','0x8910a550','0','0'],
    'parameter2_role':'Pointer to EXCEPTION_POINTERS, not an instruction address',
    'exception_address':'0x89425202','hal_base':'0x893e8000','hal_rva':'0x3d202',
    'instruction':'UD2 in clock_invalid',
    'cause':'Single-edge exact period check inferred 65534 instead of 65536 from a one-input-tick phase skew.',
    'captured_previous':{'phase2':10762,'raw0':6,'status0':182},
    'captured_current':{'phase2':10772,'raw0':65520,'status0':54},
    'isolated_reproduction':'pit-reload-r8-tests.json',
    'evidence':['r7-phase0-invalid-instruction.png','r7-78-page-tables.json','r7-hal-state.json'],
    'vm_preserved_open':True,'runtime_fix_validated':False}
later=record.setdefault('later_failures',[])
if not any(r.get('revision')=='r7' for r in later):later.append(failure)
record.update({'status':'failed_preserved_open','phase':'r7_hal_phase0_pit_reload_rejection',
    'notes':'r7 preserved at STOP 78 by user instruction. r8 preparation is offline only. r6 Setup memory hypothesis remains unconfirmed; r7 stopped before WinPE.'})
for path in failure['evidence']+['pit-reload-r8-tests.json','pit-r8-components.json']:
    if path not in record['evidence_paths']:record['evidence_paths'].append(path)
(RUN/'ejecucion.json').write_text(json.dumps(record,indent=2),encoding='utf-8')
(RUN/'ejecucion-r7-result.json').write_text(json.dumps(record,indent=2),encoding='utf-8')
milestone='20261128-I486-advanced-first,r7_phase0_pit_reload_rejection,'+evidence['observed_utc']+',,r7-78-page-tables.json,observed_later_bound,,STOP 78; HAL UD2 RVA3d202; inferred reload65534; VM preserved open\n'
p=RUN/'hitos.csv'
if 'r7_phase0_pit_reload_rejection' not in p.read_text():
    with p.open('a',encoding='utf-8') as stream:stream.write(milestone)
print(json.dumps({'status':record['status'],'true_fault':failure['exception_address'],'vm_touched':False}))
