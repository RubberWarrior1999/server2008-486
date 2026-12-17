"""Reuse relevant stage-5 tests against HAL6; preserve every stage-5 report."""
import runpy
import common

ALLOWED={'test_early_stage5.py','test_calibration_stage5.py','test_clock_stage5.py','test_cycle_sites5.py'}
def main():
    import sys
    if len(sys.argv)!=2 or sys.argv[1] not in ALLOWED:raise ValueError('Choose one bounded HAL regression')
    script=sys.argv[1];original=common.write_json
    def save(name,value):
        if not name.startswith('etapa5-'):raise ValueError('Unexpected regression output')
        value['candidate_set']='etapa6-candidatos.json'
        return original(name.replace('etapa5-','etapa6-regresion-',1),value)
    common.write_json=save
    import fixture_stage5 as fixture
    fixture.META=common.json.loads((common.REPORTS/'etapa6-candidatos.json').read_text())['components']
    fixture.image.cache_clear()
    runpy.run_path(str(common.ROOT/script),run_name='__main__')

if __name__=='__main__':main()
