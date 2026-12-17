"""Run bounded old native tests against the current candidates, preserving old reports."""
import runpy
import common

ALLOWED={'test_early_stage5.py','test_calibration_stage5.py','test_cycle_sites5.py',
         'test_loader_policy5.py','test_transfer_stage5.py','test_microcode_stage5.py','test_ci_stage6.py'}

def main():
    import sys
    if len(sys.argv)!=2 or sys.argv[1] not in ALLOWED:raise ValueError('Choose a bounded regression')
    original=common.write_json
    def save(name,value):
        if not name.startswith(('etapa5-','etapa6-')):raise ValueError('Unexpected regression output')
        value['candidate_set']='etapa7-candidatos.json'
        if sys.argv[1]=='test_loader_policy5.py':
            value['limitations']=[x for x in value['limitations'] if 'no BCD store was created/edited' not in x]
            value['limitations'].append('Separate stage-7 offline guest BCD candidates exist; this native test models BCD getters.')
        return original('etapa7-regresion-'+name.split('-',1)[1],value)
    common.write_json=save
    import fixture_stage5 as fixture
    fixture.META=common.json.loads((common.REPORTS/'etapa7-candidatos.json').read_text())['components']
    fixture.image.cache_clear()
    runpy.run_path(str(common.ROOT/sys.argv[1]),run_name='__main__')

if __name__=='__main__':main()
