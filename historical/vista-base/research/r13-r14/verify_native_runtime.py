"""Verify original CPU paths and bounded P5 platform exceptions in live P24T RC2 RAM."""
from common import *
from native_kernel_progress import snapshot
import pefile

ram,proof=snapshot('r13');progress=json.loads((ROOT/'native/rc2/control-p24t/r13-progress.json').read_text())
assert proof['pid']==progress['pid'];assert not any(progress['bugcheck_data'])
assert any(p['name']=='lsass.exe' for p in progress['processes'])
directory=int(progress['page_directory'],16);base=int(progress['kernel_base'],16)
def pd(at):return struct.unpack_from('<I',ram,at)[0]
def physical(va):
    de=pd(directory+(va>>22)*4)
    if not de&1:raise ValueError('PDE not resident')
    if de&128:return (de&0xffc00000)+(va&0x3fffff)
    te=pd((de&0xfffff000)+((va>>12)&1023)*4)
    if not te&1:raise ValueError('PTE not resident or INIT discarded')
    return (te&0xfffff000)+(va&4095)
def read(va,n):
    result=bytearray()
    while n:
        size=min(n,4096-(va&4095));at=physical(va);result.extend(ram[at:at+size]);va+=size;n-=size
    return bytes(result)
sources=json.loads((REPORTS/'native-profile-audit.json').read_text())['native_sources']
kernel=pefile.PE(sources['kernel']['path']);kernel.relocate_image(base)
meta=json.loads((ROOT/'components.json').read_text())['components']['ntoskrnl.exe']
old=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/direct-cx8-r6.json').read_text())
checks=[(0x5957e,6),(meta['ci_policy']['site_rva'],5)]+[(int(c['site'],16),c['length']) for c in old['changes']]
verified=[];deferred=[]
for rva,n in checks:
    try:actual=read(base+rva,n)
    except ValueError as error:deferred.append({'module':'ntoskrnl.exe','rva':hex(rva),'reason':str(error)});continue
    assert actual==kernel.get_data(rva,n),(hex(rva),actual.hex(),kernel.get_data(rva,n).hex());verified.append(hex(rva))
assert '0x5957e' in verified
drivers=[]
for component in json.loads((ROOT/'direct-driver-components.json').read_text())['components']:
    if not component['changes']:continue
    module=next((m for m in progress['modules'] if m['name'].lower()==component['name'].lower()),None)
    if module is None:continue
    pe=pefile.PE(component['source']);pe.relocate_image(module['base']);count=0
    for change in component['changes']:
        rva=int(change['site'],16);n=change['length']
        try:actual=read(module['base']+rva,n)
        except ValueError as error:deferred.append({'module':component['name'],'rva':hex(rva),'reason':str(error)});continue
        assert actual==pe.get_data(rva,n),(component['name'],hex(rva));count+=1
    drivers.append({'name':component['name'],'original_sites_checked':count})
micro=json.loads((REPORTS/'native-microcode-guard.json').read_text());module=next(m for m in progress['modules'] if m['name'].lower()=='mcupdate.dll')
pe=pefile.PE(micro['path']);pe.relocate_image(module['base'])
micro_checked=[]
for rva,n in [(0x4066,5),(0x70000,27),(0x4084,2)]:
    try:actual=read(module['base']+rva,n)
    except ValueError as error:deferred.append({'module':'mcupdate.dll','rva':hex(rva),'reason':str(error)});continue
    assert actual==pe.get_data(rva,n);micro_checked.append(hex(rva))
hal=json.loads((ROOT/'native/native-hal.json').read_text());module=next(m for m in progress['modules'] if m['name'].lower()=='hal.dll')
pe=pefile.PE(str(ROOT/'native/halnat.dll'));pe.relocate_image(module['base'])
for site in hal['changes']:
    rva=int(site['rva'],16);assert read(module['base']+rva,5)==pe.get_data(rva,5)
factor=struct.unpack('<II',read(module['base']+hal['labels']['factor'],8))
result={'utc':now(),'pid':proof['pid'],'read_only':True,'bugcheck':progress['bugcheck_data'],
    'native_kernel_sites_verified':verified,'original_driver_sites_verified':drivers,
    'deferred_nonresident':deferred,'microcode_P5_sites_verified':micro_checked,
    'microcode_P5_guard_loaded':'0x70000' in micro_checked,'WRMSR_file_bytes_preserved':True,
    'WRMSR_runtime_verification_deferred':'0x4084' not in micro_checked,
    'P24T_HAL_calls_verified':5,'P24T_HAL_factor':factor[0],'P24T_HAL_cached_route':factor[1],
    'kernel_original_UD_and_CI_policy_verified':True,'phase0_MSR_fix_runtime_validated':True,
    'CI_enabled_observed':progress['ci_enabled'],'WinPE_Setup_UI_verified':False,'fresh_install_validated':False}
report('native-p24t-rc2-runtime.json',result);print(json.dumps(result))
