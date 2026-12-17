"""Explicit source/ISA/consumer ledger and non-runnable diagnostic profile."""
import bisect
from common import *
import vista_symbols as vs
import hal_486_tlb_candidate as hal
import build_stage4 as stage4
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    symbols=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']
    candidates=json.loads((REPORTS/'etapa5-candidatos.json').read_text())['components']
    decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.skipdata=True;ledger={}
    for name,path in [('kernel',vs.KERNEL),('hal',hal.SOURCE),('winload',stage4.WINLOAD)]:
        p=pefile.PE(data=path.read_bytes());rows=sorted((s['rva'],n) for n,s in symbols[name]['symbols'].items())
        offsets=[x[0] for x in rows];hits=[];ports=[];previous=[]
        for section in p.sections:
            if not section.Characteristics&0x20000000:continue
            for ins in decoder.disasm(section.get_data()[:section.Misc_VirtualSize],section.VirtualAddress):
                index=bisect.bisect_right(offsets,ins.address)-1
                nearest=rows[index][1] if index>=0 else None
                if ins.mnemonic in ['rdtsc','rdmsr','wrmsr']:
                    hits.append({'rva':hex(ins.address),'instruction':ins.mnemonic,'nearest_public_symbol':nearest,
                        'symbol_is_function_boundary_proof':False,
                        'reachability':'read sites covered by stage-5 substitutions' if ins.mnemonic=='rdtsc'
                            else 'not reached in tested feature/loader paths; global unreachability unproved'})
                if ins.mnemonic=='out' and ins.op_str.startswith(('0x42','0x43','0x61')):
                    ports.append({'rva':hex(ins.address),'asm':ins.mnemonic+' '+ins.op_str,
                        'nearest_public_symbol':nearest,'preceding':[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in previous[-4:]]})
                previous=(previous+[ins])[-4:]
        ledger[name]={'source_sha256':sha256(path.read_bytes()),'candidate_sha256':candidates[name]['candidate_sha256'],
            'sites':hits,'literal_pit_io_sites':ports,
            'generic_port_io_and_other_drivers_excluded_from_literal_audit':True}
    mappings=[]
    for path in source_paths():
        digest=sha256(path.read_bytes());name=path.name.lower()
        role='hal' if name=='halacpi.dll' else 'winload' if 'winload.exe' in name else 'ntdll' if name=='ntdll.dll' else 'mcupdate' if name=='mcupdate_genuineintel.dll' else 'other'
        mappings.append({'source':str(path),'sha256':digest,'role':role,
            'candidate':candidates[role]['path'] if role in candidates else None,
            'action':'replace every effective matching copy after future media extraction' if role in candidates
                else 'consumer/reachability review required'})
    write_json('etapa5-auditoria-preparacion.json',{'generated_utc':utc_now(),'status':'documented_with_runtime_dependencies',
        'components':ledger,'retained_source_mapping':mappings,'source_media_complete':False,
        'bootmgr_vista_located':True,'bootmgr_recovery_report':'etapa5-bootmgr-recuperado.json',
        'bootmgr_embedded_source_sha256':'b9bc1cf550aaa2b120be678837e47f06876bb3e922c894ca56d293d9e2cfe347',
        'existing_grub_helper_inspected_read_only':{
            'path':str(WORKSPACE/'vista-overdrive-acpi/vm/vista-sp2-hot433a-86box60/boot-vista.before-hd-bootmgr.img'),
            'sha256':'a23129b3942516ae56c666d663fb17bf5ddbb4ef8f15a2e2426524d398995687',
            'contents':['GRLDR','MENU.LST'],'contains_bootmgr':False},
        'remaining_dependencies':[
            'Bootmgr recovered, but full Setup media/component-store inventory is unavailable in retained sources.',
            'Real page-table construction/MM/COW/IRQs and physical PIT ownership/latency require platform execution.',
            'PIT phase alone cannot reconstruct arbitrary missed wraps; no independent exact reference implemented.',
            'Global MSR/power paths and indirect padding entry remain unproved; do not enable S3/S4 in first diagnostic profile.',
            'All source-tree replacements, signing policy and LFH A/B need clean media and later install acceptance.']})
    profile={'profile_kind':'documentation_only_not_a_vm_configuration','cpu_family':4,
        'cpu_requires_hardware_fpu_for_first_control':True,'requires_cpuid':False,'requires_cr4':False,
        'cpu_count':1,'memory_mb':256,'chipset_reference':'Shuttle HOT-433A',
        'bcd_for_future_guest_store_only':{'nx':'AlwaysOff','pae':'ForceDisable','numproc':1},
        'diagnostic_guest_integrity_policy':{'boot_manager_nointegritychecks':True,
            'os_loader_nointegritychecks':True,'testsigning':False,
            'host_bcd_or_trust_store_modified':False,'unsigned_core_component_runtime_acceptance':'unvalidated'},
        'qpc_frequency_hz':1193182,'synthetic_cycle_frequency_hz':100000000,
        'synthetic_mhz_field':100,'synthetic_mhz_is_not_physical_cpu_speed':True,
        'pit2_exclusive':True,'hal_make_beep_disabled':True,'initial_s3_s4_scope':'excluded',
        'first_platform_goal':'debug loader -> kernel -> WinPE console before a long installation',
        'signatures_and_bootmgr_acceptance':'unvalidated','sampling_contract_ticks_strictly_less_than':65536,
        'bootmgr_required_image_base':'0x400000','bootmgr_original_a20_path_retained':True,
        'arbitrary_multiwrap_exact_time_recovery':False,'install_media_or_disk_created':False}
    write_json('etapa5-perfil-diagnostico.json',profile)
    print(json.dumps({'source_mapping_entries':len(mappings),'source_media_complete':False,'bootmgr_vista_located':True}))


if __name__=='__main__':main()
