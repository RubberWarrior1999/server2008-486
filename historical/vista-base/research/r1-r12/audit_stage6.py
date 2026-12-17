"""Residual timer-reference ledger and explicit handoff gates, not reachability proof."""
import struct,bisect
from common import *
import hal_486_tlb_candidate as hal
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import preflight_stage6 as preflight

def main():
    meta=json.loads((REPORTS/'etapa6-candidatos.json').read_text())['components'];m=meta['hal']
    p=pefile.PE(data=Path(m['path']).read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    symbols=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']['hal']['symbols']
    rows=sorted((v['rva'],n) for n,v in symbols.items());addresses=[r for r,n in rows]
    pm={v['rva']:n for n,v in symbols.items() if 'PmTimer' in n}
    decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.skipdata=True;edges=[];new_isa=[]
    for section in p.sections:
        if not section.Characteristics&0x20000000:continue
        for ins in decoder.disasm(section.get_data()[:section.Misc_VirtualSize],section.VirtualAddress):
            if section.Name.rstrip(b'\0')==b'.v486e':
                assert ins.mnemonic not in ['rdtsc','rdmsr','wrmsr','cpuid','cmpxchg8b'] and 'cr4' not in ins.op_str
                new_isa.append(ins.mnemonic)
            if ins.mnemonic in ['call','jmp'] and ins.op_str.startswith('0x') and int(ins.op_str,16) in pm:
                nearest=rows[bisect.bisect_right(addresses,ins.address)-1]
                edges.append({'site':hex(ins.address),'nearest_original_symbol':nearest[1],
                    'target':pm[int(ins.op_str,16)],'symbol_is_boundary_proof':False})
    fadt=(VISTA/'tables/FADT').read_bytes()
    assert sum(fadt)&255==0
    timer={'legacy_port':struct.unpack_from('<I',fadt,76)[0],'length':fadt[91],
        'extended_gas':fadt[208:220].hex(),'sha256':sha256(fadt),'fadt_modified':False}
    assert timer['legacy_port']==timer['length']==0 and timer['extended_gas']==bytes(12).hex()
    # Contract and counterexample are stronger than a mistaken exact-clock claim.
    aliases=[13,65549,131085]
    assert len({x%65536 for x in aliases})==1
    # Original-image source role classification supports flattened historical
    # names only for inventory evidence; the future tree planner uses real names.
    mapping=[]
    for path in source_paths():
        digest=sha256(path.read_bytes());role=preflight.KNOWN.get(digest)
        mapping.append({'path':str(path),'sha256':digest,'known_role':role,
            'action':'exact source identity mapped' if role else 'retain and audit consumer/variant separately'})
    report={'generated_utc':utc_now(),'status':'audited_with_explicit_dependencies','hal_sha256':m['candidate_sha256'],
        'fadt':timer,'new_section_instruction_count':len(new_isa),'remaining_pm_direct_edges':edges,
        'remaining_pm_direct_edges_are_not_claimed_globally_unreachable':True,'source_mapping':mapping,
        'profile_routes':[
            {'entry':'HalInitSystem clock-source selection','change':'RTC profiling; QPC/stall selector 0',
                'evidence':'etapa6-pruebas-temporizadores.json'},
            {'entry':'HalpSetupSystemClockSupport','change':'native PIT0 IRQ0; clear HPET/broken PM flags',
                'evidence':'etapa6-pruebas-temporizadores.json'},
            {'entry':'HaliAcpiTimerCarry and HalpPmTimerCarry','change':'preserving wrapper -> stage-5 PIT2 update',
                'evidence':'etapa6-pruebas-temporizadores.json'},
            {'entry':'native S0 transition and save/restore dispatch','change':'PM branches bypassed by custom selector 0',
                'evidence':'etapa6-pruebas-temporizadores.json'}],
        'exact_counter_contract':{'nominal_qpc_hz':1193182,'strict_max_sample_gap_ticks':65536,
            'max_gap_ms':65536*1000/1193182,'synthetic_cycles_hz':100000000,
            'aliased_elapsed_ticks':aliases,'all_return_same_phase_delta':13,'arbitrary_multiwrap_exact_recovery':False},
        'handoff_gates':[
            {'gate':'Complete clean source media','needs':'Original expanded boot/install sources plus ACPI.sys and boot/Setup drivers.',
                'cannot_conclude':'All effective copies, instruction consumers and servicing integrity have been covered.'},
            {'gate':'Real clock and interrupt platform','needs':'PIT/PIC model or real hardware measurement, including worst IF-off gap and PIT2 ownership.',
                'cannot_conclude':'Exact QPC after missed wraps or immunity to BIOS/driver reprogramming.'},
            {'gate':'Real MM and trap paths','needs':'Native paging, demand faults, COW, NMI/IRQ entry/exit and kernel initialization.',
                'cannot_conclude':'Modeled CX8 memory admission is sufficient for actual Setup/runtime.'},
            {'gate':'Guest loader and kernel integrity','needs':'Actual guest BCD, authentication, kernel CI and servicing execution.',
                'cannot_conclude':'Native flag selection accepts every unsigned candidate; no host policy changed.'},
            {'gate':'Native bootstrap and clean install','needs':'BIOS/GRUB/bootmgr bootstrap, WinPE, Setup, OOBE, first desktop and repeat boot on empty storage.',
                'cannot_conclude':'A clean install or LFH causality; no classic-heap/IFEO workaround integrated.'}],
        'unsupported_initial_profile':['SMP','PAE/APIC HAL','S3/S4','486 without a hardware FPU'],
        'vm_started_or_restarted':False,'media_image_created':False,'source_media_complete':False}
    write_json('etapa6-auditoria-y-pendientes.json',report)
    print(json.dumps({'status':report['status'],'source_entries':len(mapping),'residual_pm_edges':len(edges),
        'handoff_gates':len(report['handoff_gates'])}))

if __name__=='__main__':main()
