"""Bounded read-only inspection used to design stage 6; no media access."""
import struct,bisect
from common import *
import hal_486_tlb_candidate as h
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    table=(VISTA/'tables/FADT').read_bytes()
    print('FADT',json.dumps({'sha256':sha256(table),'length':len(table),'revision':table[8],
        'pm_timer_block':hex(struct.unpack_from('<I',table,76)[0]),'pm_timer_length':table[91],
        'flags':hex(struct.unpack_from('<I',table,112)[0]),'x_pm_timer_gas':table[208:220].hex()}))
    p=pefile.PE(data=h.SOURCE.read_bytes());decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.skipdata=True
    symbols=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']['hal']['symbols']
    rows=sorted((v['rva'],k) for k,v in symbols.items());rv=[r for r,n in rows]
    code=[]
    for section in p.sections:
        if section.Characteristics&0x20000000:
            code+=list(decoder.disasm(section.get_data()[:section.Misc_VirtualSize],section.VirtualAddress))
    def nearest(r):
        i=bisect.bisect_right(rv,r)-1
        return rows[i][1]+'+'+hex(r-rows[i][0]) if i>=0 else '?'
    if '--refs' in sys.argv:
        targets={p.OPTIONAL_HEADER.ImageBase+v['rva']:k for k,v in symbols.items() if
            'PmTimer' in k or k in ['HalpClockSource','HalpHpetInitialized','HalpClockInterrupt',
                'HalpQueryPerformanceCounterSource','HalpStallExecutionProcessorSource']}
        for ins in code:
            hits=[n for addr,n in targets.items() if hex(addr) in ins.op_str or
                ins.mnemonic in ['call','jmp'] and ins.op_str==hex(addr-p.OPTIONAL_HEADER.ImageBase)]
            if hits:print(hex(ins.address),nearest(ins.address),ins.mnemonic,ins.op_str,','.join(hits))
    if '--functions' in sys.argv:
        names=['HalpSetupAcpiPhase0','HalpSetupSystemClockSupport','HalpInitializeClock',
            'HalpSuspendClock','HalpResumeClock','HalSetTimeIncrement','HalpSavePerformanceCounter',
            'HalpRestorePerformanceCounter','HalpPmTimerQueryPerformanceCounter','HalpPmTimerStallExecutionProcessor',
            'HalInitSystem','HalaAcpiTimerInit','HalpPmTimerCarry','HalpGetPmTimerPerfCounterValue',
            'Halp8254InitializeClock','Halp8254ReinitializeClock','Halp8254SetTimeIncrement']
        if '--select' in sys.argv:names=sys.argv[sys.argv.index('--select')+1:]
        for name in names:
            if name not in symbols:continue
            start=symbols[name]['rva'];i=bisect.bisect_right(rv,start)
            end=min(rows[i][0] if i<len(rows) else start+512,start+1024)
            print('\nFUNCTION',name,hex(start),hex(end))
            for ins in decoder.disasm(p.get_data(start,end-start),start):print(hex(ins.address),ins.mnemonic,ins.op_str)

if __name__=='__main__':main()
