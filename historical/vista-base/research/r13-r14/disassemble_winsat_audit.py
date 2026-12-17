"""Decode native assessment dispatch and codec CPU selection; no binary edits."""
from common import *
import pefile,bisect
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

choices={'winsat.exe':['WinSAT::MediaOp::Start','WinSAT::MFMediaOp::Start','WinSAT::MediaOp::WaitForCompletion','isMMXprocessor','FinalizeMOOBERunningValue'],
         'wmvencod.dll':['CWMVideoObjectEncoder::decideMMXRoutines','CWMVideoObjectEncoder::initDZoneThresCoreMMX']}
rows=[]
for filename,names in choices.items():
    raw=(SOURCES/('Vista-'+filename)).read_bytes();pe=pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase
    symbols=json.loads((REPORTS/('symbols-v13-Vista-'+filename+'.json')).read_text())['symbols']
    ordered=sorted(set(v['rva'] for v in symbols.values()))
    decoder=Cs(CS_ARCH_X86,CS_MODE_32)
    for name in names:
        start=symbols[name]['rva'];at=bisect.bisect_right(ordered,start);end=ordered[at] if at<len(ordered) else start+0x1000
        instructions=[f'{i.address-base:08X} {i.bytes.hex():24} {i.mnemonic} {i.op_str}' for i in decoder.disasm(pe.get_data(start,min(end-start,0x2000)),base+start)]
        rows.extend([filename+' '+name,*instructions,''])
    if filename=='winsat.exe':
        print(json.dumps({'related_symbols':{k:hex(v['rva']) for k,v in symbols.items() if any(s in k.lower() for s in ['runassessment','assessment::run','executeassessment','assessment::execute','app::']) and not '::s_' in k},'processor_feature_imports':[{'dll':imp.dll.decode(),'rva':hex(entry.address-base)} for imp in pe.DIRECTORY_ENTRY_IMPORT for entry in imp.imports if entry.name==b'IsProcessorFeaturePresent']}))
(REPORTS/'winsat-disassembly.txt').write_text('\n'.join(rows),encoding='utf-8')
print('\n'.join(rows[:110]))
