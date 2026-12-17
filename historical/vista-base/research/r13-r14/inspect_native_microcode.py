"""Read-only native microcode export and fault-caller inspection."""
from common import *
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

audit=json.loads((REPORTS/'native-profile-audit.json').read_text());raw=Path(audit['native_sources']['mcupdate']['path']).read_bytes()
pe=pefile.PE(data=raw);decoder=Cs(CS_ARCH_X86,CS_MODE_32)
exports=[{'name':s.name.decode() if s.name else None,'rva':hex(s.address)} for s in getattr(pe,'DIRECTORY_ENTRY_EXPORT',type('Exports',(),{'symbols':[]})()).symbols]
exports.append({'name':'PE_entry','rva':hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)})
rows={}
for start,end in [(0x4000,0x40c8),(0x4300,0x43e0)]:
    rows[hex(start)]=[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in decoder.disasm(pe.get_data(start,end-start),start)]
for row in exports:
    start=int(row['rva'],16)
    rows[row['name']]=[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in decoder.disasm(pe.get_data(start,160),start)]
result={'sha256':sha(raw),'bytes':len(raw),'exports':exports,'disassembly':rows}
report('native-microcode-audit.json',result);print(json.dumps(result))
