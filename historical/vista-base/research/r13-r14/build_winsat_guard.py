"""Reject unsupported media assessments before instantiating MMX codecs."""
from stage2lib import *

raw=(SOURCES/'Vista-winsat.exe').read_bytes()
assert sha(raw)=='420d76e3b0c22bfccde28c25aebcbe8d09de668d27d2d3f10cba89280d0f9b68'
meta=json.loads((REPORTS/'symbols-v13-Vista-winsat.exe.json').read_text())
assert meta['source_sha256']==sha(raw) and meta['pdb_identity_verified']
# The next section-header slot contains the optional bound-import cache.
# Remove that cache and its directory; the original imports/IAT remain intact.
p=pefile.PE(data=raw);bound=p.OPTIONAL_HEADER.DATA_DIRECTORY[11]
assert bound.VirtualAddress==p.sections[-1].get_file_offset()+40 and bound.Size==0x190
assert bound.VirtualAddress+bound.Size<=p.OPTIONAL_HEADER.SizeOfHeaders
working=bytearray(raw);working[bound.VirtualAddress:bound.VirtualAddress+bound.Size]=bytes(bound.Size)
working[bound.get_file_offset():bound.get_file_offset()+8]=bytes(8)
o=Overlay(ensure_slots(bytes(working),1));o.targets.update(v['rva'] for v in meta['symbols'].values())
c=Code(o.rva);rows=[]
for name in ['WinSAT::MediaOp::Start','WinSAT::MFMediaOp::Start']:
    site=meta['symbols'][name]['rva'];old=o.pe.get_data(site,5)
    assert old==bytes.fromhex('6824040000')
    entry=c.rva+len(c.data);prefix='media' if 'MFMediaOp' not in name else 'mfmedia'
    c.label(prefix+'_entry');c.emit('9c60')
    # EFLAGS.ID is restored before any branch. No CPUID on a no-CPUID CPU.
    c.emit('9c5889c13500002000509d9c58519d31c8a900002000')
    c.branch('0f84',prefix+'_unsupported')
    c.emit('31c00fa285c0');c.branch('0f84',prefix+'_unsupported')
    c.emit('b8010000000fa2f7c200008000');c.branch('0f84',prefix+'_unsupported')
    c.label(prefix+'_native');c.emit('619d');c.data.extend(old);c.branch('e9',site+5)
    c.label(prefix+'_unsupported');c.emit('619dc7411805000000b001c20c00')
    hook(o,site,entry,'Media_assessment_requires_real_MMX')
    rows.append({'function':name,'site_rva':site,'entry_rva':entry,'continuation_rva':site+5,'original':old.hex()})
result=o.finish(c.finish(),name=b'.v13mmx',writable=False)
dest=BIN/'WinSAT.mmx-guard-r13rc4.exe'
if dest.exists():assert dest.read_bytes()==result
else:dest.write_bytes(result)
report('winsat-guard-component.json',{'utc':now(),'source_sha256':sha(raw),'path':str(dest),'sha256':sha(result),'bytes':len(result),
       'hooks':rows,'labels':c.labels,'bound_import_cache_removed':True,'original_imports_preserved':True,'runtime_validated':False,'integrated_in_ISO':False,
       'scope':'Only WinSAT media and MFMedia Start: real CPUID MMX feature required. No CPUID or no MMX: native failure state 5, AL=1, callee stack cleanup 12. MMX CPUs replay the original prologue. No assessment score fabricated; codec DLL itself unchanged.'})
print(json.dumps({'candidate':str(dest),'sha256':sha(result),'bytes':len(result),'hooks':rows}))
