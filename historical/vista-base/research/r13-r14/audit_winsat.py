"""Collect exact Vista WinSAT/codec symbols and CPU-related code for diagnosis."""
from prepare_media import *
import symbols as sy
import pefile,capstone,bisect,re

rows=[]
with Wim(ROOT/'media/install.wim') as w:
    for filename in ['winsat.exe','wmvencod.dll','msoobe.exe']:
        guest='Windows/System32/'+('oobe/' if filename=='msoobe.exe' else '')+filename
        raw=w.read(w.image(1),guest)
        dest=SOURCES/('Vista-'+filename)
        if dest.exists():assert dest.read_bytes()==raw
        else:dest.write_bytes(raw)
        name='v13-Vista-'+filename;out=REPORTS/('symbols-'+name+'.json')
        if not out.exists():sy.collect(name,dest)
        symbols=json.loads(out.read_text());assert symbols['source_sha256']==sha(raw)
        pe=pefile.PE(data=raw);imagebase=pe.OPTIONAL_HEADER.ImageBase
        names=symbols['symbols'];ordered=sorted((v['rva'],k) for k,v in names.items())
        matches={k:v for k,v in names.items() if any(s in k.lower() for s in
                 ['mmx','moob','winsat','cpuid','cpuinfo','cpufeature','cpucheck','skipassessment'])}
        if filename=='wmvencod.dll':
            at=bisect.bisect_right(ordered,(0xba458,chr(0x10ffff)))
            fault_name=ordered[at-1][1];matches[fault_name]=names[fault_name]
        else:fault_name=None
        strings=[]
        for match in re.finditer(rb'(?:[\x20-\x7e]\x00){5,}',raw):
            text=match[0].decode('utf-16-le')
            if any(s in text.lower() for s in ['moob','winsat','mmx','skip','assessment']):
                strings.append({'rva':hex(pe.get_rva_from_offset(match.start())),'text':text[:500]})
        row={'file':filename,'sha256':sha(raw),'symbols':matches,'fault_function':fault_name,'strings':strings}
        rows.append(row)
report('winsat-audit.json',{'utc':now(),'source_modified':False,'components':rows})
print(json.dumps({'components':[{'file':r['file'],'sha256':r['sha256'],'matches':len(r['symbols']),'fault_function':r['fault_function']} for r in rows]}))
