"""Guarded PE construction helpers for the complete experimental media stage."""
from common import *
from pe_overlay import Overlay,align
import pefile
import os,re

REVISION=os.environ.get('WINDOWS7_486_REVISION','r2')
assert re.fullmatch(r'r[2-9][0-9]*',REVISION)
R2=ROOT/REVISION
# A distinct, fixed diagnostic run keeps the release VM available to the user.
RUN_SUBDIR=os.environ.get('WINDOWS7_486_RUN_SUBDIR','')
if RUN_SUBDIR:
    if REVISION!='r6' or RUN_SUBDIR not in ('benchmark','benchmark-full'):raise ValueError('Only isolated r6 benchmark runs are supported')
    R2=R2/RUN_SUBDIR
BIN=R2/'bin';BIN.mkdir(parents=True,exist_ok=True)

def record(name,value):
    (R2/name).write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')

def ensure_slots(raw,count):
    p=pefile.PE(data=raw);first=min(s.PointerToRawData for s in p.sections if s.PointerToRawData)
    need=p.sections[-1].get_file_offset()+40+count*40
    if need<=first:return raw
    extra=align(need-first,p.OPTIONAL_HEADER.FileAlignment)
    data=bytearray(raw[:first])+bytes(extra)+raw[first:]
    for s in p.sections:
        for field in ['PointerToRawData','PointerToRelocations','PointerToLinenumbers']:
            value=getattr(s,field)
            if value>=first:struct.pack_into('<I',data,s.get_field_absolute_offset(field),value+extra)
    for d in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
        pos=d.struct.get_field_absolute_offset('PointerToRawData')
        if pos>=first:pos+=extra
        if d.struct.PointerToRawData>=first:struct.pack_into('<I',data,pos,d.struct.PointerToRawData+extra)
    if p.FILE_HEADER.PointerToSymbolTable>=first:
        struct.pack_into('<I',data,p.FILE_HEADER.get_field_absolute_offset('PointerToSymbolTable'),p.FILE_HEADER.PointerToSymbolTable+extra)
    sec=p.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if sec.Size and sec.VirtualAddress>=first:struct.pack_into('<I',data,sec.get_file_offset(),sec.VirtualAddress+extra)
    struct.pack_into('<I',data,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfHeaders'),first+extra)
    return bytes(data)

def append_state(raw,rva,size=64):
    p=pefile.PE(data=raw);data=bytearray(raw);slot=p.sections[-1].get_file_offset()+40
    assert slot+40<=min(s.PointerToRawData for s in p.sections if s.PointerToRawData)
    offset=align(len(data),p.OPTIONAL_HEADER.FileAlignment);length=align(size,p.OPTIONAL_HEADER.FileAlignment)
    data.extend(bytes(offset-len(data))+bytes(length))
    data[slot:slot+40]=struct.pack('<8sIIIIIIHHI',b'.w7time\0',size,rva,length,offset,0,0,0,0,0xc8000040)
    struct.pack_into('<H',data,p.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(p.sections)+1)
    struct.pack_into('<I',data,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(rva+size,0x1000))
    struct.pack_into('<I',data,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfInitializedData'),p.OPTIONAL_HEADER.SizeOfInitializedData+length)
    return checksum(bytes(data))

def checksum(raw):
    p=pefile.PE(data=raw);data=bytearray(raw)
    pos=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',data,pos,0)
    struct.pack_into('<I',data,pos,pefile.PE(data=data).generate_checksum())
    return bytes(data)

def normalize(raw):
    """Eliminate stale Authenticode gaps without changing virtual addresses."""
    p=pefile.PE(data=raw);assert not p.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size
    ss=sorted((s for s in p.sections if s.SizeOfRawData),key=lambda s:s.PointerToRawData)
    data=bytearray(raw[:ss[0].PointerToRawData]);ranges=[];gaps=[];end=len(data)
    for s in ss:
        old=s.PointerToRawData;assert old>=end and old+s.SizeOfRawData<=len(raw)
        if old>end:gaps.append({'offset':end,'bytes':old-end,'sha256':sha(raw[end:old])})
        new=len(data);assert new%p.OPTIONAL_HEADER.FileAlignment==0
        data.extend(raw[old:old+s.SizeOfRawData]);ranges.append((old,old+s.SizeOfRawData,new))
        struct.pack_into('<I',data,s.get_field_absolute_offset('PointerToRawData'),new)
        end=old+s.SizeOfRawData
    assert end==len(raw)
    def translate(x):
        if x<ss[0].PointerToRawData:return x
        for a,b,c in ranges:
            if a<=x<b:return c+x-a
        raise ValueError('Reference into a removed raw gap')
    for s in ss:
        for field in ['PointerToRelocations','PointerToLinenumbers']:
            if getattr(s,field):struct.pack_into('<I',data,s.get_field_absolute_offset(field),translate(getattr(s,field)))
    if p.FILE_HEADER.PointerToSymbolTable:
        struct.pack_into('<I',data,p.FILE_HEADER.get_field_absolute_offset('PointerToSymbolTable'),translate(p.FILE_HEADER.PointerToSymbolTable))
    permitted={}
    for d in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
        if d.struct.PointerToRawData:
            field=d.struct.get_field_absolute_offset('PointerToRawData')
            new=translate(d.struct.PointerToRawData)
            struct.pack_into('<I',data,translate(field),new)
            permitted[field]=struct.pack('<I',new)
    result=checksum(bytes(data));q=pefile.PE(data=result)
    assert p.OPTIONAL_HEADER.SizeOfImage==q.OPTIONAL_HEADER.SizeOfImage
    for s,t in zip(p.sections,q.sections):
        before=bytearray(s.get_data());after=t.get_data()
        for field,value in permitted.items():
            off=field-s.PointerToRawData
            if 0<=off<=len(before)-4:before[off:off+4]=value
        assert bytes(before)==after
    return result,gaps

def hook(o,site,target,label,length=5):
    assert not any(site<t<site+length for t in o.targets),(hex(site),label)
    old=o.pe.get_data(site,length);assert len(old)==length
    o.edit(site,old,b'\xe9'+struct.pack('<i',target-site-5)+b'\x90'*(length-5),label)
    o.removed_relocations.update(r for r in o.old_relocs if site<=r<site+length)

def detour(o,c,site,body,label):
    import cpu
    for ins in o.decoder.disasm(o.pe.get_data(site,32),site):o.instructions[ins.address]=ins
    errors=[]
    for method in [o.detour,o.short_detour,o.backward_detour]:
        saved=cpu.save_state(o,c)
        try:return method(c,site,body,label)
        except ValueError as e:cpu.restore(o,c,saved);errors.append(str(e))
    raise ValueError((hex(site),label,errors))

def symbols(name):return json.loads((REPORTS/('symbols-'+name+'.json')).read_text())['symbols']

def write_binary(name,raw,details):
    p=BIN/name
    if REVISION=='r2' and (R2/'iso.json').exists() and p.exists() and p.read_bytes()!=raw:
        raise ValueError('The r2 media is sealed; select a new WINDOWS7_486_REVISION')
    p.write_bytes(raw)
    return {'path':str(p),'sha256':sha(raw),'bytes':len(raw),**details}
