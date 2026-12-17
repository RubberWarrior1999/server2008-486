"""Finalize the packed BOOTMGR resource-envelope PE checksum used by bfsvc."""
from pathlib import Path
import struct,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pefile
from normalize_pe import native_file_checksum
from build_bootmgr5 import unpack,repack as legacy_repack

def envelope(raw):
    # The BMCI header precedes a small real PE resource envelope; compressed
    # bootmgr-app follows later. Do not confuse either PE with the 16-bit prefix.
    _,meta=unpack(raw);start=meta['header']+16
    assert raw[start:start+2]==b'MZ'
    pe=pefile.PE(data=raw[start:],fast_load=True)
    assert pe.FILE_HEADER.Machine==0x14c and pe.OPTIONAL_HEADER.Subsystem==16
    assert len(pe.sections)==1 and pe.sections[0].Name.rstrip(b'\0')==b'.rsrc'
    field=start+pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    assert field+4<meta['start']
    stored,computed=native_file_checksum(raw[start:])
    return {'offset':start,'checksum_offset':field,'stored':stored,'computed':computed}

def finalize(raw):
    before=envelope(raw);result=bytearray(raw)
    struct.pack_into('<I',result,before['checksum_offset'],before['computed'])
    result=bytes(result);after=envelope(result)
    assert after['stored']==after['computed']
    assert unpack(result)[0]==unpack(raw)[0]
    changed=[i for i,(a,b) in enumerate(zip(raw,result)) if a!=b]
    assert all(before['checksum_offset']<=i<before['checksum_offset']+4 for i in changed)
    return result,{'before':before,'after':after,'changed_offsets':changed,
                   'compressed_payload_unchanged':True,'inner_app_unchanged':True}

def repack(template,app):
    # Future packed-image revisions must use this finalizer after compression.
    packed,meta=legacy_repack(template,app)
    fixed,_=finalize(packed)
    return fixed,meta
