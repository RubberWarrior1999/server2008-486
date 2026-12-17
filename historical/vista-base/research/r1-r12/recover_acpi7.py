"""Recover one missing Vista component from Microsoft, not whole installation media."""
import struct,uuid,urllib.request
from common import *
import pefile
import symbols_stage5 as symbols

DEST=PLAN/'fuentes-etapa7'
SOURCE_URL='https://msdl.microsoft.com/download/symbols/acpi.sys/49E01A3746000/acpi.sys'
SOURCE_SHA='54b22ba63e1da616b546992141b0c3117ba057283b8f60cb9bece203661febf3'

def fetch(url,limit):
    with urllib.request.urlopen(url,timeout=40) as stream:data=stream.read(limit+1)
    if len(data)>limit:raise ValueError('Oversized component')
    return data

def main():
    DEST.mkdir(exist_ok=True);path=DEST/'acpi-6.0.6002.18005-x86.sys'
    data=path.read_bytes() if path.exists() else fetch(SOURCE_URL,1024*1024)
    if sha256(data)!=SOURCE_SHA:raise ValueError('Unexpected Microsoft component bytes')
    p=pefile.PE(data=data)
    assert p.FILE_HEADER.Machine==0x14c and p.FILE_HEADER.TimeDateStamp==0x49e01a37
    assert p.OPTIONAL_HEADER.SizeOfImage==0x46000 and len(data)==265688
    version=p.VS_FIXEDFILEINFO[0];assert (version.FileVersionMS,version.FileVersionLS)==(0x60000,0x17724655)
    if not path.exists():path.write_bytes(data)
    debug=next(d for d in p.DIRECTORY_ENTRY_DEBUG if p.get_data(d.struct.AddressOfRawData,4)==b'RSDS')
    rsds=p.get_data(debug.struct.AddressOfRawData,debug.struct.SizeOfData)
    guid=uuid.UUID(bytes_le=rsds[4:20]);age=struct.unpack_from('<I',rsds,20)[0];name=rsds[24:].split(b'\0')[0].decode()
    assert name=='acpi.pdb';url=f'https://msdl.microsoft.com/download/symbols/{name}/{guid.hex.upper()}{age:X}/{name}'
    pdb=DEST/name
    if not pdb.exists():
        raw=fetch(url,6*1024*1024);assert raw.startswith(b'Microsoft C/C++ MSF 7.00');pdb.write_bytes(raw)
    symbols.vs.SOURCES=DEST;result=symbols.enumerate_image(path)
    (PLAN/'evidencias/etapa7-simbolos-acpi.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    report={'generated_utc':utc_now(),'status':'recovered','path':str(path),'source_url':SOURCE_URL,
        'sha256':sha256(data),'bytes':len(data),'version':'6.0.6002.18005','timestamp':'0x49e01a37','size_of_image':'0x46000',
        'pdb_guid':str(guid),'pdb_age':age,'pdb_url':url,'pdb_bytes':pdb.stat().st_size,'symbols':len(result['symbols']),
        'matches_historical_recorded_file_size':True,'byte_identity_with_deleted_source_media_proven':False}
    write_json('etapa7-acpi-recuperado.json',report);print(json.dumps(report))

if __name__=='__main__':main()
