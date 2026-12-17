"""Matching Microsoft PDBs only for bootset instruction findings."""
import struct,uuid,urllib.request
from common import *
import pefile
import symbols_stage5 as helper
from recover_acpi7 import DEST

def main():
    components=json.loads((REPORTS/'etapa7-bootset-recuperado.json').read_text())['components'];out={}
    for item in components:
        if not item.get('isa_candidates'):continue
        path=Path(item['path']);assert sha256(path.read_bytes())==item['sha256'];p=pefile.PE(data=path.read_bytes())
        d=next(d for d in p.DIRECTORY_ENTRY_DEBUG if p.get_data(d.struct.AddressOfRawData,4)==b'RSDS')
        r=p.get_data(d.struct.AddressOfRawData,d.struct.SizeOfData);g=uuid.UUID(bytes_le=r[4:20]);age=struct.unpack_from('<I',r,20)[0]
        name=r[24:].split(b'\0')[0].decode();assert '/' not in name and '\\' not in name
        url=f'https://msdl.microsoft.com/download/symbols/{name}/{g.hex.upper()}{age:X}/{name}';target=DEST/name
        if not target.exists():
            with urllib.request.urlopen(url,timeout=40) as response:raw=response.read(8*1024*1024+1)
            assert len(raw)<=8*1024*1024 and raw.startswith(b'Microsoft C/C++ MSF 7.00');target.write_bytes(raw)
        helper.vs.SOURCES=DEST;out[item['name']]=helper.enumerate_image(path)
    (PLAN/'evidencias/etapa7-simbolos-bootset.json').write_text(json.dumps(out,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({name:len(data['symbols']) for name,data in out.items()}))

if __name__=='__main__':main()
