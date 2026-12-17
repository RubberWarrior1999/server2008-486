"""Bounded Microsoft symbol-server recovery of selected Vista boot components.

Locator metadata is verified against each returned PE; this is not whole media.
"""
import urllib.request,urllib.error,concurrent.futures
from common import *
import pefile
from audit_components import category
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

SPECS=[('CI.dll',0x49e037d2,0xe0000),('CLFS.sys',0x49e018ff,0x41000),
    ('pci.sys',0x49e01a44,0x27000),('partmgr.sys',0x49e01ef7,0xf000),
    ('volmgr.sys',0x47918f7f,0xf000),('volmgrx.sys',0x49e01efd,0x4a000),
    ('atapi.sys',0x49e01eed,0x8000),('ataport.sys',0x49e01eee,0x1e000),
    ('pciide.sys',0x49e01eee,0x7000),('pciidex.sys',0x49e01eed,0xe000),
    ('mountmgr.sys',0x47918f59,0x10000),('classpnp.sys',0x49e01ee9,0x21000),
    ('bootvid.dll',0x4791a653,0x8000),('msisadrv.sys',0x47918b83,0x8000)]
DEST=PLAN/'fuentes-etapa7/bootset';LIMIT=2*1024*1024

def one(spec):
    name,stamp,size=spec;path=DEST/name;url=f'https://msdl.microsoft.com/download/symbols/{name}/{stamp:08X}{size:x}/{name}'
    try:
        if path.exists():data=path.read_bytes()
        else:
            with urllib.request.urlopen(url,timeout=35) as response:data=response.read(LIMIT+1)
        if len(data)>LIMIT:raise ValueError('Oversized component')
        p=pefile.PE(data=data)
        assert p.FILE_HEADER.Machine==0x14c and p.FILE_HEADER.TimeDateStamp==stamp and p.OPTIONAL_HEADER.SizeOfImage==size
        info=p.VS_FIXEDFILEINFO[0];version=[info.FileVersionMS>>16,info.FileVersionMS&65535,info.FileVersionLS>>16,info.FileVersionLS&65535]
        assert version[:2]==[6,0]
        if not path.exists():path.write_bytes(data)
        decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.skipdata=True;hits=[]
        for section in p.sections:
            if not section.Characteristics&0x20000000:continue
            for i in decoder.disasm(section.get_data()[:section.Misc_VirtualSize],section.VirtualAddress):
                kind=category(i)
                if kind and kind not in ['invlpg','wbinvd']:hits.append({'rva':hex(i.address),'category':kind,'asm':i.mnemonic+' '+i.op_str})
        return {'name':name,'status':'recovered','path':str(path),'url':url,'sha256':sha256(data),
            'bytes':len(data),'version':'.'.join(map(str,version)),'isa_candidates':hits,
            'isa_candidates_are_not_execution_or_function_boundary_proof':True}
    except (urllib.error.HTTPError,urllib.error.URLError,TimeoutError) as exc:
        return {'name':name,'status':'unavailable','url':url,'reason':str(exc)}

def main():
    DEST.mkdir(exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(one,SPECS))
    report={'generated_utc':utc_now(),'status':'audited_selected_components',
        'components':results,'recovered_bytes':sum(r.get('bytes',0) for r in results),'source_media_complete':False,
        'matches_deleted_iso_byte_identity_proven':False,'new_patches_applied':False}
    write_json('etapa7-bootset-recuperado.json',report)
    print(json.dumps({'recovered_bytes':report['recovered_bytes'],'components':[{k:r[k] for k in ['name','status']}
        | {'isa_candidates':len(r.get('isa_candidates',[]))} for r in results]}),flush=True)

if __name__=='__main__':main()
