"""Original Vista trap/return regression on the final stage-5 kernel PE."""
import os,struct
from common import *
meta=json.loads((REPORTS/'etapa5-candidatos.json').read_text())['components']
os.environ['VISTA486_KERNEL_CANDIDATE']=meta['kernel']['path']
import test_vista_bridge as t
import test_vista_kernel_cx8 as k
import pefile
previous_machine=t.machine
ntdll_bytes=Path(meta['ntdll']['path']).read_bytes()
ntdll_image=pefile.PE(data=ntdll_bytes).get_memory_mapped_image()


def machine(base,*args,**kwargs):
    u=previous_machine(base,*args,**kwargs);stub=0x26000000
    u.mem_map(stub,4096);u.mem_write(stub,bytes.fromhex('b800010000 ba00000000 c20400'))
    u.mem_write(base+0x1128,struct.pack('<I',stub));return u


def save(name,value):
    value['hal_qpc_boundary_modeled']=True
    value['tested_ntdll_sha256']=sha256(ntdll_bytes)
    return write_json(name.replace('etapa3-','etapa5-regresion-'),value)


if __name__=='__main__':
    t.machine=machine;t.user_image=lambda:ntdll_image;t.write_json=save;k.write_json=save;t.main();k.main()
