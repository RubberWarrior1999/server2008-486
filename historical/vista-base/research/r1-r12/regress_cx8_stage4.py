"""Re-run native Vista trap-path suites on the combined stage-4 kernel PE.

HAL QPC is an explicit constant-return boundary here; PIT HAL tested separately.
Historical stage-3 reports are not overwritten.
"""
import os,struct
from common import *
meta=json.loads((REPORTS/'etapa4-candidatos.json').read_text())['components']
os.environ['VISTA486_KERNEL_CANDIDATE']=meta['kernel']['path']
import test_vista_bridge as t
import test_vista_kernel_cx8 as k
original_machine=t.machine


def machine(base,*args,**kwargs):
    u=original_machine(base,*args,**kwargs);stub=0x26000000
    u.mem_map(stub,4096);u.mem_write(stub,bytes.fromhex('b800010000 ba00000000 c20400'))
    u.mem_write(base+0x1128,struct.pack('<I',stub));return u


def save(name,value):
    value['hal_qpc_boundary_modeled']=True
    return write_json(name.replace('etapa3-','etapa4-regresion-'),value)


if __name__=='__main__':
    t.machine=machine;t.write_json=save;k.write_json=save;t.main();k.main()
