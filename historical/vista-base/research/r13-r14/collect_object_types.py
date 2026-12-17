"""Query exact Vista PDB layouts for read-only ArcName diagnosis."""
from common import *
import symbols,inspect

source=inspect.getsource(symbols.collect)
old=next(line for line in source.splitlines() if 'for typename in (' in line)
new="        for typename in ['_OBJECT_DIRECTORY','_OBJECT_DIRECTORY_ENTRY','_OBJECT_HEADER','_OBJECT_HEADER_NAME_INFO','_OBJECT_SYMBOLIC_LINK','_OBJECT_TYPE','_DEVICE_OBJECT','_VPB','_DRIVER_OBJECT','_CONTEXT','_EXCEPTION_RECORD','_RTL_USER_PROCESS_PARAMETERS','_KPCR','_KPRCB']:"
source=source.replace(old,new)
namespace=dict(vars(symbols));exec(source,namespace)
kernel=json.loads((ROOT/'inputs.json').read_text())['components']['ntoskrnl.exe']['path']
namespace['collect']('v13-object-types',Path(kernel))
