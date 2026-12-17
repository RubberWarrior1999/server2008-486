"""Exact Vista TEB and process layouts for read-only shell error diagnosis."""
from common import *
import symbols,inspect

source=inspect.getsource(symbols.collect)
old=next(line for line in source.splitlines() if 'for typename in (' in line)
source=source.replace(old,"        for typename in ['_TEB','_KTHREAD','_ETHREAD','_EPROCESS','_KPROCESS','_PEB','_PEB_LDR_DATA','_LDR_DATA_TABLE_ENTRY','_KTRAP_FRAME']:")
namespace=dict(vars(symbols));exec(source,namespace)
kernel=json.loads((ROOT/'inputs.json').read_text())['components']['ntoskrnl.exe']['path']
namespace['collect']('v13-shell-types',Path(kernel))
