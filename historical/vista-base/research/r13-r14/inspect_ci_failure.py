from prepare_media import *
from wim_read import Wim
import pefile

native=PLAN/'fuentes-etapa7/bootset/CI.dll';assert digest(native)=='0f6c82603b20fd118dc70040809294e6695df9a16bfe5016de2cff9f07d7c215'
source=SOURCES/'Vista-CI.native.dll'
if source.exists():assert source.read_bytes()==native.read_bytes()
else:source.write_bytes(native.read_bytes())
with Wim(ROOT/'media/install.wim') as w:raw=w.read(w.image(1),'Windows/System32/ci.dll')
assert sha(raw)=='a4473ddbe7cfdb603178a25dc2eeb1f47ca16e97024911dfe63c30380d866e2c'
dest=SOURCES/'Vista-CI.r13.dll'
if dest.exists():assert dest.read_bytes()==raw
else:dest.write_bytes(raw)
p=pefile.PE(data=raw)
report('ci-failure-module.json',{'native_path':str(source),'native_sha256':digest(source),'path':str(dest),'sha256':sha(raw),'fault_rva':0xcd6f0,'fault_bytes_match_file':p.get_data(0xcd6f0,16).hex(),'exports':{e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}})
print(json.dumps({'source':str(dest),'fault_RVA':'0xcd6f0','fault_bytes':p.get_data(0xcd6f0,16).hex()}))
