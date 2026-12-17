"""Vista 6.0.6002.18005 research, isolated from preserved r11/r12 and Win7."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,struct,sys

ROOT=Path(__file__).resolve().parent
WORKSPACE=ROOT.parent
PLAN=WORKSPACE/'vista-486-plan-20261026'
VISTA=WORKSPACE/'vista-overdrive-acpi'
W7=WORKSPACE/'windows7-486'
LIB=WORKSPACE/'windows7-overdrive-acpi/tools/python'
sys.path.insert(0,str(LIB))
REPORTS=ROOT/'reports';SOURCES=ROOT/'inputs/originals';CANDIDATES=ROOT/'bin'
for p in (REPORTS,SOURCES,CANDIDATES):p.mkdir(parents=True,exist_ok=True)

def sha(data):return hashlib.sha256(data).hexdigest()
sha256=sha
def now():return datetime.now(timezone.utc).isoformat()
utc_now=now
def report(name,value):
    p=REPORTS/name
    if p.parent!=REPORTS or p.suffix!='.json':raise ValueError('Expected a local report')
    p.write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n',encoding='utf-8');return p
write_json=report
def pinned(name):
    row=json.loads((ROOT/'inputs.json').read_text())['components'][name]
    raw=Path(row['path']).read_bytes()
    if len(raw)!=row['bytes'] or sha(raw)!=row['sha256']:raise ValueError('Vista source identity mismatch: '+name)
    return raw

class Code:
    def __init__(self,rva):self.rva=rva;self.data=bytearray();self.labels={};self.fixups=[]
    def emit(self,raw):self.data.extend(bytes.fromhex(raw))
    def label(self,name):
        if name in self.labels:raise ValueError('Duplicate label: '+name)
        self.labels[name]=self.rva+len(self.data)
    def branch(self,op,target):self.emit(op);self.fixups.append((len(self.data),target));self.data.extend(bytes(4))
    def address(self,target):self.emit('e8000000005805');self.fixups.append((len(self.data),target,'address'));self.data.extend(bytes(4))
    def finish(self):
        for off,target,*kind in self.fixups:
            dest=self.labels[target] if isinstance(target,str) else target
            origin=self.rva+off-2 if kind else self.rva+off+4
            struct.pack_into('<i',self.data,off,dest-origin)
        return bytes(self.data)
