"""Recover the actual ShellExecute error arguments from preserved modal-dialog RAM."""
from common import *

folder=REPORTS/'rc5-explorer-computer-error';ram=(folder/'guest-ram.bin').read_bytes()
assert sha(ram)==json.loads((folder/'capture.json').read_text())['sha256']
state=json.loads((REPORTS/'explorer.exe-thread-state.json').read_text());directory=int(state['page_directory'],16)
progress=json.loads((folder/'progress.json').read_text());process=next(p for p in progress['processes'] if p['name'].lower()=='explorer.exe')
assert process['pid']==state['guest_process'] and process['address']==state['eprocess']
def pd(at):return struct.unpack_from('<I',ram,at)[0]
def physical(va):
    de=pd(directory+(va>>22)*4)
    if not de&1:raise ValueError('PDE absent')
    if de&128:return (de&0xffc00000)+(va&0x3fffff)
    te=pd((de&0xfffff000)+((va>>12)&1023)*4)
    if not te&1:raise ValueError('PTE absent')
    return (te&0xfffff000)+(va&4095)
def read(va,n):
    result=bytearray()
    while n:
        size=min(n,4096-(va&4095));at=physical(va);result.extend(ram[at:at+size]);va+=size;n-=size
    return bytes(result)
rows=[]
for page in range(0x1d20000,0x1d30000,4096):
    try:data=read(page,4096)
    except ValueError:continue
    for at in range(4,4093,4):
        value=struct.unpack_from('<I',data,at)[0]
        if value not in [0x76dc84d1,0x76de6e24]:continue
        frame=page+at-4;words=list(struct.unpack('<12I',read(frame,48)));strings=[]
        for ptr in words[2:8]:
            if not 0x10000<=ptr<0x80000000:continue
            try:
                text=read(ptr,256).decode('utf-16le',errors='replace').split('\0')[0]
                if text and all(c.isprintable() and ord(c)<256 for c in text):strings.append({'pointer':hex(ptr),'text':text})
            except ValueError:pass
        rows.append({'frame':hex(frame),'words':[hex(v) for v in words],'strings':strings})
result={'utc':now(),'offline':True,'capture':str(folder),'frames':rows}
report('explorer-saved-error-arguments.json',result);print(json.dumps(result))
