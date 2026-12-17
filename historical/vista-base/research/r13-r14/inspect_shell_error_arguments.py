"""Read only the captured Explorer shell dialog frames and exact static instructions."""
from common import *
import runpy,contextlib,io,pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

sys.argv=[str(ROOT/'read_setupcl_state.py'),'--label','shellargs','--process','explorer.exe']
with contextlib.redirect_stdout(io.StringIO()):state=runpy.run_path(str(ROOT/'read_setupcl_state.py'))
frames=[]
for thread in state['threads']:
    for frame in thread.get('frame_chain',[]):
        if not frame['symbol'].lower().startswith('shell32.dll+'):continue
        at=int(frame['frame'],16)
        try:words=struct.unpack('<16I',state['read'](at,64,state['dtb']))
        except ValueError:continue
        strings=[]
        for word in words[2:10]:
            if not 0x10000<=word<0x80000000:continue
            try:
                raw=state['read'](word,min(256,4096-(word&4095)),state['dtb']);text=raw.decode('utf-16le',errors='replace').split('\0')[0]
                if text and all(c.isprintable() for c in text) and all(ord(c)<256 for c in text):strings.append({'pointer':hex(word),'text':text})
            except ValueError:pass
        frames.append({'tid':thread['tid'],**frame,'words':[hex(v) for v in words],'strings':strings})
raw=(ROOT/'inputs/originals/Vista-shell32.dll').read_bytes();pe=pefile.PE(data=raw);decoder=Cs(CS_ARCH_X86,CS_MODE_32)
metadata=json.loads((REPORTS/'symbols-v13-shell-shell32.dll.json').read_text())
entry=metadata['symbols']['SHExecuteErrorMessageBox']['rva']
code={hex(start):[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in decoder.disasm(pe.get_data(start,length),start)] for start,length in [(entry,120),(0x1a6d80,200)]}
result={'utc':now(),'read_only':True,'pid':state['proof']['pid'],'frames':frames,'static_code':code}
report('explorer-error-arguments.json',result);print(json.dumps(result))
