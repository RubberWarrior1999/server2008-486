"""Resolve shell error stack frames to exact Vista public symbols."""
from common import *
import bisect

state=json.loads((REPORTS/'explorer.exe-thread-state.json').read_text());result=[]
for thread in state['threads']:
    frames=[]
    for frame in thread.get('frame_chain',[]):
        name=frame['symbol'].split('+')[0].lower();path=REPORTS/('symbols-v13-shell-'+name+'.json')
        if path.exists():
            metadata=json.loads(path.read_text());syms=sorted((row['rva'],symbol) for symbol,row in metadata['symbols'].items())
            module=next(m for m in state['modules'] if m['name'].lower()==name)
            rva=int(frame['return'],16)-module['base'];at=bisect.bisect_right(syms,(rva,chr(0x10ffff)))-1
            if at>=0:frame={**frame,'exact_symbol':name+'!'+syms[at][1]+'+'+hex(rva-syms[at][0])}
        frames.append(frame)
    if frames:result.append({'tid':thread['tid'],'LastErrorValue':thread.get('LastErrorValue'),'LastStatusValue':thread.get('LastStatusValue'),'frames':frames})
report('explorer-error-symbolized.json',{'utc':now(),'pid':state['pid'],'threads':result})
print(json.dumps(result))
