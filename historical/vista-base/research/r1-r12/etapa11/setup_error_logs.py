"""Extract bounded Setup-log clues from our verified WinPE guest's RAM."""
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from kernel_progress import snapshot
from common import utc_now

RUN=Path(__file__).resolve().parents[2]/'ejecuciones/20261128-I486-advanced-first'
data,proof=snapshot('r6')
needles=['0xe0000100','0x8007000e','out of memory','not enough memory','install.wim',
         'insufficient memory','setupact.log','setuperr.log','ScrWindow::v_InitSurface',
         'SPWIZENG','0x00000008','Failed to initialize','failed to find','Failed to open']
matches=[]
raw_hits=[]
for encoding in ['ascii','utf-16-le']:
    for text in needles:
        needle=text.encode(encoding)
        # Case-fold Latin ASCII in both encodings without decoding binary RAM.
        folded=data.lower()
        at=folded.find(needle.lower());count=0
        while at>=0 and count<40:
            if text in ['0xe0000100','0x8007000e','ScrWindow::v_InitSurface','0x00000008']:
                lo=max(0,at-256);hi=min(len(data),at+768)
                if encoding=='utf-16-le':lo-=lo%2;hi-=hi%2
                raw_hits.append({'physical':hex(at),'needle':text,'encoding':encoding,
                                 'fragment':data[lo:hi].decode(encoding,errors='replace')})
            start=max(0,at-768);end=min(len(data),at+1536)
            if encoding=='utf-16-le':start-=start%2;end-=end%2
            fragment=data[start:end].decode(encoding,errors='replace')
            printable=sum(c.isprintable() or c in '\r\n\t' for c in fragment)/max(len(fragment),1)
            if printable>0.65:
                matches.append({'physical':hex(at),'needle':text,'encoding':encoding,'fragment':fragment})
            count+=1;at=folded.find(needle.lower(),at+len(needle))
        del folded
report={'observed_utc':utc_now(),'pid':proof['pid'],'read_only':True,'raw_ram_saved':False,
        'status':'bounded_log_clues_not_a_complete_file','matches':matches,'focused_raw_hits':raw_hits}
(RUN/'r6-setup-error-log-clues.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
for row in raw_hits:
    if row['needle']=='0xe0000100':print(json.dumps(row))
print(json.dumps({'matches':len(matches),'focused_raw_hits':len(raw_hits),'report':'r6-setup-error-log-clues.json'}))
