"""Recover resident WIM XML text from an already preserved diagnostic RAM sample."""
from pathlib import Path
import json,re
HERE=Path(__file__).resolve().parent
def main():
    trial=HERE.parent/'r1/boot-tests/p24t-dynarec-trace'
    path=next(trial.glob('guest-*.ram'));ram=path.read_bytes();found=[]
    for encoding in ('utf-8','utf-16le'):
        start='<WIM'.encode(encoding);finish='</WIM>'.encode(encoding)
        at=0
        while (at:=ram.find(start,at))>=0:
            end=ram.find(finish,at,at+131072)
            if end>=0:
                data=ram[at:end+len(finish)]
                try:text=data.decode(encoding)
                except UnicodeDecodeError:at+=len(start);continue
                if len(text)<60000 and text.count('<IMAGE')<10:
                    output=HERE/f'resident-wim-xml-{len(found)}.xml';output.write_text(text,encoding='utf-8')
                    found.append({'offset':hex(at),'encoding':encoding,'path':str(output),'length':len(text),'head':text[:300]})
            at+=len(start)
    (HERE/'resident-wim-xml.json').write_text(json.dumps(found,indent=2)+'\n')
    print(json.dumps(found,indent=2))
if __name__=='__main__':main()
