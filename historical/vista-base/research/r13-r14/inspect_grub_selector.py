"""Read-only descriptor discovery in the exact retained GRUB4DOS 0.4.4 image."""
from common import *
sys.path.insert(0,str(WORKSPACE/'windows7-overdrive-acpi'))
from fat_image import FatImage

def discover(raw):
    names={name:raw.index(name.encode()+b'\0') for name in ('checktime','checkrange','clear','cmp')}
    matches=[]
    for offset in range(0,len(raw)-20,4):
        name,function,flags,short,long=struct.unpack_from('<5I',raw,offset)
        bias=name-names['checktime']
        if not -0x100000<=bias<=0x100000 or not 0<flags<0x1000:continue
        function-=bias;short-=bias;long-=bias
        if not (0x1000<function<names['checktime'] and 0<=short<len(raw) and 0<=long<len(raw)):continue
        if not raw[short:short+20].startswith(b'checktime '):continue
        related={}
        for other,where in names.items():
            pointer=struct.pack('<I',where+bias)
            at=raw.find(pointer)
            while at>=0:
                if at%4==0 and at+20<=len(raw):
                    _,fn,fl,sh,lg=struct.unpack_from('<5I',raw,at)
                    if 0<fl<0x1000 and 0<fn-bias<len(raw):related[other]={'descriptor':at,'function':fn-bias,'flags':fl};break
                at=raw.find(pointer,at+1)
        if len(related)==len(names):matches.append({'bias':bias,'descriptor':offset,'function':function,'flags':flags,'short':short,'long':long,'related':related,'name_offset':names['checktime']})
    if len(matches)!=1:raise ValueError('Ambiguous GRUB descriptor discovery: '+repr(matches))
    return matches[0]

if __name__=='__main__':
    raw=FatImage(ROOT/'r2/media/ACPIBOOT.IMG').read('/GRLDR')
    print(json.dumps({'sha256':sha(raw),'bytes':len(raw),'descriptor':discover(raw)},indent=2))
