"""Diskless 128x128->256-bit MUL/ADD/ADC regression with Python integer oracle."""
from pathlib import Path
import sys,random,argparse
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent/'arithmetic-regression/v1'
def main():
    global HERE
    parser=argparse.ArgumentParser();parser.add_argument('--timing',action='store_true');args=parser.parse_args()
    if args.timing:HERE=HERE.parent/'v2'
    HERE.mkdir(parents=True,exist_ok=True);source=Path(__file__).resolve().parent/'mul-adc-bigint.s'
    if args.timing:
        text=source.read_text(encoding='utf-8')
        text=text.replace('    mov dword ptr [0x540],256','    rdtsc\n    mov dword ptr [0x520],eax\n    mov dword ptr [0x524],edx\n    mov dword ptr [0x540],256')
        text=text.replace('    mov dword ptr [0x508],1','    rdtsc\n    mov dword ptr [0x528],eax\n    mov dword ptr [0x52c],edx\n    mov dword ptr [0x508],1')
        source=write_once(HERE/'mul-adc-timing.s',text.encode('utf-8'))
    kit=WORK/'86box-ezra-local/deps/ucrt64/bin';env=os.environ.copy();env['PATH']=str(kit)+os.pathsep+env['PATH']
    commands=[[kit/'as.exe','--32',source,'-o',HERE/'probe.o'],
      [kit/'ld.exe','-mi386pe','--image-base=0','--section-alignment=1','--file-alignment=512','--disable-reloc-section','-Ttext=0x7c00','-e','start',HERE/'probe.o','-o',HERE/'probe.exe'],
      [kit/'objcopy.exe','-O','binary','--only-section=.text',HERE/'probe.exe',HERE/'probe.bin']]
    for command in commands:
        r=subprocess.run(list(map(str,command)),capture_output=True,text=True,env=env)
        if r.returncode:raise RuntimeError(r.stderr)
    raw=(HERE/'probe.bin').read_bytes();assert len(raw)==512 and raw[-2:]==b'\x55\xaa'
    mask=(1<<128)-1;special=[0,1,mask,1<<127,1<<64,(1<<64)-1,int('aaaaaaaa'*4,16),int('55555555'*4,16)]
    pairs=[(a,b) for a,b in zip(special,special[::-1])]+[(x,x) for x in special]
    rng=random.Random(0x53082008)
    pairs += [(rng.getrandbits(128),rng.getrandbits(128)) for _ in range(64-len(pairs))]
    data=b''.join(a.to_bytes(16,'little')+b.to_bytes(16,'little')+(a*b).to_bytes(32,'little') for a,b in pairs)
    assert len(data)==4096
    payload=raw+data;image=write_once(HERE/'mul-adc-bigint.img',payload+bytes(1474560-len(payload)))
    result={'image':str(image),'sha256':digest(image),'record_magic':'S08MUL64','suite':'arithmetic','cases':64,'repetitions':256,'products':16384,'oracle':'Python exact integer multiplication','source_sha256':digest(source),'hard_disks_required':False}
    result['timing']=args.timing
    (HERE/'probe-build.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8');print(json.dumps(result))
if __name__=='__main__':main()
