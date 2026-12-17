"""Acquire exact Microsoft symbols under this investigation, never another project."""
from pathlib import Path
import sys,argparse
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent
def main():
    parser=argparse.ArgumentParser();parser.add_argument('component',choices=['ntdll','lsass','lsasrv','pidgenx','rpcrt4']);args=parser.parse_args()
    names={'ntdll':ROOT/'inputs/boot-2/Windows/System32/ntdll.dll',
           'lsass':ROOT/'inputs/boot-2/Windows/System32/lsass.exe',
           'lsasrv':ROOT/'inputs/boot-2/Windows/System32/lsasrv.dll',
           'rpcrt4':ROOT/'inputs/boot-2/Windows/System32/RPCRT4.dll',
           'pidgenx':ROOT/'source/dvd-files/sources/pidgenx.dll'}
    if not names[args.component].exists():
        assert args.component in ('lsasrv','lsass','rpcrt4')
        with wim_read.Wim(ROOT/'source/sources/boot.wim') as w:
            raw=w.read(w.image(2),'Windows/System32/'+names[args.component].name)
        write_once(names[args.component],raw)
    spec=importlib.util.spec_from_file_location('s08_runtime_symbols',VISTA/'symbols.py')
    sy=importlib.util.module_from_spec(spec);spec.loader.exec_module(sy)
    sy.SOURCES=HERE/'symbol-inputs';sy.REPORTS=HERE
    def report(name,value):(HERE/name).write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')
    sy.report=report
    sy.collect('server-'+args.component,names[args.component])
if __name__=='__main__':main()
