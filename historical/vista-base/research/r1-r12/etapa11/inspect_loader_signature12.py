"""Disassemble exact Vista loader validation paths using retained public symbols."""
from pathlib import Path
import sys,json
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,sha256,utc_now
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'
def main():
    raw=(RUN/'r11-first-reboot/p1-2-winload.exe').read_bytes()
    assert sha256(raw)=='20a55137d10345b470c19054174414ac6a9499be719b76e487fefac17e6c77e0'
    symbols=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']['winload']['symbols']
    selected={n:r for n,r in symbols.items() if any(k in n.lower() for k in ['integrity','validat','loadimage','loadkernel','loadpeimage','verifyimage','loadallmodules'])}
    pe=pefile.PE(data=raw);cs=Cs(CS_ARCH_X86,CS_MODE_32);rows={};all_rvas=sorted(set(s['rva'] for s in symbols.values()))
    for n,row in selected.items():
        start=row['rva'];end=min([v for v in all_rvas if v>start]+[start+4096]);end=min(end,start+0x8000)
        rows[n]=[{'rva':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str}
            for i in cs.disasm(pe.get_data(start,end-start),start)]
    report={'generated_utc':utc_now(),'sha256':sha256(raw),'selected_symbols':selected,'disassembly':rows}
    (RUN/'r11-first-reboot/loader-signature-disassembly.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({'selected_symbols':selected,'file':'loader-signature-disassembly.json'}))
    target=selected.get('ImgpValidateImageHash',{}).get('rva')
    if target is not None:
        for n,body in rows.items():
            for k,row in enumerate(body):
                if row['instruction']=='call '+hex(target):
                    print(json.dumps({'caller':n,'instructions':body[max(0,k-12):k+28]}))

if __name__=='__main__':main()
