"""Read-only identity and timer state of the current early BOOTMGR image."""
import argparse,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import REPORTS,utc_now
from kernel_progress import RUN,snapshot
import pefile

p=argparse.ArgumentParser();p.add_argument('--revision',choices=['r8','r9','r10','r11'],required=True)
p.add_argument('--component',choices=['bootmgr','winload'],default='bootmgr');args=p.parse_args()
ram,proof=snapshot(args.revision)
meta=json.loads((REPORTS/'etapa7-candidatos.json').read_text())['components'][args.component]
# r11 changes only the packed resource checksum: both loaded applications are r10.
payload_revision='r10' if args.revision=='r11' else args.revision
raw=(RUN/(f'bootmgr-app.pit-{payload_revision}.exe' if args.component=='bootmgr' else f'winload.pit-{payload_revision}.exe')).read_bytes()
expected=pefile.PE(data=raw,fast_load=True)
base=0x400000
if args.component=='winload':
    images=json.loads((RUN/f'{args.revision}-loaded-images.json').read_text())['guest_ram_candidates'][0]['physical_pe_headers']
    base=int(next(r for r in images if r['pdb_names']==['winload_prod.pdb'])['physical'],16)
assert ram[base:base+2]==b'MZ'
loaded=pefile.PE(data=ram[base:base+expected.OPTIONAL_HEADER.SizeOfImage],fast_load=True)
assert loaded.OPTIONAL_HEADER.SizeOfImage==expected.OPTIONAL_HEADER.SizeOfImage
assert loaded.OPTIONAL_HEADER.CheckSum==expected.OPTIONAL_HEADER.CheckSum
hooks={}
for name in ['verify_reload','crt','pair_mode3']:
    rva=int(meta['dual_labels'][name],16);length=10 if name=='pair_mode3' else 5
    assert ram[base+rva:base+rva+length]==expected.get_data(rva,length)
    hooks[name]=ram[base+rva:base+rva+length].hex()
state=base+int(meta['state_rva'],16)
if args.revision in ['r10','r11']:
    fix=json.loads((RUN/'pit-r10-components.json').read_text())
    for hook in next(r for r in fix['replacements'] if r['component']==args.component)['hooks']:
        site=int(hook['site'],16)
        assert ram[base+site:base+site+20].hex()==hook['after']
        hooks[hook['name']+'_r10']=hook['after']
words=list(struct.unpack_from('<16I',ram,state))
report={'observed_utc':utc_now(),'read_only':True,'pid':proof['pid'],'revision':args.revision,
    'component':args.component,'image_identity_checked':True,'bootmgr_identity_checked':args.component=='bootmgr',
    'size_image':hex(loaded.OPTIONAL_HEADER.SizeOfImage),
    'checksum':hex(loaded.OPTIONAL_HEADER.CheckSum),'hook_bytes':hooks,
    'state_address':hex(state),'paired_clock_state_dwords':words,
    'initialized':words[0]==1,'total_ticks':words[2]|words[3]<<32}
(RUN/f'{args.revision}-{args.component}-state.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
with (RUN/f'{args.revision}-{args.component}-state-history.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(report)+'\n')
print(json.dumps(report))
