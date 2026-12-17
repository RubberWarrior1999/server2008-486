"""Select a verified diagnostic medium after read-only empty-target samples."""
from pathlib import Path
import argparse
import hashlib
import json

RUN=Path(__file__).resolve().parents[2]/'ejecuciones/20261128-I486-advanced-first'
p=argparse.ArgumentParser();p.add_argument('revision',choices=['r6','r7','r8','r9','r10','r11']);args=p.parse_args()
report=json.loads((RUN/f'media-{args.revision}-integration.json').read_text())
assert report['status']==f'candidate_{args.revision}_integrated_and_verified'
assert all(w['integrity_verify']=='pass' for w in report['wims'])
assert report['boot_catalog_check']=='pass' and report['verified_payloads_both_namespaces']==729
with Path(report['output_iso']).open('rb') as source:
    assert hashlib.file_digest(source,'sha256').hexdigest()==report['output_sha256']
with (RUN/'disk.img').open('rb') as disk:
    for position in [0,10737377280,21473705984]:
        disk.seek(position);sample=disk.read(1048576)
        assert len(sample)==1048576 and not any(sample)
record=json.loads((RUN/'ejecucion.json').read_text(encoding='utf-8-sig'))
record['candidate_iso_path']=report['output_iso']
record['candidate_iso_sha256']=report['output_sha256']
record['media_revision']=args.revision+'-direct-kernel-cx8-cached-cpu'+('-compact-boot-wim' if args.revision in ['r7','r8','r9','r10','r11'] else '')+('-multi-edge-pit' if args.revision in ['r8','r9','r10','r11'] else '')+('-zero-boundary-retry' if args.revision in ['r9','r10','r11'] else '')+('-mode2-boundary-retry' if args.revision in ['r10','r11'] else '')+('-bootmgr-envelope-checksum' if args.revision=='r11' else '')
record['status']='prepared';record['phase']='verified_media_ready'
record['notes']='55 direct kernel CX8 sites; cached family>=5 and CX8 selects native, otherwise UP resident-RAM fallback. User/slow backend retained. Disk samples still empty. No guest-memory patches.'
(RUN/'ejecucion.json').write_text(json.dumps(record,indent=2),encoding='utf-8')
print(json.dumps({'revision':args.revision,'iso':report['output_iso'],'sha256':report['output_sha256'],'disk_samples_zero':True}))
