"""Admission/rejection behavior on tiny source-tree fixtures; no media files."""
import tempfile
from common import *
import preflight_stage6 as plan
import lfh_candidate

def main():
    checks=[];meta=plan.candidates()
    for name,row in meta.items():
        assert sha256(Path(row['path']).read_bytes())==row['candidate_sha256']
    p=lfh_candidate.original_paths()[0];digest=sha256(p.read_bytes())
    r=plan.inventory([p],meta);assert r['components'][0]['action']=='eligible_byte_replacement'
    assert 'hal' in r['missing_roles'] and not r['eligible_for_byte_plan_only'];checks.append('real pinned ntdll admitted; incomplete set rejected')
    original_known=dict(plan.KNOWN)
    try:
        with tempfile.TemporaryDirectory(prefix='preflight6-',dir=PLAN/'ejecuciones') as folder:
            root=Path(folder);testmeta={};files={}
            for name,role in plan.NAMES.items():
                if role in files:continue
                data=('fixture-original-'+role).encode();target=('fixture-candidate-'+role).encode()
                file=root/name;file.write_bytes(data);files[role]=file
                testmeta[role]={'path':'not applied','candidate_sha256':sha256(target)};plan.KNOWN[sha256(data)]=role
            before={str(p):sha256(p.read_bytes()) for p in root.iterdir()}
            r=plan.expanded_tree(root,testmeta);assert r['eligible_for_byte_plan_only'] and not r['deployment_ready']
            assert all(sha256(Path(p).read_bytes())==v for p,v in before.items());checks.append('complete fixture byte plan remains deployment blocked and read-only')
            files['hal'].write_bytes(b'unknown build');r=plan.expanded_tree(root,testmeta)
            assert not r['eligible_for_byte_plan_only'] and r['rejections'];checks.append('unknown build rejected')
            files['hal'].write_bytes(b'fixture-candidate-hal');r=plan.expanded_tree(root,testmeta)
            assert r['eligible_for_byte_plan_only'] and any(x['action']=='already_exact_candidate' for x in r['components'])
            checks.append('exact candidate idempotence')
            opaque=root/'sources.wim';opaque.mkdir()
            # Empty directory is not a container and is not opened as one.
            r=plan.expanded_tree(root,testmeta);assert r['eligible_for_byte_plan_only']
            opaque.rmdir();opaque.write_bytes(b'opaque, not a WIM image')
            r=plan.expanded_tree(root,testmeta);assert not r['eligible_for_byte_plan_only'] and len(r['unopened_containers'])==1
            checks.append('opaque containers block completeness and are never parsed');opaque.unlink()
            pae=root/'ntkrnlpa.exe';pae.write_bytes(b'unsupported')
            r=plan.expanded_tree(root,testmeta);assert not r['eligible_for_byte_plan_only']
            checks.append('PAE variant requires review');pae.unlink()
            files['hal'].write_bytes(b'fixture-original-kernel');r=plan.expanded_tree(root,testmeta)
            assert not r['eligible_for_byte_plan_only'];checks.append('valid hash under wrong component role rejected')
    finally:plan.KNOWN.clear();plan.KNOWN.update(original_known)
    assert sha256(p.read_bytes())==digest
    # Non-media fixture files are deleted in the same scoped Python process.
    write_json('etapa6-pruebas-preflight.json',{'generated_utc':utc_now(),'status':'pass',
        'admission_rejection_cases':len(checks),'checks':checks,'real_source_unchanged':True,
        'media_image_or_disk_created':False,'fixture_container_named_wim_was_plain_text_only':True})
    print(json.dumps({'status':'pass','admission_rejection_cases':len(checks)}))

if __name__=='__main__':main()
