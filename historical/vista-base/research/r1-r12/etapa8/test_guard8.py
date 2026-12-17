"""Real PE/metadata tree tests: admission, exact reapply, downgrade rejection and hard links."""
from pathlib import Path
import sys,shutil,tempfile,os,copy
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *
import guard8 as g

def snapshot(root):
    return {str(p.relative_to(root)):g.digest(p) for p in root.rglob('*') if p.is_file()}

def fill(root,profile,policy):
    for row in policy['operations']:
        if row['profile']!=profile or row.get('absent_allowed'):continue
        target=root.joinpath(*Path(row['image_path']).parts);target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(row['source_path'],target)
    for row in policy['preserve']:
        if row['profile']!=profile:continue
        target=root.joinpath(*Path(row['image_path']).parts);target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(row['source_path'],target)

def refused(root,profile):
    before=snapshot(root)
    try:g.apply(root,profile)
    except ValueError:pass
    else:raise AssertionError('Unsafe reapply was accepted')
    assert snapshot(root)==before

def main():
    policy=g.load_policy();parent=PLAN/'pruebas-etapa8';parent.mkdir(exist_ok=True);results=[]
    with tempfile.TemporaryDirectory(prefix='guard-',dir=parent) as temp:
        owned=Path(temp).resolve();root=owned/'install';root.mkdir();fill(root,'install:1',policy)
        before=snapshot(root);state=g.scan(root,'install:1');assert state['admitted'] and not state['already_prepared']
        assert snapshot(root)==before;refused(root,'install:1')
        g.register(root,'install:1');g.apply(root,'install:1');assert g.scan(root,'install:1')['already_prepared']
        prepared=snapshot(root)
        assert g.apply(root,'install:1')['already_prepared'] and snapshot(root)==prepared
        results.append({'case':'baseline_prepare_idempotence_and_default_read_only','pass':True})
        for row in policy['legacy_decisions']:
            active={'winload':'Windows\\System32\\winload.exe','packed_bootmgr':'Windows\\Boot\\PCAT\\bootmgr',
                    'hal':'Windows\\System32\\halacpi.dll','acpi':'Windows\\System32\\drivers\\acpi.sys'}[row['component']]
            path=g.target_path(root,active);saved=path.read_bytes();path.write_bytes(Path(row['source_path']).read_bytes())
            state=g.scan(root,'install:1');assert not state['admitted']
            assert any(x['reason']=='legacy_active_component' for x in state['errors']),state['errors']
            refused(root,'install:1');path.write_bytes(saved)
            results.append({'case':'legacy_promotion_rejected','source_path':row['image_path'],'active_path':active,'pass':True})
        ci=g.target_path(root,'Windows\\System32\\ci.dll');saved=ci.read_bytes();ci.write_bytes(saved+b'unknown')
        assert any(x['reason']=='unknown_active_component' for x in g.scan(root,'install:1')['errors'])
        refused(root,'install:1');ci.write_bytes(saved);results.append({'case':'unknown_component_rejected_without_writes','pass':True})
        preserved=next(r for r in policy['preserve'] if r['reason']=='unmodified_component_package_or_inf_metadata')
        path=g.target_path(root,preserved['image_path']);saved=path.read_bytes();path.write_bytes(saved+b'changed')
        assert any(x['reason']=='preservation_mismatch' for x in g.scan(root,'install:1')['errors'])
        refused(root,'install:1');path.write_bytes(saved);results.append({'case':'changed_signed_metadata_rejected','pass':True})
        pending=g.target_path(root,'Windows\\WinSxS\\pending.xml');pending.write_bytes(b'<PendingOperations/>')
        assert any(x['reason']=='pending_cbs_work' for x in g.scan(root,'install:1')['errors'])
        refused(root,'install:1');pending.unlink();results.append({'case':'pending_cbs_work_rejected','pass':True})
        # An original SP2 file restored by repair is eligible for exact reapply.
        row=next(r for r in policy['operations'] if r['profile']=='install:1' and r['image_path'].lower()=='windows\\system32\\ntdll.dll')
        path=g.target_path(root,row['image_path']);shutil.copyfile(row['source_path'],path)
        assert g.scan(root,'install:1')['admitted'] and not g.scan(root,'install:1')['already_prepared']
        g.apply(root,'install:1');assert g.digest(path)==row['desired_sha256']
        results.append({'case':'exact_sp2_restoration_reapplied','pass':True})
        # Breaking a destination hard link must leave the other link's original bytes intact.
        sentinel=owned/'outside-link-original.dll';shutil.copyfile(row['source_path'],sentinel)
        path.unlink();os.link(sentinel,path);assert path.stat().st_nlink==2
        g.apply(root,'install:1');assert g.digest(sentinel)==row['source_sha256'] and g.digest(path)==row['desired_sha256']
        results.append({'case':'atomic_replace_preserves_other_hard_link','pass':True})
        # Every original HAL copy destination collides with canonical names, not the two private aliases.
        native=json.loads((REPORTS/'etapa8-pruebas-nombres-privados.json').read_text())['inf_results']
        originals=json.loads((REPORTS/'etapa7-inventario-medios.json').read_text())['core_copies']
        aliases={r['name']:r['sha256'] for r in policy['aliases'].values()}
        saved={n:(root/'Windows/System32'/n).read_bytes() for n in ['hal.dll','halacpi.dll','halmacpi.dll']}
        for inf in native:
            folder=str(Path(inf['image_path']).parent)
            for field in inf['fields']:
                source=next(r for r in originals if r['wim']=='install' and r['index']==1 and r['image_path'].lower()==(folder+'\\'+field['source']).lower())
                shutil.copyfile(source['path'],root/'Windows/System32'/field['destination'])
            assert all(g.digest(root/'Windows/System32'/name)==digest for name,digest in aliases.items())
            for name,data in saved.items():(root/'Windows/System32'/name).write_bytes(data)
        results.append({'case':'six_inf_copy_sequences_leave_private_kernel_and_hal_intact','pass':True,'sequences':len(native)})
        for relative in ['..\\escape','C:\\Windows\\System32\\x','Windows\\System32\\ntdll.dll:stream','Windows\\bad.\\x']:
            try:g.target_path(root,relative)
            except ValueError:pass
            else:raise AssertionError(relative)
        results.append({'case':'traversal_drive_ads_and_normalization_rejected','pass':True})
        # A real junction must not redirect a guarded target outside the tree.
        junction=root/'redirect';destination=owned/'external';destination.mkdir();(destination/'sentinel.txt').write_text('unchanged')
        import subprocess
        quote=lambda p:"'"+str(p).replace("'","''")+"'"
        command='New-Item -ItemType Junction -Path '+quote(junction)+' -Target '+quote(destination)+' | Out-Null'
        subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',command],check=True,capture_output=True)
        try:
            try:g.target_path(root,'redirect\\sentinel.txt')
            except ValueError:pass
            else:raise AssertionError('Junction admitted')
            assert (destination/'sentinel.txt').read_text()=='unchanged'
        finally:os.rmdir(junction)
        results.append({'case':'actual_junction_escape_rejected','pass':True})
        assert g.scan(root,'install:1')['already_prepared']
        # Separate boot/ISO fixtures verify the profile-specific operation sets.
        for profile in ['boot:1','boot:2','iso:0']:
            tree=owned/profile.replace(':','-');tree.mkdir();fill(tree,profile,policy)
            g.register(tree,profile);assert g.apply(tree,profile)['already_prepared']
            results.append({'case':'profile_prepare','profile':profile,'pass':True})
        logical=sum(p.stat().st_size for p in owned.rglob('*') if p.is_file())
        assert owned.is_relative_to(parent.resolve()) and not owned.is_junction()
        assert not any(p.is_symlink() or p.is_junction() for p in owned.rglob('*'))
        # TemporaryDirectory removes only this task-owned expanded fixture, never a disk image.
    write_json('etapa8-pruebas-guardia.json',{'generated_utc':utc_now(),'status':'pass','cases':len(results),'results':results,
        'fixture_peak_retained_logical_bytes':logical,'temporary_expanded_pe_fixtures_removed':True,
        'actual_cbs_sfc_pnp_or_boot_executed':False,'disk_vm_iso_or_wim_created':False,
        'limitations':['Copy sequences use real source bytes and native-parsed INF destinations; Windows PnP/CBS transactions do not execute.',
            'Reapply is per-file atomic, not a multi-file or power-loss transaction. Interrupted preparation requires another guard pass.',
            'The tool operates on registered expanded preparation trees, not a running installation or mounted disk.']})
    print(json.dumps({'status':'pass','cases':len(results),'temporary_fixtures_removed':True,'fixture_bytes':logical}))

if __name__=='__main__':main()
