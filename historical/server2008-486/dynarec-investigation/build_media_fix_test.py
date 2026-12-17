"""Build an isolated native Setup-media locator candidate from the frozen r1 map."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent/'media-fix'
def main():
    patch=json.loads((HERE/'source-lookup-patch.json').read_text())
    candidate=pinned_file(patch['path'],patch['sha256'])
    built=json.loads((REPORTS/'r1-wim-build.json').read_text())
    original=next(r for r in built['wims'] if r['profile']=='native' and r['wim']=='boot')
    source=pinned_file(original['path'],original['sha256']);target=HERE/'native-source-boot.wim'
    if target.exists():
        record=json.loads((HERE/'source-fix-wim.json').read_text());pinned_file(target,record['sha256'])
        assert record['candidate_sha256']==patch['sha256'] and record['status']=='pass'
    else:
        shutil.copyfile(source,target)
        for index in sorted({op['index'] for op in patch['operations']}):
            paths=[op['path'] for op in patch['operations'] if op['index']==index]
            with wim_read.Wim(source) as w:
                h=w.image(index)
                for path in paths:assert hashlib.sha256(w.read(h,path)).hexdigest()==patch['source_sha256']
            script='\n'.join('add "'+candidate.as_posix()+'" "/'+p.replace('\\','/')+'"' for p in paths)+'\n'
            wim_command(['update',target,index,'--check','--no-acls','--threads=2'],f'source-fix-boot-{index}',script)
        wim_command(['optimize',target,'--check','--threads=2'],'source-fix-optimize')
        wim_command(['verify',target],'source-fix-verify')
        with wim_read.Wim(target) as w:
            for op in patch['operations']:assert hashlib.sha256(w.read(w.image(op['index']),op['path'])).hexdigest()==patch['sha256']
        record={'status':'pass','path':str(target),'sha256':digest(target),'candidate_sha256':patch['sha256'],'original_boot_sha256':original['sha256']}
        (HERE/'source-fix-wim.json').write_text(json.dumps(record,indent=2)+'\n',encoding='utf-8')
    spec=importlib.util.spec_from_file_location('s08_master_source_fix',ROOT/'master_iso.py')
    master=importlib.util.module_from_spec(spec);spec.loader.exec_module(master)
    release=json.loads((REPORTS/'r1-ISO.json').read_text());files=[]
    for row in release['verified_files']:
        p=target if row['path'].lower()=='/nativex/boot.wim' else pinned_file(row['local_source'],row['sha256'])
        files.append({**row,'file':str(p),'sha256':digest(p)})
    sys.path.insert(0,str(WORK/'windows7-486'))
    from iso_reproducible import configure
    configure(1242691200)
    iso=master.ServerIso();iso.new(interchange_level=3,joliet=3,vol_ident='S08_SOURCE_TEST')
    import posixpath
    directories={}
    for row in files:
        a,b=posixpath.dirname(row['iso9660']),posixpath.dirname(row['joliet'])
        while a!='/':directories[a]=b;a,b=posixpath.dirname(a),posixpath.dirname(b)
    for a,b in sorted(directories.items(),key=lambda p:(p[0].count('/'),p[0])):iso.add_directory(iso_path=a,joliet_path=b)
    for row in sorted(files,key=lambda r:r['path']):iso.add_file(row['file'],iso_path=row['iso9660'],joliet_path=row['joliet'])
    iso.add_eltorito('/BOOT/ACPIBOOT.IMG;1',bootcatfile='/ACPIBOOT.CAT;1',joliet_bootcatfile='/ACPIBOOT.CAT',boot_load_size=1,boot_load_seg=0x7c0,boot_info_table=False,media_name='hdemul')
    output=HERE/'Server2008-native-source-test.iso';assert not output.exists()
    iso.write(str(output),blocksize=1024*1024);iso.close()
    check=pycdlib.PyCdlib();check.open(str(output))
    for row in files:
        with check.open_file_from_iso(joliet_path=row['joliet']) as stream:assert hashlib.file_digest(stream,'sha256').hexdigest()==row['sha256']
    check.close()
    result={'status':'pass','ISO':str(output),'sha256':digest(output),'bytes':output.stat().st_size,'only_ISO_payload_changed':'/NATIVEX/boot.wim','verified_files':len(files),'experimental':True}
    (HERE/'media-fix-ISO.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result),flush=True)
if __name__=='__main__':main()
