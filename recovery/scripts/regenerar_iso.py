"""Rebuild Server 2008 Enterprise x86 r1/r2 from the exact original DVD.
Requires 64-bit Python 3.11+ on Windows; bundled pycdlib and wimlib are used.
No mounting, administrative deployment, compiler, or old workspaces required.
"""
from recovery_common import *
import argparse, io, os, shutil, struct, subprocess, sys, time
sys.path.insert(0,str(ROOT/'vendor'))
import pycdlib
from pycdlib import utils
from wim_reader import Wim
import iso_reproducible

class ServerIso(pycdlib.PyCdlib):
    def _joliet_name_and_parent_from_path(self,path):
        parts=utils.split_path(path);name=parts.pop()
        if len(name.decode('utf-8'))>103:raise ValueError('Joliet name too long')
        parent=self._find_joliet_record(b'/'+b'/'.join(parts))
        return name.decode('utf-8').encode('utf-16_be'),parent

def target_path(parent, relative):
    target=(parent/relative.lstrip('/')).resolve()
    if not target.is_relative_to(parent.resolve()):raise ValueError('Path traversal')
    target.parent.mkdir(parents=True,exist_ok=True)
    return target

def wim_command(args,work,label,commands=None):
    exe=Path(os.environ.get('S08_WIMLIB',str(ROOT/'tools/wimlib/wimlib-imagex.exe')))
    with (work/(label+'.log')).open('w',encoding='utf-8') as log:
        completed=subprocess.run([str(exe),*map(str,args)],input=commands,
            encoding='utf-8',stdout=log,stderr=subprocess.STDOUT)
    if completed.returncode:raise RuntimeError('wimlib failed; see '+str(work/(label+'.log')))

def expected_tree(image,revision):
    expected=dict(image['expected_resources_r1'])
    if revision=='r2':
        for op in image['operations']:
            if op.get('r2_only'):expected[op['target'].casefold()]=op['sha1']
    return expected

def verify_iso(output, manifest, payloads, result, work):
    readback=pycdlib.PyCdlib();readback.open(str(output))
    try:
        count=0
        for row in manifest['iso_files']:
            with readback.open_file_from_iso(joliet_path=row['joliet']) as stream:
                actual=hashlib.file_digest(stream,'sha256').hexdigest()
            expected=file_sha(payloads[row['path']]) if 'wim' in row else row['sha256']
            if actual!=expected:raise ValueError('ISO readback mismatch: '+row['path'])
            # The BIOS alias and long name must reference the same resource.
            a=readback.get_record(iso_path=row['iso9660'])
            b=readback.get_record(joliet_path=row['joliet'])
            if a.extent_location()!=b.extent_location() or a.data_length!=b.data_length:
                raise ValueError('ISO9660/Joliet alias mismatch: '+row['path'])
            count+=1
        record=readback.get_record(iso_path='/ACPIBOOT.CAT;1')
        # pycdlib catalog records are synthetic and cannot be opened as normal files.
        with output.open('rb') as stream:
            stream.seek(record.extent_location()*2048);catalog=stream.read(2048)
        if catalog[30:32]!=b'\x55\xaa' or sum(struct.unpack('<16H',catalog[:32]))&65535:
            raise ValueError('Invalid boot catalog checksum')
        if catalog[32:34]!=b'\x88\x04' or any(catalog[64:]):raise ValueError('Unexpected boot catalog entries')
        if struct.unpack_from('<I',catalog,40)[0]!=readback.get_record(iso_path='/BOOT/ACPIBOOT.IMG;1').extent_location():
            raise ValueError('Wrong boot image extent')
    finally:readback.close()
    result.update(status='pass',iso=str(output),iso_sha256=file_sha(output),iso_bytes=output.stat().st_size,
                  payloads_read_back=count,iso9660_joliet_aliases_verified=count,boot_catalog_valid=True,
                  historical_byte_identical_iso_expected=False,new_boot_test_performed=False)
    (work/'verification.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8',newline='\n')
    (output.with_suffix(output.suffix+'.sha256')).write_text(result['iso_sha256']+'  '+output.name+'\n',encoding='ascii')
    print('PASS:',output,'SHA256',result['iso_sha256'],flush=True)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--original',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--work-dir',type=Path,required=True)
    ap.add_argument('--revision',choices=('r1','r2'),default='r2')
    ap.add_argument('--check-only',action='store_true',help='Reconstruct and hash-check patches without creating WIM outputs or an ISO')
    ap.add_argument('--verify-only',action='store_true',help='Repeat final readback of an existing completed work directory and ISO')
    args=ap.parse_args();manifest=load_manifest()
    output=args.output.resolve();work=args.work_dir.resolve()
    if args.verify_only:
        result=json.loads((work/'verification.json').read_text(encoding='utf-8'))
        if result['revision']!=args.revision or len(result.get('images',[]))!=6 or len(result.get('wims',[]))!=4:
            raise ValueError('Expected six verified images and four completed WIMs')
        if result['source_sha256']!=manifest['source_iso']['sha256']:raise ValueError('Wrong verification source')
        for row in result['wims']:
            if file_sha(work/'wims'/row['profile']/(row['kind']+'.wim'))!=row['sha256']:
                raise ValueError('Completed WIM changed')
        payloads={row['path']:(work/'wims'/row['wim'][0]/(row['wim'][1]+'.wim') if 'wim' in row else work/'dvd'/row['path'].lstrip('/')) for row in manifest['iso_files']}
        verify_iso(output,manifest,payloads,result,work);return
    if output.exists() or work.exists():raise ValueError('Output and work directory must be new')
    if output.is_relative_to(ROOT) or work.is_relative_to(ROOT):raise ValueError('Keep generated files outside the recovery package')
    print('Verifying original DVD SHA-256...',flush=True)
    if file_sha(args.original)!=manifest['source_iso']['sha256']:raise ValueError('Wrong original ISO')
    work.mkdir(parents=True);output.parent.mkdir(parents=True,exist_ok=True)
    result={'revision':args.revision,'source_sha256':manifest['source_iso']['sha256'],
            'full_installation_validated':False,'images':[],'status':'building'}
    def save():
        (work/'verification.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8',newline='\n')
    save()
    iso=pycdlib.PyCdlib();iso.open(str(args.original))
    originals={}
    try:
        for kind in ('boot','install'):
            path=target_path(work/'originals',kind+'.wim')
            # Original Microsoft DVD is UDF-only.
            with path.open('xb') as stream:iso.get_file_from_iso_fp(stream,udf_path='/sources/'+kind+'.wim')
            if file_sha(path)!=manifest['source_wims'][kind]['sha256']:raise ValueError('Source WIM mismatch')
            originals[kind]=path
        payloads={}
        for row in manifest['iso_files']:
            if 'wim' in row:continue
            base=None
            if row.get('source_iso'):
                stream=io.BytesIO();iso.get_file_from_iso_fp(stream,udf_path=row['source_iso']);base=stream.getvalue()
            data=base if row.get('unchanged') else apply_patch(row['patch'],base)
            if sha(data)!=row['sha256']:raise ValueError('DVD payload mismatch: '+row['path'])
            path=target_path(work/'dvd',row['path']);path.write_bytes(data);payloads[row['path']]=path
    finally:iso.close()
    prepared={}
    for kind in ('boot','install'):
        with Wim(originals[kind]) as wim:
            for image in (i for i in manifest['images'] if i['wim']==kind):
                h=wim.image(image['source_index']);key=(image['profile'],kind,image['output_index'])
                operations=[]
                for op in image['operations']:
                    if op.get('r2_only') and args.revision=='r1':continue
                    base=wim.read(h,op['base_path'],limit=128*1024*1024) if op['base_path'] else None
                    data=apply_patch(op['patch'],base)
                    if hashlib.sha1(data).hexdigest()!=op['sha1']:raise ValueError('Resource SHA1 mismatch')
                    path=target_path(work/'patch-output',op['patch']['sha256']);path.write_bytes(data)
                    operations.append((op,path))
                prepared[key]=operations
                print('Patches verified:',key,len(operations),flush=True)
    helper=apply_patch(manifest['swap_helper'])
    (work/'Server2008-486-swap-256MB.img').write_bytes(helper);del helper
    result['all_patches_reconstructed_and_verified']=True;save()
    if args.check_only:
        result['status']='patches_verified_only';save();print('Patch check passed.',flush=True);return
    for profile in ('486','native'):
        for kind in ('boot','install'):
            print('Building',profile,kind,flush=True)
            target=target_path(work/'wims',f'{profile}/{kind}.wim');label=profile+'-'+kind
            if kind=='boot':shutil.copyfile(originals[kind],target)
            else:wim_command(['export',originals[kind],'2',target,'--compress=LZX','--check','--threads=2'],work,label+'-export')
            images=[i for i in manifest['images'] if i['profile']==profile and i['wim']==kind]
            for image in images:
                operations=prepared[(profile,kind,image['output_index'])]
                commands='\n'.join('add "'+p.as_posix()+'" "/'+op['target']+'"' for op,p in operations)+'\n'
                wim_command(['update',target,image['output_index'],'--check','--no-acls','--threads=2'],work,label+f'-{image["output_index"]}-update',commands)
            wim_command(['optimize',target,'--check','--threads=2'],work,label+'-optimize')
            wim_command(['verify',target],work,label+'-verify')
            with Wim(target) as wim:
                for image in images:
                    h=wim.image(image['output_index'])
                    actual={resource_key(r['path'],manifest.get('resource_path_masks',[])):r['sha1'] for r in wim.walk(h) if not r['attrs']&16}
                    expected=expected_tree(image,args.revision)
                    if actual!=expected:
                        differences=[p for p in sorted(set(actual)|set(expected)) if actual.get(p)!=expected.get(p)]
                        raise ValueError('Unexpected WIM resource changes: '+repr(differences[:30]))
                    for op,_ in prepared[(profile,kind,image['output_index'])]:
                        if sha(wim.read(h,op['target'],limit=128*1024*1024))!=op['patch']['sha256']:raise ValueError('WIM modified resource mismatch')
                    for keep in image['preserve']:
                        if sha(wim.read(h,keep['image_path'],limit=128*1024*1024))!=keep['sha256']:raise ValueError('Server preserved component mismatch')
                    if kind=='install':
                        xml=wim.xml(h)
                        if 'SERVERENTERPRISE' not in xml or 'SERVERSTANDARD' in xml:raise ValueError('Wrong edition')
                    result['images'].append({'profile':profile,'wim':kind,'index':image['output_index'],
                        'file_resources':len(actual),'all_resource_hashes_verified':True})
            result.setdefault('wims',[]).append({'profile':profile,'kind':kind,'bytes':target.stat().st_size,'sha256':file_sha(target)})
            for row in manifest['iso_files']:
                if row.get('wim')==[profile,kind]:payloads[row['path']]=target
            save();print('WIM verified:',profile,kind,flush=True)
    print('Mastering BIOS ISO...',flush=True)
    # Configure only after WIM operations; fixed time applies to mastering metadata.
    result['iso_dates']=iso_reproducible.configure(1242691200)
    mastered=ServerIso();mastered.new(interchange_level=3,joliet=3,
        vol_ident='S08_SOURCE_TEST' if args.revision=='r2' else 'S08_486_R1')
    dirs={}
    for row in manifest['iso_files']:
        ip=row['iso9660'].split('/')[1:-1];jp=row['joliet'].split('/')[1:-1]
        for depth in range(1,len(ip)+1):dirs['/'+'/'.join(ip[:depth])] = '/'+'/'.join(jp[:depth])
    for ip,jp in sorted(dirs.items(),key=lambda r:(r[0].count('/'),r[0])):mastered.add_directory(iso_path=ip,joliet_path=jp)
    for row in sorted(manifest['iso_files'],key=lambda r:r['path']):
        mastered.add_file(str(payloads[row['path']]),iso_path=row['iso9660'],joliet_path=row['joliet'])
    mastered.add_eltorito('/BOOT/ACPIBOOT.IMG;1',bootcatfile='/ACPIBOOT.CAT;1',
        joliet_bootcatfile='/ACPIBOOT.CAT',boot_load_size=1,boot_load_seg=0x7c0,
        boot_info_table=False,media_name='hdemul')
    mastered.write(str(output));mastered.close()
    verify_iso(output,manifest,payloads,result,work)

if __name__=='__main__':main()
