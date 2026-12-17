"""Complete source-WIM validation with official pinned wimlib; never extracts or writes WIMs."""
from pathlib import Path
import sys,subprocess,time,re,ctypes as C
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *

HERE=Path(__file__).resolve().parent
TOOLS=PLAN/'herramientas-etapa9'
BIN=TOOLS/'wimlib-1.14.5'
EXE=BIN/'wimlib-imagex.exe'
ARCHIVE=TOOLS/'wimlib-1.14.5-windows-x86_64-bin.zip'
TOOL_SHA='2f446d6fa3866582175f1a22a7be198eeee0aec7aba5b4e04ad25c99eae2d265'
EVIDENCE=PLAN/'evidencias'

def decode_output(data):
    try:return data.decode('utf-8-sig',errors='strict')
    except UnicodeDecodeError:return data.decode('cp'+str(C.WinDLL('kernel32').GetACP()),errors='strict')

def digest(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()

def run_small(args,name):
    result=subprocess.run([str(EXE),*args],capture_output=True,timeout=60)
    (EVIDENCE/('etapa9-'+name+'.stdout.txt')).write_bytes(result.stdout)
    (EVIDENCE/('etapa9-'+name+'.stderr.txt')).write_bytes(result.stderr)
    if result.returncode:raise RuntimeError(f'{name}: exit {result.returncode}: '+result.stderr.decode('utf-8',errors='replace'))
    return decode_output(result.stdout)

def main():
    if not __debug__:raise RuntimeError('Assertions must remain enabled')
    start=utc_now();started=time.monotonic()
    mount=json.loads((EVIDENCE/'etapa9-iso-mount.json').read_text(encoding='utf-8-sig'))
    inventory=json.loads((REPORTS/'etapa7-inventario-medios.json').read_text())
    assert digest(ARCHIVE)==TOOL_SHA
    version=run_small(['--version'],'wimlib-version');assert 'wimlib-imagex 1.14.5' in version
    files=[EXE,BIN/'libwim-15.dll'];tool_hashes={str(p.relative_to(PLAN)):digest(p) for p in files}
    previous={str(p):digest(p) for p in REPORTS.glob('*.json') if not p.name.startswith('etapa9-')}
    iso=Path(inventory['iso_path']);assert iso.stat().st_size==inventory['iso_bytes']
    before_iso=digest(iso);assert before_iso==inventory['iso_sha256']
    root=Path(mount['temporary_dos_drive']+'\\');assert not mount['temporary_dos_drive_removed']
    rows=[]
    for name in ['boot','install']:
        path=root/'sources'/f'{name}.wim';expected=inventory['wims'][name]
        assert path.stat().st_size==expected['bytes']
        header_text=run_small(['info',str(path),'--header'],name+'-header')
        header={k.strip():v.strip() for k,v in [line.split('=',1) for line in header_text.splitlines() if '=' in line]}
        assert int(header['Image Count'])==expected['image_count']
        assert int(header['Total Parts'])==int(header['Part Number'])==1
        assert 'COMPRESS_LZX' in header_text
        info=run_small(['info',str(path)],name+'-info')
        file_hash=digest(path);begin=utc_now();tic=time.monotonic()
        stdout=EVIDENCE/f'etapa9-{name}-verify.stdout.txt';stderr=EVIDENCE/f'etapa9-{name}-verify.stderr.txt'
        command=[str(EXE),'verify',str(path)]
        print(json.dumps({'phase':'verify_started','wim':name,'bytes':path.stat().st_size,'images':expected['image_count'],
            'integrity_table_present':int(header['Integrity Size'])>0}),flush=True)
        with stdout.open('wb') as out,stderr.open('wb') as err:
            process=subprocess.Popen(command,stdout=out,stderr=err,cwd=BIN)
            last=time.monotonic()
            while process.poll() is None:
                time.sleep(1)
                if time.monotonic()-last>=20:
                    tail=stdout.read_bytes()[-4096:].decode('utf-8',errors='replace')
                    lines=[x.strip() for x in re.split('[\r\n]+',tail) if x.strip()]
                    print(json.dumps({'phase':'verifying','wim':name,'seconds':round(time.monotonic()-tic,1),
                        'progress_tail':lines[-1] if lines else ''}),flush=True);last=time.monotonic()
                if time.monotonic()-tic>1800:
                    process.terminate();process.wait(timeout=30);raise TimeoutError('Bounded WIM verification timed out')
        log=decode_output(stdout.read_bytes());errors=decode_output(stderr.read_bytes())
        integrity=int(header['Integrity Size'])>0
        row={'wim':name,'path_during_verification':str(path),'bytes':expected['bytes'],'sha256':file_hash,
            'images_expected':expected['image_count'],'image_catalogs':expected['images'],'header':header,
            'command':command,'started_utc':begin,'ended_utc':utc_now(),'seconds':round(time.monotonic()-tic,2),
            'exit_code':process.returncode,'stdout_path':str(stdout),'stderr_path':str(stderr),
            'stdout_sha256':digest(stdout),'stderr_sha256':digest(stderr),'integrity_table_present':integrity,
            'integrity_table_checked':integrity and process.returncode==0,'all_image_metadata_and_file_data_verified':process.returncode==0,
            'verification_includes_non_pe_and_named_streams':process.returncode==0,
            'warning_text':errors.strip()}
        rows.append(row)
        if process.returncode:
            write_json('etapa9-verificacion-wim.json',{'status':'fail','started_utc':start,'ended_utc':utc_now(),'results':rows})
            raise RuntimeError(f'{name} integrity verification failed: {process.returncode}: {errors}')
        assert 'successfully verified' in log.lower(),log[-2048:]
        if not integrity:assert 'integrity' in (log+errors).lower()
        print(json.dumps({'phase':'verify_pass','wim':name,'seconds':row['seconds'],'integrity_table_present':integrity,
            'tail':log[-700:]}),flush=True)
    after_iso=digest(iso);assert after_iso==before_iso
    assert all(digest(p)==value for p,value in previous.items())
    assert {str(p.relative_to(PLAN)):digest(p) for p in files}==tool_hashes
    report={'generated_utc':utc_now(),'status':'complete_source_wim_verification_pass','started_utc':start,'ended_utc':utc_now(),
        'elapsed_seconds':round(time.monotonic()-started,2),'source_iso_path':str(iso),'source_iso_sha256_before':before_iso,
        'source_iso_sha256_after':after_iso,'source_iso_unchanged':True,'tool_version':version.strip(),
        'tool_archive_sha256':TOOL_SHA,'tool_archive_matches_author_checksum':True,'tool_binary_sha256':tool_hashes,
        'tool_source':'https://wimlib.net/downloads/wimlib-1.14.5-windows-x86_64-bin.zip',
        'author_checksum_source':'https://wimlib.net/forums/viewtopic.php?t=1133','results':rows,
        'wims_checked':2,'images_checked':sum(r['images_expected'] for r in rows),
        'verification_scope':['WIM header/blob-table/XML parsing','Every image metadata tree and required resource reference',
            'Decompression and SHA-1 verification of all file/stream data, including non-PE resources and named streams',
            'Whole-container integrity-table verification where a table exists'],
        'integrity_table_absent_is_not_checksum_mismatch':True,
        'previous_report_sha256_preserved':previous,'original_wims_extracted_copied_or_modified':False,
        'vm_iso_wim_or_hard_disk_created':False,'host_bcd_registry_or_trust_modified':False,
        'authenticity_of_a_microsoft_distribution_proven':False,'full_windows_boot_or_clean_install_validated':False,
        'limitations':['These are source ISO WIMs; no final patched WIM or ISO has been constructed or verified.',
            'Internal checksum consistency is not a Microsoft authenticity or boot-compatibility proof.',
            'If an optional integrity table is absent there is no stored raw-container table to compare; all file data is still checksummed.']}
    write_json('etapa9-verificacion-wim.json',report)
    print(json.dumps({'status':report['status'],'wims':2,'images':report['images_checked'],'elapsed_seconds':report['elapsed_seconds']}),flush=True)

if __name__=='__main__':main()
