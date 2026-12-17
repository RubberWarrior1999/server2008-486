"""Export exact byte changes from a reconstructed work directory as CSV.
XOR uses a zero-extended original; output lengths are defined by recovery.json.
Full custom assets and zero extension/truncation alone are not listed as byte runs.
"""
from recovery_common import *
import argparse,csv,io,struct,zipfile

def rva_at(raw,offset):
    if raw[:2]!=b'MZ':return ''
    pe=struct.unpack_from('<I',raw,0x3c)[0]
    if raw[pe:pe+4]!=b'PE\0\0':return ''
    count=struct.unpack_from('<H',raw,pe+6)[0]
    opt=struct.unpack_from('<H',raw,pe+20)[0]
    for i in range(count):
        p=pe+24+opt+i*40
        _,virtual,size,fileoffset=struct.unpack_from('<IIII',raw,p+8)
        if fileoffset<=offset<fileoffset+size:return hex(virtual+offset-fileoffset)
    return ''

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--work-dir',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();m=load_manifest();rows={}
    for image in m['images']:
        for op in image['operations']:
            spec=op['patch']
            context=f'{image["profile"]}:{image["wim"]}:{image["output_index"]}:{op["target"]}'
            row=rows.setdefault(spec['file'],{'spec':spec,'contexts':[],
                'path':a.work_dir/'patch-output'/spec['sha256']})
            row['contexts'].append(context)
    for rec in m['iso_files']:
        if 'patch' not in rec:continue
        spec=rec['patch'];rows.setdefault(spec['file'],{'spec':spec,'contexts':['DVD:'+rec['path']],
            'path':a.work_dir/'dvd'/rec['path'].lstrip('/')})
    count=0;index=[]
    with zipfile.ZipFile(a.output,'x',zipfile.ZIP_DEFLATED,compresslevel=9) as archive:
      with archive.open('byte-changes.csv','w',force_zip64=True) as entry:
       with io.TextIOWrapper(entry,encoding='utf-8',newline='') as stream:
        writer=csv.writer(stream)
        writer.writerow(['patch_id','file_offset','patched_pe_rva','xor_hex_zero_extended_original','patched_hex'])
        for patch_id,row in enumerate(rows.values()):
            spec=row['spec']
            if spec['kind']!='xor':continue
            index.append({'patch_id':patch_id,'contexts':row['contexts'],'patch':spec})
            packed=inside(spec['file']).read_bytes()
            if sha(packed)!=spec['compressed_sha256']:raise ValueError('Corrupt delta')
            delta=zlib.decompress(packed);raw=row['path'].read_bytes()
            if sha(raw)!=spec['sha256']:raise ValueError('Wrong reconstructed resource')
            # Fixed windows avoid millions of tiny runs and repeated long paths.
            for start in range(0,len(delta),64):
                end=min(start+64,len(delta))
                if not any(delta[start:end]):continue
                writer.writerow([patch_id,hex(start),rva_at(raw,start),delta[start:end].hex(),raw[start:end].hex()]);count+=1
      archive.writestr('patch-index.json',json.dumps(index,indent=2)+'\n')
      archive.writestr('LEEME.txt','Exact 64-byte windows containing changes. Zero XOR bytes are unchanged.\n'
        'RVA belongs to the first byte in the output PE section, when applicable.\n'
        'Input is zero-extended; final truncation/extension length is in patch-index.json.\n'
        'Use patch_id to join byte-changes.csv and patch-index.json.\n')
    print('Exported',count,'byte-change windows:',a.output)

if __name__=='__main__':main()
