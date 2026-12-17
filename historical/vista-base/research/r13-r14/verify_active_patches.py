"""Verify only immutable hook bytes through current Vista page tables."""
from common import *
from kernel_progress import snapshot
import pefile

def main():
    ram,proof=snapshot('r13');progress=json.loads((ROOT/'r13-progress.json').read_text());assert proof['pid']==progress['pid']
    directory=int(progress['page_directory'],16);base=int(progress['kernel_base'],16)
    def physical(va):
        u=lambda p:struct.unpack_from('<I',ram,p)[0]
        pde=u(directory+(va>>22)*4)
        if not pde&1:raise ValueError('PDE not resident')
        if pde&128:return (pde&0xffc00000)+(va&0x3fffff)
        pte=u((pde&0xfffff000)+((va>>12)&1023)*4)
        if not pte&1:raise ValueError('PTE not resident or INIT discarded')
        return (pte&0xfffff000)+(va&4095)
    def read(va,n):
        out=bytearray()
        while n:
            count=min(n,4096-(va&4095));pa=physical(va);out.extend(ram[pa:pa+count]);va+=count;n-=count
        return bytes(out)
    k=pefile.PE(str(ROOT/'bin/nt486krn.exe'));meta=json.loads((ROOT/'components.json').read_text())['components']['ntoskrnl.exe']
    checks=[(0x5957e,6),(meta['ci_policy']['site_rva'],5)]
    old=json.loads((PLAN/'ejecuciones/20261128-I486-advanced-first/direct-cx8-r6.json').read_text())
    checks += [(int(r['site'],16),r['length']) for r in old['changes']]
    kernel_checked=[];deferred=[]
    for rva,n in checks:
        try:actual=read(base+rva,n)
        except ValueError as error:deferred.append({'name':'kernel','rva':hex(rva),'reason':str(error)});continue
        assert actual==k.get_data(rva,n);kernel_checked.append(rva)
    assert 0x5957e in kernel_checked
    drivers=json.loads((ROOT/'direct-driver-components.json').read_text());verified=[]
    for d in drivers['components']:
        if not d['changes']:continue
        m=next((m for m in progress['modules'] if m['name'].lower()==d['name'].lower()),None)
        if not m:continue
        p=pefile.PE(d['path'])
        count=0
        for change in d['changes']:
            rva=int(change['site'],16);n=change['length']
            try:actual=read(m['base']+rva,n)
            except ValueError as error:deferred.append({'name':d['name'],'rva':hex(rva),'reason':str(error)});continue
            assert actual==p.get_data(rva,n);count+=1
        verified.append({'name':d['name'],'sites_checked':count,'total_sites':len(d['changes'])})
    result={'utc':now(),'pid':proof['pid'],'kernel_base':hex(base),'page_directory':hex(directory),'kernel_hooks_verified':len(kernel_checked),'drivers':verified,'deferred_nonresident':deferred,'snapshot_atomic':False,'guest_memory_modified':False}
    report('active-patches.json',result);print(json.dumps(result))

if __name__=='__main__':main()
