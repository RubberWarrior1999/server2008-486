"""Vista-specific inventory and PDBs for the generic tested CAS detour builder."""
from stage2lib import *
from driver_cas import build_driver
import symbols as sy

def main():
    audit=json.loads((REPORTS/'r12-all-PE-audit.json').read_text());assert audit['status']=='complete'
    drivers=[r for r in audit['components'] if r.get('mode')=='driver' and any(s['category']=='cmpxchg8b' for s in r['sites'])]
    folder=ROOT/'drivers';folder.mkdir(exist_ok=True);results=[]
    for row in drivers:
        source=Path(row['extracted_source']);raw=source.read_bytes();assert sha(raw)==row['sha256']
        sites=[s for s in row['sites'] if s['category']=='cmpxchg8b'];pe=pefile.PE(data=raw)
        name=Path(row['locations'][0]['path'].replace('\\','/')).name
        imports={i.name for d in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]) for i in d.imports}
        reason='MmPageEntireDriver overrides residency; retain kernel #UD backend' if b'MmPageEntireDriver' in imports else 'Low-alignment PE retained unchanged' if pe.OPTIONAL_HEADER.SectionAlignment<4096 else None
        report_name='symbols-v13-'+source.name+'.json';symbol_path=REPORTS/report_name
        if reason:result=None;meta={'changes':[],'deferred':[dict(s,reason=reason) for s in sites]}
        else:
            if not symbol_path.exists():
                try:sy.collect('v13-'+source.name,source)
                except Exception as error:reason='No exact public PDB: '+str(error)
            if reason:result=None;meta={'changes':[],'deferred':[dict(s,reason=reason) for s in sites]}
            else:result,meta=build_driver(raw,sites,json.loads(symbol_path.read_text()))
        output=folder/source.name
        if result is not None:output.write_bytes(result)
        results.append({'name':name,'source':str(source),'source_sha256':sha(raw),'path':str(output) if result else None,
            'sha256':sha(result) if result else None,'bytes':len(result) if result else 0,'locations':row['locations'],
            'symbol_report':str(symbol_path) if symbol_path.exists() else None,**meta})
        record('direct-driver-components.json',{'status':'building','components':results})
        print(json.dumps({'driver':name,'direct':len(meta['changes']),'fallback':len(meta['deferred'])}),flush=True)
    record('direct-driver-components.json',{'status':'built','target':'Vista SP2 x86','generated_utc':now(),'components':results,
        'total_direct_sites':sum(len(r['changes']) for r in results),'total_fallback_sites':sum(len(r['deferred']) for r in results),
        'boot_validated':False,'Windows7_binary_offsets_used':False})

if __name__=='__main__':main()
