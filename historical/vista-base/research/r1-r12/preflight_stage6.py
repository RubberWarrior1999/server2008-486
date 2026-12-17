"""Read-only planner for already expanded Vista source trees.

Never mounts/opens media containers, replaces files or edits BCD/registry.
An eligible hash is only a byte-substitution plan, not servicing approval.
"""
import os,argparse
from common import *
import build_stage4 as stage4
import hal_486_tlb_candidate as hal
import vista_symbols as kernel
import lfh_candidate as ntdll

NAMES={'ntoskrnl.exe':'kernel','ntkrnlmp.exe':'kernel','hal.dll':'hal','halacpi.dll':'hal',
    'winload.exe':'winload','ntdll.dll':'ntdll','mcupdate_genuineintel.dll':'mcupdate','bootmgr':'bootmgr_packed'}
CONTAINERS={'.wim','.esd','.iso','.img','.vhd','.vhdx','.vmdk','.qcow2'}
KNOWN={kernel.KERNEL_SHA:'kernel',hal.SOURCE_SHA:'hal',stage4.WINLOAD_SHA:'winload',ntdll.SOURCE_SHA256:'ntdll',
    '582c8264dba6a2324b2d47bbf726adae52a3a45ae0bb2371b72209bb52331f23':'mcupdate',
    '2ade4419f61ebcfe6e5ebc74516fab76ffdeed1419d36f9c0744414aa32bf412':'bootmgr_packed'}
REQUIRED=set(NAMES.values())

def candidates():
    meta=json.loads((REPORTS/'etapa6-candidatos.json').read_text())['components'];out=dict(meta)
    packed=meta['bootmgr']['packed_bootmgr']
    out['bootmgr_packed']={**packed,'candidate_sha256':packed['sha256']}
    return out

def inventory(paths,meta):
    rows=[];unknown=[];present=set()
    for path in paths:
        name=path.name.lower();role=NAMES.get(name)
        if not role:
            if name in ['ntkrnlpa.exe','ntkrpamp.exe','halmacpi.dll']:
                unknown.append({'path':str(path),'reason':'unsupported PAE/APIC variant; selection/reachability must be reviewed'})
            continue
        size=path.stat().st_size
        if size>16*1024*1024:unknown.append({'path':str(path),'reason':'oversized component'});continue
        raw=path.read_bytes();digest=sha256(raw);target=meta[role]
        if digest==target['candidate_sha256']:action='already_exact_candidate'
        elif KNOWN.get(digest)==role:action='eligible_byte_replacement'
        else:action='reject_unknown_input';unknown.append({'path':str(path),'reason':'unrecognized component hash','sha256':digest})
        present.add(role)
        rows.append({'path':str(path),'role':role,'bytes':len(raw),'sha256':digest,'action':action,
            'candidate':target['path'],'candidate_sha256':target['candidate_sha256']})
    return {'components':rows,'rejections':unknown,'missing_roles':sorted(REQUIRED-present),
        'eligible_for_byte_plan_only':not unknown and REQUIRED<=present,
        'complete_setup_or_servicing_inventory_proven':False,'writes_to_sources':False}

def expanded_tree(root,meta):
    root=Path(root).resolve(strict=True)
    if not root.is_dir():raise ValueError('Expected an already expanded directory')
    files=[];opaque=[];skipped=[]
    for parent,dirs,names in os.walk(root,followlinks=False):
        for name in dirs[:]:
            p=Path(parent)/name
            if p.is_symlink() or p.is_junction():dirs.remove(name);skipped.append(str(p))
        for name in names:
            p=Path(parent)/name
            if p.is_symlink() or p.is_junction():skipped.append(str(p));continue
            if not p.resolve().is_relative_to(root):raise ValueError('Path escapes input tree')
            files.append(p)
            if len(files)>200000:raise ValueError('Tree limit reached')
            if p.suffix.lower() in CONTAINERS:opaque.append(str(p))
    report=inventory(files,meta)
    report.update({'root':str(root),'enumerated_files':len(files),'unopened_containers':opaque,'skipped_links':skipped})
    report['eligible_for_byte_plan_only'] &= not opaque and not skipped
    report['deployment_ready']=False
    report['deployment_blockers']=['Incomplete installation media/component-store identities and catalogs.',
        'Winload source is a historical installed capture, not proven pristine media.',
        'Actual guest BCD/unsigned-core acceptance and clean LFH A/B remain unvalidated.',
        'ACPI driver and full boot-driver/Setup consumers remain unavailable or unaudited.',
        'Real PIT sampling/ownership and MM/IRQ behavior require platform tests.']
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--root',type=Path,required=True)
    args=parser.parse_args();report=expanded_tree(args.root,candidates())
    write_json('etapa6-preflight-arbol.json',{'generated_utc':utc_now(),**report})
    print(json.dumps({k:report[k] for k in ['enumerated_files','eligible_for_byte_plan_only','deployment_ready','missing_roles']}))

if __name__=='__main__':main()
