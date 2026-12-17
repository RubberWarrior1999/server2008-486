"""Read-only fixed-SP2 guard, with explicit reapply to registered expanded research trees.

Does not mount images, open disks, call servicing tools, or edit a live system.
"""
from pathlib import Path,PureWindowsPath
import sys,os,argparse,tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import *

POLICY=REPORTS/'etapa8-perfil-servicing.json'
MARKER='.vista486-offline-tree.json'

def load_policy():
    policy=json.loads(POLICY.read_text());assert policy['status']=='fixed_sp2_profile_prepared'
    return policy

def checked_root(value):
    original=Path(value).absolute()
    if not original.is_dir() or original.is_symlink() or original.is_junction():raise ValueError('A real expanded research directory is required')
    root=original.resolve(strict=True)
    if not root.is_relative_to(PLAN.resolve()) or root==PLAN.resolve():raise ValueError('Root must be a separate directory inside this experiment')
    top=root.relative_to(PLAN.resolve()).parts[0].lower()
    if top.startswith(('fuentes','candidatos','.')) or top in ['implementacion','evidencias','scripts','referencias','matrices']:
        raise ValueError('Sources, candidates, code and evidence cannot be used as mutable trees')
    return root

def target_path(root,relative):
    p=PureWindowsPath(relative)
    if p.is_absolute() or p.drive or not p.parts or any(x in ['.','..'] or ':' in x or x.endswith((' ','.')) for x in p.parts):
        raise ValueError('Unsafe tree-relative path')
    path=root.joinpath(*p.parts)
    if not path.resolve().is_relative_to(root):raise ValueError('Path escapes the research tree')
    current=root
    for part in p.parts:
        current=current/part
        try:attrs=current.lstat().st_file_attributes
        except FileNotFoundError:continue
        if attrs&0x400:raise ValueError('Reparse points are not admitted')
    return path

def digest(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()

def scan(value,profile,policy=None):
    policy=policy or load_policy();root=checked_root(value)
    if profile not in ['boot:1','boot:2','install:1','iso:0']:raise ValueError('Unsupported tree profile')
    operations=[r for r in policy['operations'] if r['profile']==profile]
    preserve=[r for r in policy['preserve'] if r['profile']==profile]
    assert operations
    rows=[];errors=[];changes=[];seen=set()
    for row in operations:
        relative=row['image_path'];key=relative.lower()
        if key in seen:raise ValueError('Conflicting operation path')
        seen.add(key);path=target_path(root,relative)
        actual=digest(path) if path.is_file() else None
        allowed=(actual is None and row.get('absent_allowed',False)) or actual in row['admitted_sha256']
        reason=None
        if not allowed:
            reason='legacy_active_component' if actual in policy['known_legacy_hashes'] else 'missing_required_file' if actual is None else 'unknown_active_component'
            errors.append({'path':relative,'reason':reason,'actual_sha256':actual})
        desired=Path(row['desired_path']).resolve()
        if not desired.is_relative_to(PLAN.resolve()) or digest(desired)!=row['desired_sha256']:
            raise ValueError('Desired input failed its exact hash admission')
        item={**row,'actual_sha256':actual,'admitted':bool(allowed),'already_desired':actual==row['desired_sha256']}
        rows.append(item)
        if allowed and actual!=row['desired_sha256']:changes.append(item)
    for row in preserve:
        relative=row['image_path'];key=relative.lower()
        if key in seen:raise ValueError('Conflicting preserved path')
        seen.add(key);path=target_path(root,relative);actual=digest(path) if path.is_file() else None
        if actual!=row['sha256']:errors.append({'path':relative,'reason':'preservation_mismatch','actual_sha256':actual})
    pending=target_path(root,'Windows\\WinSxS\\pending.xml')
    if pending.exists():errors.append({'path':'Windows\\WinSxS\\pending.xml','reason':'pending_cbs_work'})
    marker=target_path(root,MARKER);registered=False
    if marker.exists():
        if marker.stat().st_size>65536:raise ValueError('Unexpected marker size')
        registered=json.loads(marker.read_text())=={'schema':1,'profile':profile,'policy_sha256':digest(POLICY),
            'source_iso_sha256':policy['source_iso_sha256'],'expanded_research_tree_only':True}
    return {'root':str(root),'profile':profile,'admitted':not errors,'already_prepared':not errors and not changes,
        'registered':registered,'operations_checked':len(rows),'preserved_paths_checked':len(preserve),
        'changes':changes,'errors':errors,'full_boot_or_servicing_acceptance':False}

def register(value,profile):
    policy=load_policy();state=scan(value,profile,policy)
    if not state['admitted']:raise ValueError('Tree admission failed; registration refused')
    root=Path(state['root']);marker=target_path(root,MARKER)
    if marker.exists() and not state['registered']:raise ValueError('A different registration already exists')
    content={'schema':1,'profile':profile,'policy_sha256':digest(POLICY),'source_iso_sha256':policy['source_iso_sha256'],
        'expanded_research_tree_only':True}
    marker.write_text(json.dumps(content,indent=2)+'\n',encoding='utf-8')
    return scan(root,profile,policy)

def apply(value,profile):
    state=scan(value,profile)
    if not state['admitted'] or not state['registered']:raise ValueError('Only fully admitted registered research trees can be changed')
    root=Path(state['root']);staged=[]
    try:
        # Admit every target before writing; stage all payloads before replacing any target.
        for row in state['changes']:
            target=target_path(root,row['image_path'])
            if not target.parent.is_dir():raise ValueError('Expected existing destination directory')
            data=Path(row['desired_path']).read_bytes();assert sha256(data)==row['desired_sha256']
            with tempfile.NamedTemporaryFile(dir=target.parent,prefix='.v486-',suffix='.tmp',delete=False) as out:
                temporary=Path(out.name);staged.append((temporary,target,row));out.write(data)
            assert digest(temporary)==row['desired_sha256']
        for _,target,row in staged:
            current=digest(target) if target.is_file() else None
            if current!=row['actual_sha256']:raise ValueError('Tree changed after admission')
        for temporary,target,row in staged:
            target_path(root,row['image_path']);os.replace(temporary,target)
        result=scan(root,profile);assert result['already_prepared']
        return result
    finally:
        for temporary,_,_ in staged:
            if temporary.exists():
                assert temporary.resolve().is_relative_to(root)
                temporary.unlink()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True);parser.add_argument('--profile',required=True,choices=['boot:1','boot:2','install:1','iso:0'])
    actions=parser.add_mutually_exclusive_group();actions.add_argument('--register',action='store_true');actions.add_argument('--apply',action='store_true')
    args=parser.parse_args();result=(apply if args.apply else register if args.register else scan)(args.root,args.profile)
    write_json('etapa8-verificacion-arbol.json',{'generated_utc':utc_now(),**result})
    print(json.dumps({k:result[k] for k in ['profile','admitted','already_prepared','registered','operations_checked','preserved_paths_checked','errors']}))
    if not result['admitted']:raise SystemExit(2)

if __name__=='__main__':main()
