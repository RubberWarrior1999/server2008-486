"""Return block-exit on a CMPXCHG8B abort, preserving all successful paths."""
from pathlib import Path
import sys,tarfile,difflib
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent/'engine-comparison'
def main():
    manifest=json.loads((HERE/'source-identity.json').read_text());archive=pinned_file(manifest['archive'],manifest['archive_sha256'])
    relative='src/cpu/x86_ops_atomic.h';source=HERE/'86Box-6.0'/relative
    with tarfile.open(archive,'r:gz') as tar:original=tar.extractfile('86Box-6.0/'+relative).read()
    start=original.index(b'static int\nopCMPXCHG8B_a16(');end=original.index(b'\n#endif',start)
    before=original[start:end];pattern=b'if (cpu_state.abrt)\n        return 0;'
    assert before.count(pattern)==4
    after=before.replace(pattern,b'if (cpu_state.abrt)\n        return 1;')
    candidate=original[:start]+after+original[end:]
    assert len(candidate)==len(original) and sum(a!=b for a,b in zip(original,candidate))==4
    current=source.read_bytes();assert current in (original,candidate)
    source.write_bytes(candidate)
    diff=''.join(difflib.unified_diff(original.decode().splitlines(True),candidate.decode().splitlines(True),fromfile='a/'+relative,tofile='b/'+relative))
    write_once(HERE/'cmpxchg8b-abort.patch',diff.encode())
    report={'status':'candidate_requires_runtime_validation','source':str(source),'original_sha256':hashlib.sha256(original).hexdigest(),'patched_sha256':digest(source),
      'changed_source_bytes':4,'functions':['opCMPXCHG8B_a16','opCMPXCHG8B_a32'],
      'change':'Return 1 instead of 0 on read/write abort so the generated instruction-call dispatcher exits the block',
      'normal_success_and_compare_failure_paths_unchanged':True,
      'evidence':'Standalone probe: legacy EAX=DEADBEEF and EIP=7D4F on #PF; interpreter EAX=11223344 and EIP=7D46 at CMPXCHG8B'}
    (HERE/'cmpxchg8b-abort-fix.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');print(json.dumps(report,indent=2))
if __name__=='__main__':main()
