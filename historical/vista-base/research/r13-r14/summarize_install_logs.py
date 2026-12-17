"""Bounded summaries of non-atomic NTFS log reads; never print preallocated NULs."""
from common import *

proof=json.loads((ROOT/'trial-process.json').read_text());folder=ROOT/'retry'/f'logs-rc3-{proof["pid"]}'
out={'utc':now(),'pid':proof['pid'],'snapshot_atomic':False,'files':[]}
for name in ['p1-0-setupact.log','p1-1-setuperr.log','p1-4-setupapi.dev.log']:
    path=folder/name
    if not path.exists():continue
    raw=path.read_bytes();prefix=raw.split(b'\0',1)[0]
    # Active NTFS reads can end in an incomplete, unflushed record. Keep raw evidence,
    # but omit binary fragments from the user-facing diagnostic summary.
    lines=[line for line in prefix.decode('utf-8',errors='replace').splitlines() if '\ufffd' not in line and all(c.isprintable() or c=='\t' for c in line)]
    tail=[line[:280] for line in lines[-10:]]
    row={'name':name,'bytes':len(raw),'readable_prefix_bytes':len(prefix),'tail':tail}
    if 'setupapi' in name:
        row['sections_started']=sum(line.startswith('>>> ') for line in lines)
        row['sections_ended']=sum(line.startswith('<<< ') and 'Exit status' in line for line in lines)
    out['files'].append(row)
report('install-log-summary.json',out)
with (REPORTS/'install-log-summary-history.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(out)+'\n')
print(json.dumps(out))
