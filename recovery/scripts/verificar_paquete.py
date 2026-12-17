"""Verify the frozen package inventory without needing an original ISO."""
from recovery_common import *
import zipfile

def main():
    inventory=json.loads((ROOT/'FILES-SHA256.json').read_text(encoding='utf-8'))
    for row in inventory['files']:
        path=inside(row['path'])
        if not path.is_file() or path.stat().st_size!=row['bytes'] or file_sha(path)!=row['sha256']:
            raise ValueError('Package mismatch: '+row['path'])
    for path in (ROOT/'fuentes-historicas').glob('*.zip'):
        with zipfile.ZipFile(path) as z:
            bad=z.testzip()
            if bad:raise ValueError('ZIP CRC failed: '+bad)
    print('PASS:',len(inventory['files']),'files verified; source ZIP CRC checks passed.')

if __name__=='__main__':main()
