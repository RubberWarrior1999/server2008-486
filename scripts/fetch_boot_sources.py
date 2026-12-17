"""Fetch the pinned corresponding upstream boot sources; no build/installation."""
from pathlib import Path
import argparse
import json
from build_dependencies import download


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--offline', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    manifest = json.loads((root / 'boot-sources/upstream.lock.json').read_text(encoding='utf-8'))
    for row in manifest['files']:
        print(download(row, args.directory.resolve(), args.offline))


if __name__ == '__main__':
    main()
