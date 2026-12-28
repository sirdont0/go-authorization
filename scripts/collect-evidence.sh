#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p evidence
for name in auth-service demo-orders-service demo-edge migrate-auth; do
  ./scripts/go.sh version -m "dist/$name" > "evidence/$name.buildinfo.txt"
  sh scripts/tool-env.sh ./.tools/bin/cyclonedx-gomod bin -json -output "evidence/$name.cdx.json" "dist/$name"
done
./scripts/verify-tools.sh > evidence/tool-versions.txt
python3 - <<'PY'
from pathlib import Path
import datetime, hashlib, json, platform
root = Path('.')
dirs = ['api','cmd','docs','gen','internal','scripts','sdk','deploy']
files = [p for d in dirs for p in Path(d).rglob('*') if p.is_file() and not p.is_symlink() and 'generated' not in p.parts and '__pycache__' not in p.parts and p.suffix not in ('.key','.p12','.pfx','.pyc')]
files += [p for p in root.glob('*.md') if p.is_file()]
files += [Path(x) for x in ('Makefile','go.mod','go.sum','tools.lock.yaml','buf.gen.yaml','.gitignore','.gitleaks.toml','.golangci.yml')]
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
manifest = {'created_at_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'platform':platform.platform(),'source_revision':'local workspace snapshot; no release commit attested',
            'scope':'source and rebuilt binary hashes; previous runtime reports are not automatically attributed to a new build',
            'source':{str(p):sha(p) for p in sorted(set(files))},
            'binaries':{str(p):sha(p) for p in sorted(Path('dist').iterdir()) if p.is_file()},
            'reports':{str(p):sha(p) for p in sorted(Path('evidence').iterdir()) if p.is_file() and p.name != 'manifest.json'}}
Path('evidence/manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print('PASS: local source/binary/report SHA-256 manifest; not signed release provenance')
PY
