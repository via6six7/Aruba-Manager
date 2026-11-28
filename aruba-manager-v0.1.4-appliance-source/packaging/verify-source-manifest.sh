#!/usr/bin/env bash
set -euo pipefail
root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
manifest="${2:-$root/SOURCE-MANIFEST.sha256}"
root="$(cd "$root" && pwd)"
[[ -s "$manifest" ]] || { echo "source manifest not found: $manifest" >&2; exit 1; }

python3 - "$root" "$manifest" <<'PY'
from pathlib import Path, PurePosixPath
import hashlib, re, sys
root=Path(sys.argv[1]); manifest=Path(sys.argv[2])
line_re=re.compile(r'^([0-9a-f]{64})  (.+)$')
listed={}
for number,line in enumerate(manifest.read_text(encoding='utf-8').splitlines(),1):
    match=line_re.fullmatch(line)
    if not match: raise SystemExit(f'malformed source manifest line {number}')
    digest,name=match.groups(); p=PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts or not p.parts:
        raise SystemExit(f'unsafe source manifest path: {name}')
    if name in listed: raise SystemExit(f'duplicate source manifest path: {name}')
    listed[name]=digest

excluded_parts={'.git','build','__pycache__','.pytest_cache'}
def excluded(path: Path) -> bool:
    rel=path.relative_to(root)
    if any(part in excluded_parts for part in rel.parts): return True
    rel_s=rel.as_posix()
    if rel_s.startswith('app/source/secrets/') or rel_s.startswith('app/source/security/reports/'):
        return True
    return rel.as_posix()=='SOURCE-MANIFEST.sha256' or path.name=='.env' or path.suffix=='.pyc'

actual={}
for path in root.rglob('*'):
    if excluded(path): continue
    rel=path.relative_to(root).as_posix()
    if path.is_symlink(): raise SystemExit(f'symbolic link is prohibited: {rel}')
    if path.is_dir(): continue
    if not path.is_file(): raise SystemExit(f'non-regular source entry is prohibited: {rel}')
    h=hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda:handle.read(1024*1024),b''): h.update(chunk)
    actual[rel]=h.hexdigest()

missing=sorted(set(listed)-set(actual))
extra=sorted(set(actual)-set(listed))
wrong=sorted(name for name in set(actual)&set(listed) if actual[name]!=listed[name])
if missing: raise SystemExit('manifest files missing: '+', '.join(missing[:20]))
if extra: raise SystemExit('unlisted source files present: '+', '.join(extra[:20]))
if wrong: raise SystemExit('source SHA-256 mismatch: '+', '.join(wrong[:20]))
print(f'Source package manifest verified ({len(listed)} files).')
PY
