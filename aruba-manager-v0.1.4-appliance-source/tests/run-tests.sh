#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

python3 -m unittest -v tests/test_appliance.py
python3 -m compileall -q deployer/common deployer/linux appliance/files app/source/backend/app

for script in \
  appliance/*.sh \
  appliance/files/aruba-manager-firstboot \
  appliance/files/aruba-managerctl \
  proxmox/*.sh \
  signing/*.sh \
  packaging/*.sh \
  deployer/linux/*.sh; do
  bash -n "$script"
done

python3 - <<'PY'
from pathlib import Path
import json
import re

root = Path('.')
for path in sorted(root.rglob('*.json')):
    if any(part in {'__pycache__', 'build'} for part in path.parts):
        continue
    json.loads(path.read_text(encoding='utf-8'))
print('JSON syntax validation: passed')

p = Path('deployer/windows/Deploy-ArubaManager.ps1')
s = p.read_text(encoding='utf-8')
required = [
    'PVEAPIToken=',
    'release-manifest.sig',
    'Get-SignedJsonArtifact',
    'nodes/$node/apt/versions',
    'ciupgrade = 0',
    'ExpectedInstanceId',
    'instance_id = $instanceId',
    'token_secret must not be stored in an answer file',
    'Signed release artifact SHA-256 mismatch',
    'protection = 1',
    'Remove-PveContent',
    'AllowExpiredHostPolicy',
    'AllowNonRfc1918ManagementAddress',
    'ReparsePoint',
]
for item in required:
    assert item in s, item
for forbidden in (
    'ConvertFrom-SecureString',
    'Export-Clixml',
    'Invoke-Expression',
    'Start-Process powershell -Verb RunAs',
):
    assert forbidden not in s, forbidden

# Basic balanced delimiters outside PowerShell strings/comments. This is not a
# replacement for running the package under PowerShell during acceptance.
stack = []
pairs = {')': '(', ']': '[', '}': '{'}
state = 'code'
line = 1
i = 0
while i < len(s):
    c = s[i]
    n = s[i + 1] if i + 1 < len(s) else ''
    if c == '\n':
        line += 1
        if state == 'comment':
            state = 'code'
        i += 1
        continue
    if state == 'comment':
        i += 1
        continue
    if state == 'single':
        if c == "'":
            if n == "'":
                i += 2
                continue
            state = 'code'
        i += 1
        continue
    if state == 'double':
        if c == '`':
            i += 2
            continue
        if c == '"':
            state = 'code'
        i += 1
        continue
    if c == '#':
        state = 'comment'
        i += 1
        continue
    if c == "'":
        state = 'single'
        i += 1
        continue
    if c == '"':
        state = 'double'
        i += 1
        continue
    if c in '([{':
        stack.append((c, line))
    elif c in ')]}':
        assert stack and stack[-1][0] == pairs[c], (c, line, stack[-1:] if stack else None)
        stack.pop()
    i += 1
assert state == 'code' and not stack, (state, stack[-10:])
print('PowerShell static validation: passed')

workflow = Path('.github/workflows/build-appliance.yml').read_text(encoding='utf-8')
uses = re.findall(r'^\s*uses:\s*([^\s#]+)', workflow, flags=re.MULTILINE)
assert uses, 'workflow has no actions'
for action in uses:
    assert re.search(r'@[0-9a-f]{40}$', action), f'action is not pinned to a full commit SHA: {action}'
assert 'TRUSTED_SIGNING_CERTIFICATE_SHA256' in workflow
assert 'cat build/release/TRUSTED-SIGNING-CERTIFICATE-SHA256' not in workflow
assert 'self-hosted, linux, x64, aruba-appliance-builder' in workflow
print('Workflow static validation: passed')

build = Path('appliance/build-appliance.sh').read_text(encoding='utf-8')
for expected in (
    'gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg',
    'qemu-img check "$final_qcow"',
    'trivy rootfs',
    'virt-sparsify --compress',
    'aruba-manager-v${RELEASE}-oci-images.tar.zst',
    'sign-release.sh',
):
    assert expected in build, expected
assert 'curl | sh' not in build
assert 'docker.sock' not in build
print('Appliance build-pipeline static validation: passed')

api = Path('deployer/common/proxmox_api.py').read_text(encoding='utf-8')
assert api.index('connection.connect()', api.index('def request')) < api.index('connection.request(', api.index('def request'))
assert api.index('connection.connect()', api.index('def upload')) < api.index('putheader("Authorization"', api.index('def upload'))

bundle = Path('packaging/create-deployment-bundle.sh').read_text(encoding='utf-8')
assert 'ARUBA_RELEASE_CERT_SHA256' in bundle
assert 'out-of-band trusted channel' in bundle
assert 'cat "$release_dir/TRUSTED-SIGNING-CERTIFICATE-SHA256"' not in bundle

token = Path('proxmox/create-temporary-token.sh').read_text(encoding='utf-8')
assert 'deploy-$(date -u +%Y%m%d%H%M%S)-${random_suffix}' in token
assert '/root/aruba-manager-last-token.json' in token
assert 'pveum role modify' not in token
assert 'refusing to modify existing role' in token
assert '--allow-expired-policy' in token

revoke = Path('proxmox/revoke-temporary-token.sh').read_text(encoding='utf-8')
assert '/root/aruba-manager-last-token.json' in revoke

for required_file in (
    'appliance/files/20auto-upgrades',
    'appliance/files/52aruba-manager-unattended-upgrades',
    'packaging/create-source-package.sh',
    'BUILD-NOTES.md',
):
    assert Path(required_file).is_file(), required_file
print('v0.1.4 final control static validation: passed')
PY

(
  cd app/source
  ./scripts/verify.sh
)

echo "v0.1.4 source, application, appliance, deployer, and static security validation passed."
