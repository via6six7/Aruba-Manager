"""Security-oriented, non-secret site-profile validation for the Aruba v0.1.4 deployer.

This UI layer does NOT replace release-signature, Proxmox TLS, or host-policy
checks in the official deployment engine. It deliberately exposes no overrides.
"""
from __future__ import annotations

import ipaddress
import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path

VERSION = '0.1.4'
HEX64 = re.compile(r'^[0-9a-fA-F]{64}$')
IDENT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
TOKEN = re.compile(r'^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+$')
HOST = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$')
PRIV = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
PROHIBITED_OVERRIDES = ('allow_unsigned', 'allow_unscanned', 'allow_pending_core_updates',
                        'allow_expired_host_policy', 'allow_non_rfc1918_management_address',
                        'cleanup_vm_on_failure')

# Kept in the same semantic form as deployer/examples/deployment.example.json.
FIELD_GROUPS = {
    'Proxmox': [
        ('proxmox_host', 'Proxmox hostname / IPv4'), ('proxmox_port', 'API port'),
        ('proxmox_certificate_sha256', 'Server TLS SHA-256 pin (blank = trusted CA)'),
        ('token_id', 'Temporary token ID (user@realm!token)'), ('node', 'Node'),
        ('pool', 'Resource pool'), ('staging_storage', 'Dedicated staging storage'),
        ('vm_storage', 'VM datastore'), ('bridge', 'Bridge / VNet'),
        ('vlan_tag', 'VLAN (blank = untagged)'),
    ],
    'Appliance & Network': [
        ('vmid', 'VMID (blank = auto)'), ('vm_name', 'VM name'),
        ('vm_ip_cidr', 'Management IPv4 / prefix'), ('gateway', 'Gateway IPv4'),
        ('dns_servers', 'DNS IPv4 addresses (spaces)'), ('search_domain', 'DNS search domain'),
        ('app_hostname', 'Appliance FQDN'), ('https_port', 'GUI HTTPS port'),
        ('ap_allowed_cidrs', 'Approved AP CIDRs (commas)'),
    ],
    'Resources & Admin': [
        ('admin_username', 'Initial application username'), ('timezone', 'Timezone'),
        ('cores', 'vCPUs'), ('memory_mb', 'Memory (MB)'), ('disk_gb', 'Disk (GB)'),
        ('cpu_type', 'CPU type'), ('linux_admin_user', 'Linux SSH username'),
        ('ssh_public_key', 'SSH public key file path'),
    ],
}
FIELDS = tuple(key for group in FIELD_GROUPS.values() for key, _ in group)
NUMERIC = {'proxmox_port', 'https_port', 'cores', 'memory_mb', 'disk_gb', 'vlan_tag', 'vmid'}

DEFAULTS = {
    'proxmox_host': '', 'proxmox_port': '8006', 'proxmox_certificate_sha256': '',
    'token_id': '', 'node': '', 'pool': 'ArubaManager', 'staging_storage': 'aruba-stage',
    'vm_storage': 'local-lvm', 'bridge': 'vmbr0', 'vlan_tag': '', 'vmid': '',
    'vm_name': 'aruba-manager', 'vm_ip_cidr': '', 'gateway': '', 'dns_servers': '',
    'search_domain': '', 'app_hostname': '', 'https_port': '8443',
    'ap_allowed_cidrs': '10.50.20.0/24', 'admin_username': 'admin',
    'timezone': 'America/Los_Angeles', 'cores': '4', 'memory_mb': '8192',
    'disk_gb': '64', 'cpu_type': 'x86-64-v2-AES', 'linux_admin_user': 'arubaadmin',
    'ssh_public_key': str(Path.home() / '.ssh' / 'id_ed25519.pub'),
}


def _validate_host(name: str, label: str) -> None:
    if not HOST.fullmatch(name) or '..' in name or name.endswith('.'):
        raise ValueError(f'{label}: invalid DNS hostname / IPv4')
    for label_part in name.split('.'):
        if not label_part or len(label_part) > 63 or label_part.startswith('-') or label_part.endswith('-'):
            raise ValueError(f'{label}: invalid DNS label')


def _integer(value: str, label: str, low: int, high: int) -> int:
    try:
        val = int(str(value))
    except (TypeError, ValueError):
        raise ValueError(f'{label}: integer expected') from None
    if not low <= val <= high:
        raise ValueError(f'{label}: must be between {low} and {high}')
    return val


def validate_profile(raw: dict, *, pin: str, source: Path, release: Path) -> dict:
    """Return a profile safe to hand off; fail closed on deviations."""
    if not isinstance(raw, dict):
        raise ValueError('Profile must be a JSON object')
    if any(raw.get(name) for name in PROHIBITED_OVERRIDES):
        raise ValueError('Laboratory/security override fields cannot be enabled from this launcher')
    if 'token_secret' in raw or 'bootstrap_admin_password' in raw or 'password' in raw:
        raise ValueError('Secrets must not be present in saved site profiles')
    if not HEX64.fullmatch(pin.strip()):
        raise ValueError('Release certificate SHA-256 must be independently verified (64 hex chars)')
    source = Path(source).expanduser().resolve()
    release = Path(release).expanduser().resolve()
    if not source.is_dir() or not (source / 'deployer/linux/deploy_appliance.py').is_file() or not (source / 'deployer/windows/Deploy-ArubaManager.ps1').is_file():
        raise ValueError('Source folder must contain the complete v0.1.4 Linux and Windows deployers')
    if not release.is_dir():
        raise ValueError('Signed release directory is missing; the source ZIP alone is not a deployable appliance')
    for name in ('release-manifest.json', 'release-manifest.sig', 'release-signing-certificate.pem',
                 f'aruba-manager-v{VERSION}-amd64.qcow2', 'proxmox-host-policy.json'):
        path = release / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'Missing or unsafe signed-release artifact: {name}')
    values = {key: raw.get(key, DEFAULTS.get(key, '')) for key in FIELDS}
    values = {k: (','.join(map(str, v)) if k == 'ap_allowed_cidrs' and isinstance(v, list) else str(v).strip() if v is not None else '') for k, v in values.items()}
    _validate_host(values['proxmox_host'], 'Proxmox address')
    _validate_host(values['app_hostname'], 'Appliance FQDN')
    if values['search_domain']:
        _validate_host(values['search_domain'], 'Search domain')
    _integer(values['proxmox_port'], 'PVE API port', 1, 65535)
    _integer(values['https_port'], 'Application HTTPS port', 1024, 65535)
    for name in ('node', 'pool', 'staging_storage', 'vm_storage', 'bridge'):
        if not IDENT.fullmatch(values[name]):
            raise ValueError(f'Invalid {name}')
    if not TOKEN.fullmatch(values['token_id']):
        raise ValueError('Temporary token ID must look like user@pve!token')
    if values['proxmox_certificate_sha256'] and not HEX64.fullmatch(values['proxmox_certificate_sha256']):
        raise ValueError('Proxmox server TLS pin must be 64 hex chars or blank for a trusted CA')
    if values['vlan_tag']:
        _integer(values['vlan_tag'], 'VLAN tag', 1, 4094)
    if values['vmid']:
        _integer(values['vmid'], 'VMID', 100, 999999999)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,62}', values['vm_name']):
        raise ValueError('Invalid VM name')
    try:
        ip = ipaddress.ip_interface(values['vm_ip_cidr'])
        gw = ipaddress.ip_address(values['gateway'])
        dns = [ipaddress.ip_address(s) for s in values['dns_servers'].split()]
    except ValueError:
        raise ValueError('Management CIDR, gateway or DNS address is invalid') from None
    if ip.version != 4 or not ip.ip.is_private or ip.ip.is_link_local or ip.ip.is_loopback or not any(ip.network.subnet_of(n) for n in PRIV):
        raise ValueError('Appliance IPv4 management network must be RFC1918')
    if ip.network.prefixlen <= 30 and ip.ip in (ip.network.network_address, ip.network.broadcast_address):
        raise ValueError('Management IP is a network or broadcast address')
    if gw.version != 4 or gw not in ip.network or gw == ip.ip:
        raise ValueError('Gateway must be a different address within the management subnet')
    if not dns or any(d.version != 4 for d in dns):
        raise ValueError('At least one IPv4 DNS server is required')
    cidrs = [x.strip() for x in values['ap_allowed_cidrs'].split(',') if x.strip()]
    if not cidrs:
        raise ValueError('At least one approved Aruba AP management CIDR is required')
    for text in cidrs:
        try:
            net = ipaddress.ip_network(text, strict=True)
        except ValueError:
            raise ValueError(f'Invalid canonical AP network: {text}') from None
        if net.version != 4 or net.prefixlen < 16 or not any(net.subnet_of(n) for n in PRIV):
            raise ValueError(f'AP management CIDR must be RFC1918 and /16 or narrower: {text}')
    _integer(values['cores'], 'vCPUs', 2, 64)
    _integer(values['memory_mb'], 'Memory (MB)', 4096, 262144)
    _integer(values['disk_gb'], 'Disk (GB)', 32, 2048)
    if not re.fullmatch(r'[A-Za-z0-9_.+-]{1,64}', values['cpu_type']):
        raise ValueError('Invalid CPU type')
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,63}', values['admin_username']):
        raise ValueError('Invalid application admin username')
    if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', values['linux_admin_user']) or values['linux_admin_user'] == 'root':
        raise ValueError('SSH administrative user cannot be root and must be a valid lowercase Linux name')
    if not re.fullmatch(r'[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*', values['timezone']) or values['timezone'].startswith('-'):
        raise ValueError('Invalid timezone')
    ssh = Path(values['ssh_public_key']).expanduser()
    if ssh.is_symlink() or not ssh.is_file() or ssh.stat().st_size > 8192:
        raise ValueError('SSH public key file missing, symlinked or too large')
    key_lines = [x for x in ssh.read_text(encoding='utf-8').splitlines() if x.strip()]
    if len(key_lines) != 1 or not (key_lines[0].startswith('ssh-ed25519 ') or
                                 key_lines[0].startswith('sk-ssh-ed25519@openssh.com ') or
                                 key_lines[0].startswith('ecdsa-sha2-')):
        raise ValueError('Use one Ed25519, security-key Ed25519 or ECDSA public key')
    # Source backend performs exact decoding and cryptographic validation of the SSH key.
    profile = dict(values)
    for name in ('proxmox_port', 'https_port', 'cores', 'memory_mb', 'disk_gb'):
        profile[name] = int(profile[name])
    profile['vlan_tag'] = int(profile['vlan_tag']) if profile['vlan_tag'] else None
    profile['vmid'] = int(profile['vmid']) if profile['vmid'] else ''
    profile['ap_allowed_cidrs'] = cidrs
    # MUST remain absent/empty so the independently sourced pin passed on the CLI is authoritative.
    profile['trusted_release_certificate_sha256'] = ''
    profile['allow_pending_core_updates'] = False
    profile['cleanup_vm_on_failure'] = False
    return profile


def write_profile(profile: dict, dest: Path) -> None:
    """Atomic best-effort owner-only, non-secret profile save. Refuse redirections."""
    dest = Path(dest)
    if dest.parent.is_symlink() or dest.is_symlink():
        raise ValueError('Refusing symlink for profile path')
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink() or (dest.exists() and not dest.is_file()):
        raise ValueError('Refusing unsafe target profile file')
    if any(key in profile for key in ('token_secret', 'bootstrap_admin_password', 'password')):
        raise ValueError('Profile contains forbidden secret')
    fd, temp = tempfile.mkstemp(prefix='.aruba-site-', suffix='.json', dir=dest.parent)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(profile, f, sort_keys=True, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, dest)
    except BaseException:
        try: os.unlink(temp)
        except FileNotFoundError: pass
        raise


def deployment_command(platform: str, source: Path, release: Path, answers: Path, pin: str):
    """Returns argv, with no shell, no secrets, and no override switches."""
    source = Path(source).resolve()
    if platform == 'win32':
        import shutil
        shell = shutil.which('pwsh') or shutil.which('powershell.exe')
        if not shell:
            raise ValueError('PowerShell 7 (preferred) or Windows PowerShell is required')
        return [shell, '-NoLogo', '-NoProfile', '-File', str(source / 'deployer/windows/Deploy-ArubaManager.ps1'),
                '-Bundle', str(Path(release).resolve()), '-AnswerFile', str(Path(answers).resolve()),
                '-TrustedReleaseCertificateSha256', pin]
    if platform.startswith('linux'):
        import shutil
        py = shutil.which('python3')
        if not py:
            raise ValueError('Python 3 is required on the Linux deployment workstation')
        return [py, str(source / 'deployer/linux/deploy_appliance.py'), '--non-interactive',
                '--bundle', str(Path(release).resolve()), '--answers', str(Path(answers).resolve()),
                '--trusted-release-certificate-sha256', pin]
    raise ValueError('Only Windows and Linux deployment workstations are supported')


def read_profile(path: Path) -> dict:
    if not path.is_file() or path.is_symlink():
        return dict(DEFAULTS)
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ValueError('Saved profile is not a JSON object')
    if any(k in data for k in ('token_secret','bootstrap_admin_password','password')):
        raise ValueError('Saved profile contains forbidden secret fields')
    values = dict(DEFAULTS)
    for key in FIELDS:
        if key in data:
            val = data[key]
            values[key] = ', '.join(map(str,val)) if key == 'ap_allowed_cidrs' and isinstance(val, list) else str(val or '')
    return values


def source_check_command(platform: str, source: Path, runtime: str) -> list[str]:
    """Check the original source tree without granting network/API credentials."""
    source = Path(source).resolve()
    if platform == 'win32':
        verifier = source / 'deployer/windows/Verify-Source-Package.ps1'
        if not verifier.is_file():
            raise ValueError('Original Windows source-manifest verifier is missing')
        return [runtime, '-NoLogo', '-NoProfile', '-File', str(verifier)]
    if platform.startswith('linux'):
        verifier = source / 'packaging/verify-source-manifest.sh'
        if not verifier.is_file():
            raise ValueError('Original Linux source-manifest verifier is missing')
        return ['bash', str(verifier)]
    raise ValueError('Unsupported platform')


def verify_source_manifest(source: Path) -> int:
    """Cross-platform checksum/extra-file verification of the original source tree.

    Detects local corruption/changes. A source manifest in an unsigned ZIP is
    NOT itself an authentication mechanism for the publisher.
    """
    source = Path(source).resolve()
    manifest = source / 'SOURCE-MANIFEST.sha256'
    if not manifest.is_file() or manifest.is_symlink():
        raise ValueError('Original source SHA-256 manifest is missing or symlinked')
    listed = {}
    for line in manifest.read_text(encoding='utf-8').splitlines():
        m = re.fullmatch(r'([0-9a-f]{64})  (.+)', line)
        if not m:
            raise ValueError('Malformed original source checksum manifest')
        checksum, rel = m.groups()
        logical = Path(rel.replace('\\', '/'))
        if logical.is_absolute() or '..' in logical.parts or rel in listed:
            raise ValueError('Unsafe or duplicate source checksum record')
        listed[rel] = checksum
    excluded = {'.git', 'build', '__pycache__', '.pytest_cache'}
    seen = set()
    for file in source.rglob('*'):
        rel = file.relative_to(source).as_posix()
        parts = file.relative_to(source).parts
        if any(part in excluded for part in parts):
            continue
        if rel.startswith('app/source/secrets/') or rel.startswith('app/source/security/reports/'):
            continue
        if rel == 'SOURCE-MANIFEST.sha256' or file.name == '.env' or file.suffix == '.pyc':
            continue
        if file.is_symlink():
            raise ValueError(f'Original source contains unsafe link: {rel}')
        if file.is_dir():
            continue
        if not file.is_file() or rel not in listed:
            raise ValueError(f'Unexpected original source file: {rel}')
        h = hashlib.sha256()
        with file.open('rb') as inp:
            for chunk in iter(lambda: inp.read(1024*1024), b''):
                h.update(chunk)
        if h.hexdigest() != listed[rel]:
            raise ValueError(f'Original source checksum mismatch: {rel}')
        seen.add(rel)
    missing = set(listed) - seen
    if missing:
        raise ValueError('Original source is missing signed-manifest-listed files: ' + ', '.join(sorted(missing)[:3]))
    return len(seen)
