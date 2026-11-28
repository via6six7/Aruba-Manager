import json
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core import (DEFAULTS, PROHIBITED_OVERRIDES, deployment_command, read_profile,
                  validate_profile, write_profile, source_check_command, verify_source_manifest)

PIN = 'a'*64
class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.source = self.base/'source'; self.source.mkdir()
        (self.source/'deployer/linux').mkdir(parents=True)
        (self.source/'deployer/windows').mkdir(parents=True)
        (self.source/'deployer/linux/deploy_appliance.py').write_text('pass')
        (self.source/'deployer/windows/Deploy-ArubaManager.ps1').write_text('pass')
        (self.source/'deployer/windows/Verify-Source-Package.ps1').write_text('pass')
        (self.source/'packaging').mkdir(parents=True)
        (self.source/'packaging/verify-source-manifest.sh').write_text('pass')
        self.release = self.base/'release'; self.release.mkdir()
        for name in ('release-manifest.json','release-manifest.sig','release-signing-certificate.pem',
                     'aruba-manager-v0.1.4-amd64.qcow2','proxmox-host-policy.json'):
            (self.release/name).write_bytes(b'x')
        self.key = self.base/'sshkey.pub'
        self.key.write_text('ssh-ed25519 ' + 'a'*60 + ' local\n')
        self.raw = dict(DEFAULTS)
        self.raw.update(proxmox_host='pve01.example.net', token_id='installer@pve!shorttoken',
                        node='pve01', vm_ip_cidr='10.220.10.25/24', gateway='10.220.10.1',
                        dns_servers='10.220.1.10 10.220.1.11', app_hostname='aruba.example.net',
                        ap_allowed_cidrs='10.221.0.0/24,10.222.0.0/24',ssh_public_key=str(self.key))
    def checked(self, raw=None, pin=PIN):
        return validate_profile(raw or self.raw, pin=pin, source=self.source, release=self.release)
    def test_valid_site(self):
        value=self.checked();self.assertEqual(value['vlan_tag'], None)
        self.assertEqual(value['trusted_release_certificate_sha256'], '')
    def test_reject_untrusted_pin(self):
        with self.assertRaisesRegex(ValueError,'certificate'):self.checked(pin='f')
    def test_missing_release_fails(self):
        (self.release/'release-manifest.sig').unlink()
        with self.assertRaisesRegex(ValueError,'artifact'):self.checked()
    def test_missing_ap_network_fails(self):
        self.raw['ap_allowed_cidrs']=''
        with self.assertRaisesRegex(ValueError,'At least one'):self.checked()
    def test_public_ap_network_fails(self):
        self.raw['ap_allowed_cidrs']='8.8.8.0/24'
        with self.assertRaisesRegex(ValueError,'RFC1918'):self.checked()
    def test_too_broad_ap_network_fails(self):
        self.raw['ap_allowed_cidrs']='10.0.0.0/8'
        with self.assertRaisesRegex(ValueError,'/16'):self.checked()
    def test_invalid_gateway_fails(self):
        self.raw['gateway']='10.1.1.1'
        with self.assertRaisesRegex(ValueError,'Gateway'):self.checked()
    def test_overrides_all_denied(self):
        for setting in PROHIBITED_OVERRIDES:
            with self.subTest(setting=setting):
                p=dict(self.raw); p[setting]=True
                with self.assertRaisesRegex(ValueError,'override'):self.checked(p)
    def test_no_secrets_on_disk(self):
        profile=self.checked(); dest=self.base/'site/deployment.json';write_profile(profile,dest)
        data=dest.read_text();self.assertNotIn('token_secret',data)
        self.assertNotIn(PIN,data)
        self.assertEqual(json.loads(data)['trusted_release_certificate_sha256'],'')
        self.assertEqual(read_profile(dest)['proxmox_host'],'pve01.example.net')
    def test_secret_profile_rejected(self):
        p=dict(self.raw);p['token_secret']='unacceptable'
        with self.assertRaisesRegex(ValueError,'Secrets'):self.checked(p)
    def test_symlink_profile_refused(self):
        dest=self.base/'here'; dest.symlink_to(self.base/'target')
        with self.assertRaisesRegex(ValueError,'symlink'):write_profile(self.checked(),dest)
    def test_python_source_manifest_verification(self):
        import hashlib
        val = self.source/'deployer/linux/deploy_appliance.py'
        payload = val.read_bytes()
        (self.source/'SOURCE-MANIFEST.sha256').write_text(hashlib.sha256(payload).hexdigest()+'  deployer/linux/deploy_appliance.py\n')
        # A partial manifest is forbidden: unlisted files must not be accepted.
        with self.assertRaisesRegex(ValueError,'Unexpected'):
            verify_source_manifest(self.source)
    def test_source_check_command(self):
        self.assertEqual(source_check_command('linux',self.source,'python')[0], 'bash')
        self.assertTrue(source_check_command('win32',self.source,'pwsh')[-1].endswith('Verify-Source-Package.ps1'))
    def test_linux_command_has_no_override(self):
        cmd=deployment_command('linux',self.source,self.release,self.base/'site/deployment.json',PIN)
        self.assertIn('--non-interactive',cmd)
        self.assertIn('--trusted-release-certificate-sha256',cmd)
        self.assertFalse(any(x.startswith('--allow') for x in cmd))
        self.assertNotIn('unacceptable',cmd)

if __name__=='__main__':unittest.main(verbosity=2)
