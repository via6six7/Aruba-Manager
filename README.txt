Aruba Manager v0.1.4 — runtime pip hardening patch

SCOPE
- Changes app/source/backend/Dockerfile only.
- Uninstalls pip from the BUILDER virtualenv after installing dependencies;
  that virtualenv is copied to the minimal runtime image.
- Does not upgrade, ignore, suppress, or skip any security finding.
- Does not change Trivy/KEV/security gates or application dependency versions.
- This is an UNTESTED build-stage change; static patch applicability tested.

FIRST: Verify the suspected source of the finding in the current container:

  sudo docker run --rm --network none --read-only \
    --entrypoint /venv/bin/python aruba-manager-app:0.1.4 -c '
  import pip, json
  from pathlib import Path
  bom = Path(pip.__file__).parent / "_vendor" / "bom.cdx.json"
  print("pip:", pip.__file__)
  print("vendored SBOM:", bom, "exists:", bom.is_file())
  if bom.is_file():
      data = json.loads(bom.read_text())
      print([(c.get("name"), c.get("version")) for c in data.get("components", [])
             if c.get("name") == "setuptools"])
  '

If pip is not present or the matching SBOM is not present, do not assume
this patch will address the finding; investigate the image-layer origin.

TO APPLY (from source root; run only when no build is active):
  ./packaging/verify-source-manifest.sh
  patch --dry-run -p1 < /path/to/aruba-v014-remove-runtime-pip.patch
  patch -p1 < /path/to/aruba-v014-remove-runtime-pip.patch
  ./packaging/create-source-package.sh

After patching, the ORIGINAL SOURCE-MANIFEST.sha256 does not match anymore.
The packaging command emits a NEW manifest inside its new source archives.
Extract that new archive to a clean directory and work from it. Run:
  ./packaging/verify-source-manifest.sh
  ./tests/run-tests.sh

RETEST (in verified/new source, no security bypass):
  cd app/source
  sudo ./scripts/security-scan.sh

Verify app and db image scans now pass. Other findings may still occur.
Then run the full signed LAB build from the source root with the development
certificate; production distribution requires a production signing identity,
full release verification, and Proxmox/AP acceptance tests.

NOTE: Pip can be a real tool requirement in other architectures, but this
project's runtime image launches /venv/bin/python and has no runtime pip
invocations in its Dockerfile. Validate runtime/migrations after rebuilding.
