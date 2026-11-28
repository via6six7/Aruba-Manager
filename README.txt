Aruba Manager v0.1.4 - build-stage Python test dependency fix

The ORIGINAL SOURCE ARCHIVE is not changed. This patch fixes one problem in
appliance/build-appliance.sh: the disposable build virtual environment installs
runtime requirements only, while scripts/verify.sh also requires developer/test
requirements (pytest, httpx, and PyYAML).

1. VERIFY THE ORIGINAL SOURCE BEFORE PATCHING:
   ./packaging/verify-source-manifest.sh

2. APPLY PATCH from the source root (on a working copy):
   patch -p1 --dry-run < /path/to/aruba-v014-build-dev-deps.patch
   patch -p1 < /path/to/aruba-v014-build-dev-deps.patch
   bash -n appliance/build-appliance.sh

3. REPACKAGE, REVIEW AND RE-VERIFY:
   ./packaging/create-source-package.sh
   ls -l build/source-artifacts/

   The repackaging script generates a NEW source manifest in the NEW archive.
   The original in-tree SOURCE-MANIFEST.sha256 will no longer match the patched
   working copy. This is expected; do not suppress source verification or trust
   the original manifest after a source change. Extract the newly created source
   TAR archive in a new clean directory, and run:
   ./packaging/verify-source-manifest.sh
   ./tests/run-tests.sh

4. Before a production build, verify and record Trivy/Cosign from official
   signed channels, and use a new reviewed, signed release identity.

The patch does NOT modify the installed production runtime image dependencies.
It does NOT create a production-signed QCOW2 or waive test/security gates.
