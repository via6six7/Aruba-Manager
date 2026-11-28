# Production Release Signing

## Objective

A valid signature proves that the release manifest was signed by the private key
corresponding to the trusted certificate. It does not establish trust unless the
operator already knows the correct certificate fingerprint through a separate
channel.

## Recommended hierarchy

```text
Offline organizational root or release CA
                 |
                 +-- Aruba Manager appliance release certificate
                              |
                              +-- release-manifest.sig
```

Keep the root offline. Prefer a release key in an HSM or signing service. Where a
PEM key is unavoidable, place it on encrypted removable media, restrict access
to the release approver, and destroy temporary copies after signing.

## Create a laboratory key

For non-production testing only:

```bash
./signing/generate-development-key.sh /dev/shm/aruba-manager-dev-signing
```

## Create a production CSR example

Run on the controlled signing workstation:

```bash
umask 077
openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:4096 \
  -aes-256-cbc \
  -out aruba-manager-release-signing-key.pem

openssl req -new -sha256 \
  -key aruba-manager-release-signing-key.pem \
  -subj '/CN=Aruba Manager Appliance Release Signing/O=Example Organization/' \
  -addext 'keyUsage=critical,digitalSignature' \
  -out aruba-manager-release-signing.csr
```

Have the internal CA issue an X.509 certificate appropriate for code/release
signing. The build currently uses RSA PKCS#1 v1.5 with SHA-256 for broad native
OpenSSL and Windows compatibility.

## Verify key and certificate

```bash
openssl x509 \
  -in release-signing-certificate.pem \
  -noout -subject -issuer -serial -dates -fingerprint -sha256

openssl x509 -in release-signing-certificate.pem -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | sha256sum

openssl pkey -in release-signing-key.pem -pubout -outform DER \
  | sha256sum
```

The final two hashes must match.

## Calculate the trust pin

```bash
openssl x509 \
  -in release-signing-certificate.pem \
  -outform DER \
  | sha256sum
```

Publish the 64-hex digest through an authenticated channel separate from the
release archive. Examples:

- internal PKI portal;
- signed release advisory;
- change-management record with controlled access;
- source-control protected release metadata;
- out-of-band verbal verification for a high-risk first deployment.

## Sign the built release

The appliance builder performs this automatically. Manual form:

```bash
./signing/sign-release.sh \
  --release-dir build/release \
  --private-key /secure/release-signing-key.pem \
  --certificate /secure/release-signing-certificate.pem
```

## Verify the release

```bash
PIN='<out-of-band-certificate-sha256>'
./signing/verify-release.sh build/release \
  --trusted-certificate-sha256 "$PIN"
```

## Key rotation

For planned rotation:

1. Publish the new certificate fingerprint before using it.
2. Maintain both old and new fingerprints during a defined overlap.
3. Sign the first transition release with the old identity and include a signed
   notice naming the new fingerprint.
4. Build subsequent releases with the new key.
5. Remove the old fingerprint after the overlap and preserve verification
   material for archived releases.

## Compromise response

When compromise is suspected:

1. Stop publishing with the affected key.
2. Revoke the certificate in the organizational PKI where applicable.
3. Publish a signed security advisory through an unaffected channel.
4. Remove the compromised pin from deployer policy and release portals.
5. Generate a new signing identity under dual control.
6. Rebuild from reviewed source on a clean builder.
7. Require operators to verify the new pin out of band.
8. Investigate all releases signed after the earliest possible compromise time.
