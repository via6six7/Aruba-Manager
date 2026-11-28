# Create a Restricted Temporary Proxmox Token

## Purpose

The deployment token exists only long enough to upload the signed appliance and
one-time configuration ISO, create one VM in a dedicated pool, attach approved
storage/network resources, validate the VM, and clean up staging content.

It must not be used as a permanent automation identity.

## Security properties

The automated helper creates a token that:

- expires automatically after 1–24 hours;
- uses Proxmox privilege separation;
- receives a random default token name;
- creates or operates only VMs assigned to one resource pool;
- allocates disks only on the selected destination datastore;
- uploads/deletes content only on a dedicated staging datastore;
- uses only the approved bridge/VNet path where Proxmox exposes one;
- reads package/status information only for the selected node;
- has no permission to modify users, ACLs, cluster configuration, HA, backup
  policy, other pools, or unrelated VMs;
- records a non-secret token locator and effective-permission audit under
  `/root`;
- is revoked immediately after deployment.

A privilege-separated token's effective access is the intersection of the
backing user's ACLs and the token's ACLs. The helper assigns the same narrow ACLs
to both subjects. Existing custom roles are accepted only when their privileges
exactly match the reviewed definitions; a conflicting role is never modified.

## Policy date

The v0.1.4 local token helper and signed host policy are effective from
2026-11-02 through 2026-12-02. After that review window, create the token from a
refreshed signed release. `--allow-expired-policy` is reserved for an isolated
laboratory and must not be used to normalize an expired production policy.

## 1. Update the Proxmox host

```bash
apt update
apt full-upgrade
pveversion -v
```

Reboot when required, then confirm that running and installed `pve-manager`
versions match.

## 2. Create dedicated staging storage

```bash
sudo ./proxmox/create-staging-storage.sh \
  --node pve01 \
  --storage aruba-stage \
  --path /var/lib/vz/aruba-stage
```

The helper accepts an existing datastore only when it is:

- type `dir`;
- node-scoped to the selected node;
- configured with exactly `import,iso` content;
- pointed at the requested path;
- dedicated and empty when first adopted.

Do not use a shared ISO, backup, template, or customer-data datastore. The
staging role includes deletion authority so the deployment can remove the
uploaded QCOW2 and configuration ISO.

## 3. Create a two-hour token

```bash
sudo ./proxmox/create-temporary-token.sh \
  --node pve01 \
  --staging-storage aruba-stage \
  --vm-storage local-lvm \
  --bridge vmbr20 \
  --pool ArubaManager \
  --expires-hours 2
```

The helper validates:

- Proxmox VE 9.x;
- reviewed minimum package versions;
- no protected core-package update is pending;
- running/installed `pve-manager` consistency;
- node, storage, bridge, and staging capabilities;
- exact existing custom-role privilege sets;
- dedicated backing-user ownership and absence of other tokens.

It then creates a token name similar to:

```text
deploy-20261103194500-a1b2c3d4
```

The output includes:

```text
Token ID:      aruba-installer@pve!deploy-20261103194500-a1b2c3d4
Token secret:  <displayed-once>
```

Copy the exact Token ID into the deployment answer file. Enter the secret only
through the deployer prompt or `PVE_TOKEN_SECRET` environment variable. Never
put the secret in JSON, source control, a command-line argument, ticket, or chat.

The helper writes these root-only non-secret files:

```text
/root/aruba-manager-last-token.json
/root/aruba-manager-<token-name>-permissions.json
```

## Reviewed custom roles

### `ArubaMgrVmDeploy` on `/pool/ArubaManager`

```text
VM.Allocate
VM.Audit
VM.Config.CDROM
VM.Config.CPU
VM.Config.Cloudinit
VM.Config.Disk
VM.Config.HWType
VM.Config.Memory
VM.Config.Network
VM.Config.Options
VM.GuestAgent.Audit
VM.PowerMgmt
```

### `ArubaMgrPoolAudit` on `/pool/ArubaManager`

```text
Pool.Audit
```

### `ArubaMgrStageStorage` on `/storage/aruba-stage`

```text
Datastore.Audit
Datastore.Allocate
Datastore.AllocateSpace
Datastore.AllocateTemplate
```

### `ArubaMgrVmStorage` on `/storage/<destination>`

```text
Datastore.Audit
Datastore.AllocateSpace
```

### `ArubaMgrNetworkUse` on the approved bridge/VNet path

```text
SDN.Use
```

Preferred ACL path:

```text
/sdn/zones/localnetwork/vmbr20
```

Some local bridge layouts do not expose that path. The helper supports the
broader fallback:

```bash
sudo ./proxmox/create-temporary-token.sh \
  --node pve01 \
  --staging-storage aruba-stage \
  --vm-storage local-lvm \
  --bridge vmbr20 \
  --pool ArubaManager \
  --network-scope-root
```

This grants only `SDN.Use` at `/`, but the ACL path is broader. Record the
exception and use it only after proving the bridge-specific path is unavailable.

### `ArubaMgrNodeAudit` on `/nodes/pve01`

```text
Sys.Audit
```

This enables package/status reads used by signed host admission.

## Audit the effective permissions

On the Proxmox node:

```bash
STATE=/root/aruba-manager-last-token.json
USER_ID="$(jq -r .user "$STATE")"
TOKEN_NAME="$(jq -r .token_name "$STATE")"

pveum user permissions "$USER_ID" --output-format json-pretty
pveum user token permissions \
  "$USER_ID" \
  "$TOKEN_NAME" \
  --output-format json-pretty

jq . "/root/aruba-manager-${TOKEN_NAME}-permissions.json"
```

Confirm there are no unexpected permissions on `/`, `/access`, unrelated
storage, unrelated pools, other nodes, or unrelated VM paths.

## Revoke immediately after deployment

On the same Proxmox node, the revoke helper can read the non-secret locator:

```bash
sudo ./proxmox/revoke-temporary-token.sh
```

It deletes the token and, when the backing account has the exact dedicated
installer comment, disables and expires the user. It also removes the token
permission audit and locator.

To remove the dedicated user after audit retention is no longer required:

```bash
sudo ./proxmox/revoke-temporary-token.sh \
  --delete-dedicated-user
```

You can also identify the exact token explicitly:

```bash
sudo ./proxmox/revoke-temporary-token.sh \
  --user aruba-installer@pve \
  --token-name deploy-20261103194500-a1b2c3d4
```

Verify:

```bash
pveum user token list aruba-installer@pve
pveum user list --output-format json-pretty
```

## Incident response

When the token secret may be exposed, use the non-secret locator to revoke it
immediately:

```bash
sudo ./proxmox/revoke-temporary-token.sh
```

Then review:

```bash
pvenode task list
pvesm list aruba-stage
pveum user permissions aruba-installer@pve --output-format json-pretty
```

Inspect Proxmox API/access logs, resource-pool membership, staging content, and
recent VM creation before issuing another token.
