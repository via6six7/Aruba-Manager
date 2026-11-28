# Proxmox helper scripts

The guided v0.1.4.14-alpha.1 installer does not require shell access, custom roles, ACL changes, API-token creation, or manual Proxmox commands.

`create-staging-storage.sh` is retained only as a break-glass diagnostic helper for an administrator who deliberately chooses to prepare the staging datastore from the Proxmox console. The normal installer performs this action through the certificate-pinned REST session after explicit confirmation.
