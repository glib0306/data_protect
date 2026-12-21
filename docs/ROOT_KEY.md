# Root key ceremony

The root key is the trust anchor of every DPLS client: client applications ship only its public key (`trust/root.pub.hex`). Anyone holding the root private key can certify a licence-signing key of their own and issue licences that every client accepts. A new workspace keeps the root key in its vault, next to everything else. Before production, move it to an offline machine.

After the move, the studio keeps the root's public key and nothing else. Day-to-day work does not use the root: licences, revocation lists and packages are signed with the licence-signing key, which the root certified, and audit checkpoints with the audit key. The root is needed only to:

- renew the issuer certificate (valid for 5 years from workspace creation; `dpls issuer-cert` shows how long is left);
- certify a new licence-signing key (key rotation);
- certify a distributor key for a distributor kit.

Each of these becomes a certificate request (`.certreq`) that a person carries to the offline machine and back.

All commands below take the vault passphrase from `DPLS_PASSPHRASE` and the root key file's passphrase from `DPLS_ROOT_PASSPHRASE`. Commands that run on the offline machine need only the DPLS package, not a workspace.

## What you need

- An offline machine: a computer that is never connected to a network, with the DPLS package copied to it by USB (the package needs no installation and no network).
- Two removable drives for the key file, kept in separate safes.
- A root key file passphrase of at least 16 characters, different from the vault passphrase. Consider splitting it between two custodians so that neither can sign alone.
- Two people present for every step, one reading and one checking.

## Moving the root key out

1. On the studio computer, copy the root key into a key file of its own:

   ```
   dpls root-export --ws C:\DPLS\workspace --out E:\root.dplskey
   ```

   The file is a vault holding only the root key, sealed under `DPLS_ROOT_PASSPHRASE`. The command reopens it and proves it holds the key before it returns. The studio's vault still holds the root at this point.

2. Copy `root.dplskey` to the second drive. On the offline machine, check that both copies open and hold the right key:

   ```
   dpls root-info --key E:\root.dplskey
   ```

   Compare `publicKey` with the contents of `trust\root.pub.hex` in the workspace.

3. Back on the studio computer, remove the root key from the vault:

   ```
   dpls root-remove --ws C:\DPLS\workspace --key E:\root.dplskey
   ```

   It removes the key only after proving again that the file holds it under the passphrase you give. `dpls keys` then lists the root with status `offline`. Its public key stays, so the studio still verifies everything against it.

4. Delete the key file from any computer other than the offline machine, and put the drives in their safes. Old workspace backups (`.dplsbak`) made before step 3 still contain the root key: destroy them, or keep them with the same care as the key file. Backups made afterwards do not contain it.

## Signing a certificate request

Every request has a fingerprint: the SHA-256 of the request file. The studio prints it when it writes the request, and the offline machine refuses to sign unless the operator types the same fingerprint. That is how you know the file on the offline machine is the one the studio wrote.

1. On the offline machine, show the request without signing anything:

   ```
   dpls root-sign --key E:\root.dplskey --request F:\issuer.certreq
   ```

   Read everything it shows: the purpose, the subject, the key id, the usages, the validity dates and, for a distributor, its limits (products, devices per licence, licence types, longest validity). Compare the fingerprint with the one the studio printed.

2. Sign it:

   ```
   dpls root-sign --key E:\root.dplskey --request F:\issuer.certreq --fingerprint "1a2b 3c4d ..." --out F:\issuer.cert
   ```

   The offline machine signs only certificates whose shape fits their purpose: issuer certificates name the workspace's issuer and carry no limits; distributor certificates are issued to `dist:<id>`, may only sign licences and must be limited to named products. Validity is at most 10 years.

3. Back in the studio:

   ```
   dpls cert-import --ws C:\DPLS\workspace --in F:\issuer.cert
   ```

   The studio accepts a certificate only if this workspace's root signed it and it is exactly the certificate of a request the studio has open. A certificate for anything else, or one already imported, is refused. A newer request for the same subject replaces an older one that has not come back.

## Renewing the issuer certificate

```
dpls issuer-renew --ws C:\DPLS\workspace [--valid-days 1825]
```

With the root offline this writes a request (to `out\` or `--out FILE`) and prints its fingerprint. Sign and import it as described above. With the root in the vault the new certificate is installed at once. The previous certificate is kept in `trust\history\`.

Licences, revocation lists and packages signed earlier stay valid: each carries the certificate it was signed under, and clients check that certificate as of the time it was used.

## Rotating the licence-signing key

```
dpls issuer-renew --ws C:\DPLS\workspace --rotate-key
```

This creates a new licence-signing key in the vault and asks for a certificate for it. Nothing changes until the signed certificate is imported. Running the command again before then asks again for the same new key. On import, the new key takes over and the old one is retired: it signs nothing new, and what it signed stays valid.

## After a compromise of the licence-signing key

1. Rotate the key as above, so the workspace has a key the attacker does not hold.
2. Withdraw the old key:

   ```
   dpls revoke-key --ws C:\DPLS\workspace --key-id <old key id> --reason "licence key exposed"
   ```

   The key id is the old `keyId` from `dpls issuer-cert` (before rotation) or from `dpls keys`. This writes a new revocation list, and every later list carries the withdrawal too. Distribute the `.rev` file to every client. From then on clients refuse every licence, revocation list and package signed by the old key, including legitimate ones.
3. Reissue the licences customers still need: they are signed with the new key.

The command refuses the key the workspace currently uses and the root key. The same command withdraws a compromised distributor key; issue the distributor a new kit once it has registered new keys.

## Distributor kits with the root offline

A distributor kit carries a certificate the root signed for the distributor's key, limited to what its quotas allow. With the root offline, `issueKit` (from the Management Studio or the API) uses a certificate imported earlier, if one is still valid for at least a day and allows everything the kit needs. Otherwise it fails with `DPLS_E_KEY_OFFLINE`, and you request one:

```
dpls cert-request distributor --ws C:\DPLS\workspace --distributor emea-01 --valid-days 365 --out F:\emea-01.certreq
```

The request reflects the distributor's current quotas. Allocate quotas first, then request, sign and import, then issue the kit. The kit's validity is cut to the certificate's.

## Bringing the root back

To retire the offline machine, or to move the root to a hardware token later:

```
dpls root-restore --ws C:\DPLS\workspace --key E:\root.dplskey
```

The root is back in the vault and the studio signs certificates itself again.

## Losing the key file

Without the root key no new issuer certificate, key rotation or distributor certificate can be made. Existing licences keep working until they expire, and the issuer certificate keeps working until its end date. Moving to a new root means a new trust anchor in every client application, which is why the key file must exist in two places.
