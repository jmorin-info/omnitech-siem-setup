# Omni SIEM release signing key

> The public key that signs Omni SIEM packages and repository metadata, and how to check it before trusting the
> package channel.

Primary key fingerprint: `2668CC327A9ADCB1AE585187AE984C65217DB120`

The same value is recorded in [policy.json](policy.json), which the publishing and verification tools read.

## Key structure

| Part | Algorithm | Use | Validity |
|---|---|---|---|
| Primary key | RSA 4096 | Certification only | 2 years |
| Subkey | RSA 4096 | Signing packages and repository metadata | 1 year |

The public certificate, [omni-siem-release.asc](omni-siem-release.asc), contains the primary public key and the
public signing subkey. The private primary key is kept offline, outside this repository and outside every client host.
Continuous integration imports only the signing subkey, for the duration of a publishing job.

No private key and no passphrase are ever committed. Hosting the signed repositories is separate from distributing
this public key. Adding this file does not retroactively sign pre-releases that were published before it.

## Verify the key

```bash
gpg --show-keys --with-fingerprint omni-siem-release.asc
gpg --show-keys --with-colons omni-siem-release.asc | cut -d: -f1 | grep -E '^(pub|sec|ssb)$'
```

Expected: the fingerprint above, exactly one `pub` line, and no `sec` or `ssb` line (a file with secret material must
never be trusted). The first command also shows the expiry dates and the subkey.

Only then install the key and the repository definition as described in
[Installation](../../docs/installation.md#install-from-the-package-channel).

## Rotation

When the signing subkey expires or is replaced, a new public certificate is published here and in the channel
`keys/` directory, with the same primary fingerprint. A change of the primary key changes the fingerprint in this file
and in `policy.json` in the same commit; clients must verify the new fingerprint through an independent channel before
replacing `/etc/apt/keyrings/omni-siem.asc` or re-running `rpm --import`.
