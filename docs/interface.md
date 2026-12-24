# Compatibility contract

`scry` implements the external interface of skopeo 1.25.x while identifying itself as `scry`
in help and version output.

## Commands

- `copy [options] SOURCE-IMAGE DESTINATION-IMAGE`
- `delete [options] IMAGE-NAME`
- `generate-sigstore-key [options] --output-prefix PREFIX`
- `help [COMMAND]`
- `inspect [options] IMAGE-NAME`
- `list-tags [options] SOURCE-IMAGE`
- `login [options] REGISTRY`
- `logout [options] [REGISTRY]` (`REGISTRY` may be omitted with `--all`)
- `manifest-digest MANIFEST-FILE`
- `standalone-sign [options] MANIFEST DOCKER-REFERENCE KEY-FINGERPRINT -o SIGNATURE`
- `standalone-verify [options] MANIFEST DOCKER-REFERENCE KEY-FINGERPRINTS SIGNATURE`
- `sync [options] --src TRANSPORT --dest TRANSPORT SOURCE DESTINATION`
- hidden compatibility commands: `layers` (implemented),
  `untrusted-signature-dump-without-verification` (implemented),
  `experimental-image-proxy` (recognized, unsupported)

## Transports

| Transport | Read | Write | Status |
| --- | --- | --- | --- |
| `docker://` | yes | yes | Registry API v2, Basic/Bearer auth, tags, manifests, blobs, delete, lookaside and sigstore attachment signatures |
| `dir:` | yes | yes | directory layout, signatures, version 1.1/1.2, compression control |
| `oci:path[:tag]` | yes | yes | OCI layout, tags/index, shared blob dir, delete, preserve digests |
| `oci-archive:path[:tag]` | yes | yes | tar-wrapped OCI layout |
| `docker-archive:path[:ref]` | yes | yes | `docker save` format, multiple/untagged images, additional tags |
| `tarball:` | yes | no | synthetic OCI image from tar files |
| `docker-daemon:` | yes | yes | Docker Engine API over Unix socket/TCP, image IDs, load/save |
| `sif:` | yes | no | SIF v1 + SquashFS primary partition via `unsquashfs` |
| `containers-storage:` | no | no | recognized; returns a clear unsupported error |

## Formats

- Docker schema 2 manifests and manifest lists
- OCI image manifests and OCI indexes
- Docker schema 1 (`v1+prettyjws`) inspection, conversion to schema 2/OCI, and
  writing via `--format v2s1` (dummy ES256 JWS signature, `empty_layer` handling)
- Manifest digest algorithms sha256/sha512
- Layer compression: gzip, zstd (`zstd:chunked` emits valid zstd streams without
  chunk TOC annotations), uncompressed layers, foreign layers

## Global options

`--debug`, `--insecure-policy`, `--policy`, `--require-signed`, `--registries.d`,
`--registries-conf` (hidden), `--tls-details`, `--override-arch`, `--override-os`,
`--override-variant`, `--command-timeout`, `--tmpdir`, `--user-agent-prefix`,
`-v`/`--version`, `-h`/`--help`, and deprecated hidden global `--tls-verify`.

Hidden compatibility flags mirror skopeo: global `--registries-conf`;
deprecated `--tls-verify` globally and on `copy`/`sync` (setting source/destination
defaults when the specific flag is absent); and old credential aliases
`--screds`/`--dcreds` on `copy`/`sync`.

## Exit status

- `0` success
- `1` generic error (message on stderr as `Error: ...`)
- `2` input image/name/manifest not found (best effort)

## Configuration files and environment

- `${REGISTRY_AUTH_FILE}`, `${XDG_RUNTIME_DIR}/containers/auth.json`,
  `${DOCKER_CONFIG}/config.json`, `~/.docker/config.json`, `~/.dockercfg`,
  and Docker-compatible config `--compat-auth-file`
- `/etc/containers/policy.json` or `--policy` (or `--insecure-policy`)
- `/etc/containers/registries.d` or `--registries.d`
- `/etc/containers/registries.conf` and drop-ins or `--registries-conf`
- `--tls-details` YAML file (`minVersion` applied; `cipherSuites`/`namedGroups`
  parsed but currently ignored by the TLS backend)
- `HOME`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `GNUPGHOME`

## Signing, policy and encryption

- OpenPGP simple signing via rPGP (in-process); `pubring.gpg`, `secring.gpg`,
  `pubring.kbx` public keys, armored/binary key files; GnuPG 2.1+
  `private-keys-v1.d` is not parsed by rPGP (export secret keys to sign)
- Sigstore P-256 key generation and signing; public-key and certificate-based
  `sigstoreSigned` policy verification; OCI attachment push/pull with
  `use-sigstore-attachments: true`
- Policy requirements: `insecureAcceptAnything`, `reject`, `signedBy` (GPG),
  `sigstoreSigned`; reference identity match types including remapping;
  `--require-signed` semantics; enforced by `copy` and `sync`
- Layer encryption/decryption: JWE (RSA/EC), OpenPGP, PKCS#7; `--encrypt-layer`
  with negative indexing; ocicrypt-compatible media types and annotations

## Intentional deviations

Documented in `README.md`:
- `scry` names itself in usage and version messages rather than pretending to be `skopeo`.
- Error wording may be clearer while preserving exit codes and `Error: ...` framing.
- `containers-storage:` and the hidden experimental proxy are unsupported.
- Skopeo's hidden shell-completion helper commands (`completion`, `__complete`,
  `__completeNoDesc`) are unsupported.
- `zstd:chunked` emits regular zstd without chunk TOC metadata.
- Encryption works on buffered layer payloads.
- `signedBaseLayer` policy requirement and Rekor/Fulcio online flows are unsupported.
