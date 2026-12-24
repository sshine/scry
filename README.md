# scry

A small Rust drop-in replacement for [skopeo](https://github.com/podman-container-tools/skopeo).

`scry` talks the same transport syntax and implements the same command-line
interface as skopeo 1.25.x: copy, inspect, delete, list-tags, manifest-digest,
login/logout, sign, verify, encrypt and synchronize container images. It is an
independent implementation in Rust and identifies itself as `scry` in help and
version output rather than pretending to be skopeo.

## Usage

```console
$ scry copy docker://registry.example.com/team/app:latest oci:/tmp/app:latest
$ scry inspect docker://registry.example.com/team/app:latest
$ scry list-tags --tls-verify=false docker://localhost:5000/team/app
$ scry sync --src docker --dest dir --scoped registry.example.com/team /srv/images
$ scry --help
```

Scripts that invoke `skopeo` can alias the binary (`alias skopeo=scry`); flags,
transport names, exit codes and machine-readable output match the reference
implementation. Docker schema 1 images can be inspected, copied and converted
(for example with `--format v2s1` or when copying a schema 1 image to a schema
2/OCI destination), including the `empty_layer` history handling used by
containers/image.

## Commands

Public commands: `copy`, `delete`, `generate-sigstore-key`, `help`, `inspect`,
`list-tags`, `login`, `logout`, `manifest-digest`, `standalone-sign`,
`standalone-verify`, and `sync`.

Hidden compatibility commands: `layers` (implemented legacy command),
`untrusted-signature-dump-without-verification` (implemented), and
`experimental-image-proxy` (recognized, returns a clear unsupported error).

Global options include `--debug`, `--insecure-policy`, `--policy`,
`--require-signed`, `--registries.d`, `--registries.conf`, `--tls-details`,
`--override-arch`, `--override-os`, `--override-variant`, `--command-timeout`,
`--tmpdir`, `--user-agent-prefix`, `-v`/`--version`, and `-h`/`--help`.

Hidden compatibility options match skopeo: global `--registries-conf`;
deprecated global `--tls-verify`; and on `copy`/`sync`, deprecated `--tls-verify`
plus the old credential aliases `--screds` and `--dcreds`.

Exit status is `0` for success, `1` for generic errors and `2` when the input
image cannot be found (best effort), matching skopeo.

## Transports

| Transport | Read | Write | Notes |
| --- | --- | --- | --- |
| `docker://` | yes | yes | Registry HTTP API v2, Basic/Bearer auth, tags, manifests, blobs, delete, lookaside/sigstore signatures |
| `dir:` | yes | yes | Skopeo directory layout, signatures, compression control |
| `oci:` | yes | yes | OCI image layout, index/tags, shared blob dir, delete |
| `oci-archive:` | yes | yes | OCI layout in a tar archive |
| `docker-archive:` | yes | yes | `docker save` format, multiple tags, untagged images |
| `tarball:` | yes | no | Synthetic image from one or more tar files |
| `docker-daemon:` | yes | yes | Docker Engine API over Unix socket or TCP |
| `sif:` | yes | no | Singularity/Apptainer SIF image files |
| `containers-storage:` | no | no | Recognized, not implemented in this build; returns a clear unsupported error |

## Signing, policy and encryption

- **Simple signing**: OpenPGP signing/verification implemented in-process with
  rPGP (`pgp` crate), including `standalone-sign`, `standalone-verify`,
  `untrusted-signature-dump-without-verification`, `copy --sign-by`, GPG keybox
  (`pubring.kbx`) public keys, `pubring.gpg`/`secring.gpg` and key files.
  GnuPG 2.1+ private keys in `private-keys-v1.d` are not parsed by rPGP; export
  them to a binary/armored secret key file or `secring.gpg` to sign.
- **Sigstore**: `generate-sigstore-key` writes cosign-compatible P-256 keys
  (`ENCRYPTED COSIGN PRIVATE KEY`); `--sign-by-sigstore-private-key` and
  `--sign-by-sigstore` (local `keyPath` parameter files) sign images;
  `sigstoreSigned` policy supports public keys, PKI certificate chains
  (`caRootsPath`/`caRootsData`, intermediates, email/hostname constraints) and
  Fulcio certificate verification (OIDC issuer extension, Rekor SET bundle
  verification). Online Fulcio certificate issuance and Rekor upload are not
  implemented; signing uses local keys.
- **Policy**: `--policy`, `--insecure-policy` and `--require-signed` implement
  `insecureAcceptAnything`, `reject`, `signedBy` (GPG keys) and
  `sigstoreSigned` policies with the usual reference-identity matching rules;
  policy is enforced by `copy` and `sync`.
- **Image encryption**: `--encryption-key`/`--decryption-key` support JWE
  (RSA/EC), OpenPGP (rPGP) and PKCS#7 (RSA) layer encryption compatible with
  ocicrypt/skopeo, including `--encrypt-layer` selection and negative indices.

## Intentional deviations

- `scry` names itself in help and version output instead of claiming to be
  skopeo.
- Error wording is sometimes clearer while preserving exit codes and the
  `Error: ...` prefix.
- `containers-storage:` and `experimental-image-proxy` are not implemented and
  return a clear unsupported error.
- Skopeo's hidden shell-completion helper commands (`completion`, `__complete`,
  `__completeNoDesc`) are not implemented.
- `zstd:chunked` emits a valid zstd stream with the zstd OCI media type but does
  not yet produce the chunk TOC annotations (decoding remains compatible).
- Encryption operates on layer byte buffers rather than arbitrary streaming
  readers (images are still handled transparently, with memory use proportional
  to a single layer).
- Policy `signedBaseLayer` is unsupported; online Fulcio/Rekor signing flows
  are not implemented (offline PKI/Fulcio certificate and Rekor SET
  verification are).

## Installation

With Nix:

```console
nix run github:sshine/scry -- --help
```

Or build with Cargo:

```console
cargo build --release
```

## Development

The workspace contains `crates/scry` (CLI), `crates/scry-core` (image,
transport, registry, signing, policy, encryption and sync implementation) and
`crates/scry-test-support` (deterministic image fixtures and an in-process
registry test double). The flake uses flake-parts and import-tree in the same
dendritic style as the author's other Nix projects.

```console
just test       # cargo test
just lint       # cargo clippy --all-targets --all-features -- -D warnings
just fmt        # treefmt (Nix, Rust, Markdown)
nix flake check
```

The integration suite uses deterministic fixtures and a hermetic Docker
Registry v2 test double; it does not require network access, Docker, or podman.
