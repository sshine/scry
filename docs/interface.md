# Compatibility contract

`scry` implements the external interface of skopeo 1.25.x while identifying itself as `scry`
in help and version output.

## Commands

- `copy [options] SOURCE-IMAGE DESTINATION-IMAGE`
- `delete [options] IMAGE-NAME`
- `inspect [options] IMAGE-NAME`
- `list-tags [options] SOURCE-IMAGE`
- `login [options] REGISTRY`
- `logout [options] REGISTRY`
- `manifest-digest MANIFEST-FILE`
- `sync [options] --src TRANSPORT --dest TRANSPORT SOURCE DESTINATION`
- `standalone-sign [options] MANIFEST DOCKER-REFERENCE KEY-FINGERPRINT -o SIGNATURE`
- `standalone-verify [options] MANIFEST DOCKER-REFERENCE KEY-FINGERPRINTS SIGNATURE`
- `generate-sigstore-key [options] --output-prefix PREFIX`
- hidden compatibility commands: `layers`, `untrusted-signature-dump-without-verification`,
  `experimental-image-proxy`

## Transports

- `docker://`
- `dir:`
- `oci:path[:tag]`
- `oci-archive:path[:tag]`
- `docker-archive:path[:docker-reference]`
- `tarball:`
- recognized with explicit errors until implemented: `containers-storage:`, `docker-daemon:`, `sif:`

## Global options

`--debug`, `--insecure-policy`, `--policy`, `--require-signed`, `--registries.d`,
`--registries-conf` (hidden), `--tls-details`, `--override-arch`, `--override-os`,
`--override-variant`, `--command-timeout`, `--tmpdir`, `--user-agent-prefix`,
`--version/-v`, and deprecated hidden `--tls-verify`.

## Exit status

- `0` success
- `1` generic error (message on stderr as `Error: ...`)
- `2` input image/name/manifest not found (best effort)

## Configuration files and environment

- `${REGISTRY_AUTH_FILE}`, `${XDG_RUNTIME_DIR}/containers/auth.json`, Docker-compatible
  `config.json` via `--compat-auth-file`
- `/etc/containers/policy.json` or `--policy` (or `--insecure-policy`)
- `/etc/containers/registries.d` or `--registries.d`
- `/etc/containers/registries.conf` or `--registries-conf`
- `--tls-details` YAML file
- `HOME`, `XDG_RUNTIME_DIR`, `GNUPGHOME`

## Output conventions

- `inspect` prints four-space indented JSON with Go-style field order and `null`/empty
  conventions, or renders Go-template `--format` expressions.
- `list-tags` prints `Repository` and `Tags`.
- `manifest-digest` prints `<algorithm>:<hex>`.
- `copy`/`sync` print progress lines unless `--quiet` / `--dry-run`.

## Intentional deviations

Documented in `README.md` as they are identified:
- `scry` names itself in usage and version messages rather than pretending to be `skopeo`.
- Error wording may be clearer while preserving exit codes and `Error: ...` framing.
