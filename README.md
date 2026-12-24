# scry

A small Rust drop-in replacement for [skopeo](https://github.com/podman-container-tools/skopeo).

`scry` works with container images and image registries using the same
transport syntax, commands, flags, output formats and exit codes as skopeo.
It is an independent implementation in Rust.

## Installation

With Nix:

```console
nix run github:sshine/scry -- --help
```

Or build with Cargo:

```console
cargo build --release
```
