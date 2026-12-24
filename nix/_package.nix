{
  lib,
  rustPlatform,
  openssl,
  pkg-config,
  ...
}:
let
  workspace = lib.importTOML ../Cargo.toml;
  crate = lib.importTOML ../crates/scry/Cargo.toml;

  pname = crate.package.name;
in
rustPlatform.buildRustPackage {
  inherit pname;
  version = workspace.workspace.package.version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../README.md
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  cargoBuildFlags = [
    "--package"
    pname
  ];

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ openssl ];

  meta = {
    inherit (crate.package) description;
    mainProgram = pname;
    license = with lib.licenses; [
      mit
      asl20
    ];
  };
}
