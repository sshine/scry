# Prebuilt release binaries, for consumers who want scry without a Rust toolchain
# entering their build closure.
#
# The pinned version deliberately trails Cargo.toml: it names the last tag whose
# artifacts are published, not whatever the working tree happens to claim. Bump it
# once a tag's Release workflow has finished; `just release-hashes <tag>` prints the
# values.
#
# The hashes are of the tarballs the release publishes, so they can be checked against
# the .sha256 assets rather than taken on faith. Systems absent from `hashes` do not get
# the package, which is what keeps it off Darwin, since the release builds only Linux.
#
# The values below are lib.fakeHash on purpose: the first `nix build .#scry-bin`
# fails with the real hash in the mismatch message, which is the intended way to fill
# them in before the first tag exists. Replace both as soon as `just release-hashes`
# can reach the published assets.
{ ... }:
{
  perSystem =
    {
      system,
      pkgs,
      lib,
      ...
    }:
    let
      release = {
        version = "0.1.0";
        hashes = {
          "x86_64-linux" = lib.fakeHash;
          "aarch64-linux" = lib.fakeHash;
        };
      };

      triple = {
        "x86_64-linux" = "x86_64-unknown-linux-musl";
        "aarch64-linux" = "aarch64-unknown-linux-musl";
      };

      tag = "v${release.version}";

      tarball = pkgs.fetchurl {
        url = "https://github.com/sshine/scry/releases/download/${tag}/scry-${tag}-${triple.${system}}.tar.gz";
        hash = release.hashes.${system};
      };
    in
    lib.optionalAttrs (release.hashes ? ${system}) {
      packages.scry-bin =
        pkgs.runCommand "scry-bin-${release.version}"
          {
            meta = {
              description = "A small Rust drop-in replacement for skopeo (prebuilt)";
              mainProgram = "scry";
              license = with lib.licenses; [
                mit
                asl20
              ];
              platforms = lib.attrNames release.hashes;
              sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
            };
          }
          ''
            tar -xzf ${tarball}
            install -Dm755 scry $out/bin/scry
          '';
    };
}
