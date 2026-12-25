# Cross-compilation for the release artifacts.
#
# Releases ship statically linked musl binaries so they run on any Linux without
# matching a glibc version, which is the common failure mode for a distributed
# terminal binary.
#
# Unlike a pure-Rust crate, scry pulls in C and assembly through aws-lc-sys, ring,
# zstd-sys and openssl-sys, so both musl targets need a C toolchain, cmake and
# perl, not merely a linker.
#
# The body is guarded to x86_64-linux because import-tree imports every module on
# every configured system. Without the guard, a Darwin devshell would get a Linux
# cross toolchain.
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
      targets = {
        "x86_64-unknown-linux-musl" = pkgs.pkgsCross.musl64.stdenv.cc;
        "aarch64-unknown-linux-musl" = pkgs.pkgsCross.aarch64-multiplatform-musl.stdenv.cc;
      };

      underscore = builtins.replaceStrings [ "-" ] [ "_" ];
      shout = target: lib.toUpper (underscore target);
      toolFor = target: tool: "${targets.${target}}/bin/${target}-${tool}";

      envFor = target: [
        {
          name = "CARGO_TARGET_${shout target}_LINKER";
          value = toolFor target "cc";
        }
        {
          name = "CC_${underscore target}";
          value = toolFor target "cc";
        }
        {
          name = "CXX_${underscore target}";
          value = toolFor target "c++";
        }
        {
          name = "AR_${underscore target}";
          value = toolFor target "ar";
        }
      ];
    in
    lib.optionalAttrs (system == "x86_64-linux") {
      devshells.default = {
        packages = builtins.attrValues targets ++ [
          pkgs.cmake
          pkgs.gnumake
          pkgs.perl
          pkgs.which
        ];
        env = lib.concatMap envFor (builtins.attrNames targets);
      };

      # Exposed so CI can resolve the cross compilers without entering the devshell.
      packages.musl-cross-cc = pkgs.linkFarm "musl-cross-cc" (
        lib.mapAttrsToList (name: path: { inherit name path; }) targets
      );
    };
}
