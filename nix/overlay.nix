{ ... }:
{
  flake.overlays.default = final: _prev: {
    scry = final.callPackage ./_package.nix { };
  };
}
