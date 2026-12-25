{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs?ref=nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    flake-compat = {
      url = "github:NixOS/flake-compat";
      flake = false;
    };
    unit2nix = {
      url = "github:brittonr/unit2nix/bf5ab90a9e596247e42c4ef32aefc94b80ff095e";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = inputs@{ flake-parts, nixpkgs, unit2nix, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = nixpkgs.lib.systems.flakeExposed;
      perSystem = { system, pkgs, ... }:
        let
          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            filter = path: type:
              let base = builtins.baseNameOf path;
              in (pkgs.lib.cleanSourceFilter path type) && base != "target" && base != "result";
          };
          extraCrateOverrides = {
            aws-lc-sys = _attrs: {
              nativeBuildInputs = [ pkgs.cmake pkgs.perl ];
              dontUseCmakeConfigure = true;
              env.AWS_LC_SYS_CMAKE_BUILDER = 1;
            };
          };
          ws =
            if system == "x86_64-linux" then
              unit2nix.lib.${system}.buildFromUnitGraph {
                inherit pkgs src extraCrateOverrides;
                resolvedJson = ./build-plan.json;
              }
            else
              unit2nix.lib.${system}.buildFromUnitGraphAuto {
                inherit pkgs src extraCrateOverrides;
                includeDev = true;
              };
          package = ws.workspaceMembers."dyndns-rfc2136".build;
        in {
          packages.default = package;
          packages.dyndns-rfc2136 = package;
          checks.default = ws.test.check."dyndns-rfc2136";
          checks.clippy = ws.clippy.allWorkspaceMembers;
          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              cargo clippy cmake ninja perl pkg-config rust-analyzer rustc rustfmt
              unit2nix.packages.${system}.default
            ];
          };
          formatter = pkgs.nixfmt-tree;
        };
    };
}
