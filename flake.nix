{
  description = "unambient: secrets brokered by workload identity instead of ambient uid access";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
    in
    {
      packages.${system} = rec {
        unambient = pkgs.python3Packages.callPackage ./nix/package.nix { };
        default = unambient;
      };

      nixosModules = rec {
        unambient = import ./nix/module.nix self;
        default = unambient;
      };

      checks.${system} = {
        package = self.packages.${system}.unambient;
        vm = pkgs.testers.runNixOSTest (import ./nix/test.nix self);
      };
    };
}
