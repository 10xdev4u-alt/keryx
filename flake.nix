{
  description = "keryx — one binary that owns the Nous Portal credential";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
      version = self.shortRev or "0.1.0-dev";
    in {
      packages = forAllSystems (system: pkgs: {
        keryx = pkgs.buildGoModule {
          pname = "keryx";
          inherit version;
          src = self;
          vendorHash = null;
          subPackages = [ "cmd/keryx" ];
          ldflags = [ "-s" "-w" "-X" "main.version=${version}" ];
          env.CGO_ENABLED = 0;
          # Native CI runs go test and -race on every commit; this derivation
          # is the pinned release artifact (docs/adr/0008-nix-pinned-toolchain.md).
          doCheck = false;
          meta = {
            description = "One binary that owns the Nous Portal credential";
            license = pkgs.lib.licenses.mit;
            mainProgram = "keryx";
          };
        };
        default = self.packages.${system}.keryx;
      });

      checks = forAllSystems (system: pkgs: {
        inherit (self.packages.${system}) keryx;
      });

      apps = forAllSystems (system: pkgs:
        let app = {
          type = "app";
          program = "${self.packages.${system}.keryx}/bin/keryx";
          meta.description = "Run keryx";
        };
        in {
          keryx = app;
          default = app;
        });
    };
}
