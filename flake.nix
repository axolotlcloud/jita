{
  description = "Just-in-time Kubernetes access CLI and controller";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          jita = pkgs.buildGoModule {
            pname = "jita";
            version = "0.1.0"; # x-release-please-version
            src = ./.;
            subPackages = [ "cmd/jita" ];
            vendorHash = "sha256-D+mZFZxpNglc3O+ZDWuoWoCUf8WXgtRtx+zGW3mSDjU=";
            env.CGO_ENABLED = 0;
            ldflags = [
              "-s"
              "-w"
            ];
            doCheck = false;
            meta = {
              description = "CLI for requesting and approving just-in-time Kubernetes access";
              mainProgram = "jita";
            };
          };
        in
        {
          inherit jita;
          default = jita;
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            go
            golangci-lint
            kustomize
            kubernetes-controller-tools
            setup-envtest
          ];
        };
      });
    };
}
