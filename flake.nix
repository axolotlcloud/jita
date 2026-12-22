{
  description = "Just-in-time Kubernetes access CLI and controller";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Ceph v19.2.3, the version Rook runs, for the jita-ceph-actuator caps
    # harness (hack/ceph-harness).
    nixpkgs-ceph.url = "github:NixOS/nixpkgs/nixos-25.11";
  };

  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-ceph,
    }:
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
            version = "0.4.1"; # x-release-please-version
            src = ./.;
            subPackages = [ "cmd/jita" ];
            vendorHash = "sha256-YfikCh0Y+abNGRMCc97WWHMh+SotwjHG7AVWG3Bv8Ug=";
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

      devShells = forAllSystems (
        pkgs:
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              go
              golangci-lint
              kustomize
              kubernetes-controller-tools
              setup-envtest
            ];
          };
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
          let
            inherit (nixpkgs-ceph.legacyPackages.${pkgs.stdenv.hostPlatform.system}) ceph;
          in
          {
            ceph-harness = pkgs.mkShell {
              packages = [
                pkgs.go
                ceph
              ];
              JITA_CEPH_PYTHON = "${ceph.python}/bin/python3";
              JITA_CEPH_PYTHON_SITE = "${ceph}/${ceph.python.sitePackages}";
            };
          }
        )
      );
    };
}
