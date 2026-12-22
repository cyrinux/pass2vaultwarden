{
  description = "Migrate a pass store to Bitwarden/Vaultwarden, keep both in sync (pvw), and tidy the vault";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # The package, as a function of a nixpkgs set, so it also works as an overlay.
      pvwFor = pkgs:
        let
          inherit (pkgs) lib;
          manifest = (lib.importTOML ./pyproject.toml).project;
        in
        pkgs.python3Packages.buildPythonApplication {
          pname = "pvw";
          inherit (manifest) version;

          # Only the sources pyproject.toml builds; a README edit does not rebuild.
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./pyproject.toml
              ./pass2vaultwarden.py
              ./pvw
              ./tests
            ];
          };

          pyproject = true;
          build-system = [ pkgs.python3Packages.setuptools ];

          nativeCheckInputs = [ pkgs.python3Packages.pytestCheckHook ];
          # tests/test_integration.py needs a real gpg-agent + pass store.
          disabledTestPaths = [ "tests/test_integration.py" ];

          # Fallbacks only: the user's own pass (with its extensions) and bw win.
          makeWrapperArgs = [ "--suffix" "PATH" ":" (lib.makeBinPath [ pkgs.pass pkgs.bitwarden-cli pkgs.git ]) ];

          meta = {
            description = "Keep a pass store and a Vaultwarden vault in sync, and tidy the vault";
            homepage = "https://github.com/cyrinux/pass2vaultwarden";
            license = lib.licenses.mit;
            mainProgram = "pvw";
            platforms = lib.platforms.linux;
          };
        };
    in
    {
      packages = forAllSystems (pkgs: rec {
        pvw = pvwFor pkgs;
        default = pvw;
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${pvwFor pkgs}/bin/pvw";
          meta.description = "Keep a pass store and a Vaultwarden vault in sync, and tidy the vault";
        };
      });

      overlays.default = final: _prev: { pvw = pvwFor final; };

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ (pvwFor pkgs) ];
          packages = [ pkgs.python3Packages.pytest ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixpkgs-fmt);
    };
}
