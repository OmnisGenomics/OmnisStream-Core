{
  description = "OmnisStream adapters";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          version = "0.1.0";
          targetTriple = pkgs.stdenv.hostPlatform.config;
          cargoLock = {
            lockFile = ./Cargo.lock;
            outputHashes = {
              "omnisstream-0.1.0" = "sha256-79STPvyh+kEpl4kktdhbPQUD0k2tCMu83bon6t7D638=";
            };
          };
          omnisstreamCoreSrc = pkgs.fetchgit {
            url = "https://github.com/OmnisGenomics/OmnisStream-Core";
            rev = "8dd68aa8f9b62fc28a9c55fdd495d67f62f4a1c9";
            hash = "sha256-79STPvyh+kEpl4kktdhbPQUD0k2tCMu83bon6t7D638=";
            fetchSubmodules = true;
          };
          installOmnisstreamSpec = ''
            rm -rf /build/spec
            cp -R ${omnisstreamCoreSrc}/spec /build/spec
            chmod -R u+w /build/spec
          '';

          omnisstream-adapters = pkgs.rustPlatform.buildRustPackage {
            pname = "omnisstream-adapters";
            inherit version;

            src = pkgs.lib.cleanSource ./.;

            inherit cargoLock;

            cargoBuildFlags = [
              "-p"
              "omnisstream_adapters_cli"
            ];

            postConfigure = installOmnisstreamSpec;

            postInstall = ''
              notices="$out/share/omnisstream"
              install -Dm644 -t "$notices" LICENSE NOTICE
              ${pkgs.python3}/bin/python3 tools/release_notices.py \
                --lock Cargo.lock --vendor "$cargoDeps" \
                --output "$notices/THIRD_PARTY_NOTICES.txt"
            '';

            doCheck = false;

            meta = {
              description = "Genomics-aware adapters and framing layers built on top of OmnisStream Core";
              homepage = "https://github.com/OmnisGenomics/OmnisStream-Core/tree/preview-2026-12-12/adapters";
              license = pkgs.lib.licenses.asl20;
              mainProgram = "omnisstream-adapters";
            };
          };

          release-archive = pkgs.runCommand "omnisstream-adapters-release-${version}" { nativeBuildInputs = [ pkgs.zip pkgs.unzip ]; } ''
            set -euo pipefail

            package_dir="$out/pkg-${targetTriple}"
            mkdir -p "$package_dir"
            cp ${omnisstream-adapters}/share/omnisstream/{LICENSE,NOTICE,THIRD_PARTY_NOTICES.txt} "$package_dir/"

            cp ${omnisstream-adapters}/bin/omnisstream-adapters "$package_dir/omnisstream-adapters"
            cp ${./COMPATIBILITY.toml} "$package_dir/COMPATIBILITY.toml"

            (
              cd "$package_dir"
              export LC_ALL=C
              sha256sum * > SHA256SUMS
              sha256sum --check --strict SHA256SUMS
              TZ=UTC touch -t 198001010000 ./*
              zip -X "$out/omnisstream-adapters-v${version}-${targetTriple}.zip" *
            )

            (
              cd "$out"
              unzip -tq *.zip
              sha256sum *.zip > SHA256SUMS
              sha256sum --check --strict SHA256SUMS
            )
          '';
        in
        {
          default = omnisstream-adapters;
          inherit omnisstream-adapters release-archive;
        }
      );

      checks = forAllSystems (
        pkgs:
        let
          version = "0.1.0";
          cargoLock = {
            lockFile = ./Cargo.lock;
            outputHashes = {
              "omnisstream-0.1.0" = "sha256-79STPvyh+kEpl4kktdhbPQUD0k2tCMu83bon6t7D638=";
            };
          };
          omnisstreamCoreSrc = pkgs.fetchgit {
            url = "https://github.com/OmnisGenomics/OmnisStream-Core";
            rev = "8dd68aa8f9b62fc28a9c55fdd495d67f62f4a1c9";
            hash = "sha256-79STPvyh+kEpl4kktdhbPQUD0k2tCMu83bon6t7D638=";
            fetchSubmodules = true;
          };
          installOmnisstreamSpec = ''
            rm -rf /build/spec
            cp -R ${omnisstreamCoreSrc}/spec /build/spec
            chmod -R u+w /build/spec
          '';

          commonNativeBuildInputs = [
            pkgs.bash
            pkgs.cargo
            pkgs.clippy
            pkgs.ripgrep
            pkgs.rustc
            pkgs.rustfmt
          ];

          mkCargoCheck =
            name: command:
            pkgs.stdenvNoCC.mkDerivation {
              pname = "omnisstream-adapters-${name}";
              version = "0.1.0";
              src = pkgs.lib.cleanSource ./.;
              nativeBuildInputs = commonNativeBuildInputs;
              dontConfigure = true;
              buildPhase = ''
                runHook preBuild
                ${command}
                runHook postBuild
              '';
              installPhase = ''
                mkdir -p "$out"
                touch "$out/${name}"
              '';
            };

          mkCargoBuildCheck =
            name: command:
            pkgs.rustPlatform.buildRustPackage {
              pname = "omnisstream-adapters-${name}";
              inherit version cargoLock;
              src = pkgs.lib.cleanSource ./.;
              nativeBuildInputs = commonNativeBuildInputs;
              postConfigure = installOmnisstreamSpec;
              cargoBuildFlags = [ ];
              buildPhase = ''
                runHook preBuild
                export CARGO_BUILD_JOBS="$NIX_BUILD_CORES"
                export RUST_TEST_THREADS="$NIX_BUILD_CORES"
                export RAYON_NUM_THREADS="$NIX_BUILD_CORES"
                ${command}
                runHook postBuild
              '';
              installPhase = ''
                mkdir -p "$out"
                touch "$out/${name}"
              '';
              doCheck = false;
            };
        in
        {
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
          release-archive = self.packages.${pkgs.stdenv.hostPlatform.system}.release-archive;
          compat = mkCargoCheck "compat" "bash tools/check_compat.sh";
          fmt = mkCargoCheck "fmt" "cargo fmt --all -- --check";
          clippy = mkCargoBuildCheck "clippy" "cargo clippy --all-targets --all-features -- -D warnings";
          tests = mkCargoBuildCheck "tests" "cargo test --workspace";
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.cargo
            pkgs.clippy
            pkgs.ripgrep
            pkgs.rustc
            pkgs.rustfmt
          ];
        };
      });
    };
}
