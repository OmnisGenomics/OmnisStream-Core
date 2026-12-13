{
  description = "OmnisStream Performance";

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

          omnisstream-enterprise = pkgs.rustPlatform.buildRustPackage {
            pname = "omnisstream-enterprise";
            inherit version cargoLock;

            src = pkgs.lib.cleanSource ./.;

            cargoBuildFlags = [
              "-p"
              "omnisstream_enterprise_cli"
              "-p"
              "omnisstream_enterprise_bench"
            ];

            postConfigure = installOmnisstreamSpec;

            installPhase = ''
              runHook preInstall

              install -Dm755 "target/${targetTriple}/release/omnisstream-enterprise" \
                "$out/bin/omnisstream-enterprise"
              install -Dm755 "target/${targetTriple}/release/omnisstream_enterprise_bench" \
                "$out/bin/omnisstream_enterprise_bench"

              ln -s omnisstream-enterprise "$out/bin/omnisstream-performance"
              ln -s omnisstream_enterprise_bench "$out/bin/omnisstream-performance-bench"
              runHook postInstall
            '';

            postInstall = ''
              notices="$out/share/omnisstream"
              install -Dm644 -t "$notices" LICENSE NOTICE
              ${pkgs.python3}/bin/python3 tools/release_notices.py \
                --lock Cargo.lock --vendor "$cargoDeps" \
                --output "$notices/THIRD_PARTY_NOTICES.txt"
            '';

            doCheck = false;

            meta = {
              description = "Linux io_uring extensions for OmnisStream Core";
              homepage = "https://github.com/OmnisGenomics/OmnisStream-Core/tree/preview-2026-12-12/performance";
              license = pkgs.lib.licenses.asl20;
              mainProgram = "omnisstream-performance";
            };
          };

          release-archive = pkgs.runCommand "omnisstream-enterprise-release-${version}" { nativeBuildInputs = [ pkgs.zip pkgs.unzip ]; } ''
            set -euo pipefail

            package_dir="$out/pkg-${targetTriple}"
            mkdir -p "$package_dir"
            cp ${omnisstream-enterprise}/share/omnisstream/{LICENSE,NOTICE,THIRD_PARTY_NOTICES.txt} "$package_dir/"

            cp ${omnisstream-enterprise}/bin/omnisstream-enterprise "$package_dir/omnisstream-enterprise"
            cp ${omnisstream-enterprise}/bin/omnisstream_enterprise_bench "$package_dir/omnisstream_enterprise_bench"
            cp ${./COMPATIBILITY.toml} "$package_dir/COMPATIBILITY.toml"
            cp ${omnisstream-enterprise}/bin/omnisstream-performance "$package_dir/"
            cp ${omnisstream-enterprise}/bin/omnisstream-performance-bench "$package_dir/"
            cp ${./BENCH_RUNBOOK.md} "$package_dir/BENCH_RUNBOOK.md"

            (
              cd "$package_dir"
              export LC_ALL=C
              sha256sum * > SHA256SUMS
              sha256sum --check --strict SHA256SUMS
              TZ=UTC touch -t 198001010000 ./*
              zip -X "$out/omnisstream-performance-v${version}-${targetTriple}.zip" *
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
          default = omnisstream-enterprise;
          omnisstream-performance = omnisstream-enterprise;
          inherit omnisstream-enterprise release-archive;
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

          mkSimpleCheck =
            name: command:
            pkgs.stdenvNoCC.mkDerivation {
              pname = "omnisstream-enterprise-${name}";
              inherit version;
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

          mkCargoCheck =
            name: command:
            pkgs.rustPlatform.buildRustPackage {
              pname = "omnisstream-enterprise-${name}";
              inherit version cargoLock;
              src = pkgs.lib.cleanSource ./.;
              nativeBuildInputs = commonNativeBuildInputs;
              cargoBuildFlags = [ ];
              postConfigure = installOmnisstreamSpec;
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
          compat = mkSimpleCheck "compat" "bash tools/check_compat.sh";
          fmt = mkSimpleCheck "fmt" "cargo fmt --all -- --check";
          clippy = mkCargoCheck "clippy" "cargo clippy --all-targets --all-features -- -D warnings";
          tests = mkCargoCheck "tests" "cargo test --workspace";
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
