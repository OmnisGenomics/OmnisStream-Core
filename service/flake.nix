{
  description = "OmnisStream service";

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

          commonCargoLock = {
            lockFile = ./Cargo.lock;
            outputHashes = {
              "omnisstream-0.1.0" = "sha256-RCMQorY/LZjMXvmHlS/+oaUEapFSvCg6ziVm5zUdEUM=";
            };
          };

          installCoreSpecProto = ''
            mkdir -p /build/spec/omnisstream-spec/proto
            cp -R proto_vendor/* /build/spec/omnisstream-spec/proto/
          '';

          omnisstream-service = pkgs.rustPlatform.buildRustPackage {
            pname = "omnisstream-service";
            inherit version;
            src = ./.;
            cargoLock = commonCargoLock;

            nativeBuildInputs = [
              pkgs.pkg-config
            ];

            postInstall = ''
              notices="$out/share/omnisstream"
              install -Dm644 -t "$notices" LICENSE NOTICE
              ${pkgs.python3}/bin/python3 tools/release_notices.py \
                --lock Cargo.lock --vendor "$cargoDeps" \
                --output "$notices/THIRD_PARTY_NOTICES.txt"
            '';

            doCheck = false;

            preBuild = installCoreSpecProto;

            buildPhase = ''
              runHook preBuild
              cargo build --jobs "$NIX_BUILD_CORES" --release -p omnisstreamd -p omnisstream-replicate -p omnisstreamd_bench
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              install -Dm755 target/release/omnisstreamd "$out/bin/omnisstreamd"
              install -Dm755 target/release/omnisstream-replicate "$out/bin/omnisstream-replicate"
              install -Dm755 target/release/omnisstreamd_bench "$out/bin/omnisstreamd_bench"
              runHook postInstall
            '';
          };

          container-image = pkgs.dockerTools.buildLayeredImage {
            name = "omnisstreamd";
            tag = version;
            contents = [
              pkgs.cacert
              (pkgs.runCommand "omnisstreamd-ca-sources" { } ''
                dir="$out/share/omnisstream/nss-cacert"
                install -Dm644 ${pkgs.cacert.src} "$dir/certdata.txt"
                install -Dm644 ${./licenses/MPL-2.0.txt} "$dir/MPL-2.0.txt"
              '')
              omnisstream-service
            ];
            config = {
              Entrypoint = [ "${omnisstream-service}/bin/omnisstreamd" ];
              Cmd = [ "serve" ];
              ExposedPorts = {
                "8080/tcp" = { };
              };
              User = "10001:10001";
            };
            extraCommands = ''
              mkdir -p etc tmp var/lib/omnisstream
              echo 'omnisstream:x:10001:10001:OmnisStream service:/var/lib/omnisstream:/sbin/nologin' > etc/passwd
              echo 'omnisstream:x:10001:' > etc/group
            '';
          };

          release-archive = pkgs.stdenvNoCC.mkDerivation {
            pname = "omnisstream-service-release-archive";
            inherit version;
            src = ./.;
            nativeBuildInputs = [
              pkgs.coreutils
              pkgs.zip
              pkgs.unzip
            ];
            dontConfigure = true;
            dontBuild = true;
            installPhase = ''
              runHook preInstall
              mkdir -p "$out/pkg" "$out/dist"
              cp ${omnisstream-service}/bin/omnisstreamd "$out/pkg/omnisstreamd"
              cp ${omnisstream-service}/bin/omnisstream-replicate "$out/pkg/omnisstream-replicate"
              cp ${omnisstream-service}/bin/omnisstreamd_bench "$out/pkg/omnisstreamd_bench"
              cp SPEC_PIN.txt "$out/pkg/SPEC_PIN.txt"
              cp ${omnisstream-service}/share/omnisstream/{LICENSE,NOTICE,THIRD_PARTY_NOTICES.txt} "$out/pkg/"

              (
                cd "$out/pkg"
                export LC_ALL=C
                sha256sum * > SHA256SUMS
                sha256sum --check --strict SHA256SUMS
                TZ=UTC touch -t 198001010000 ./*
                zip -X -q "$out/dist/omnisstream-service-v${version}-${targetTriple}.zip" *
              )

              (
                cd "$out/dist"
                unzip -tq *.zip
                sha256sum *.zip > SHA256SUMS
                sha256sum --check --strict SHA256SUMS
              )
              runHook postInstall
            '';
          };
        in
        {
          default = omnisstream-service;
          inherit omnisstream-service container-image release-archive;
        }
      );

      checks = forAllSystems (
        pkgs:
        let
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.omnisstream-service;
          installCoreSpecProto = ''
            mkdir -p /build/spec/omnisstream-spec/proto
            cp -R proto_vendor/* /build/spec/omnisstream-spec/proto/
          '';
          mkCargoCheck =
            name: command:
            pkgs.rustPlatform.buildRustPackage {
              pname = "omnisstream-service-${name}";
              version = "0.1.0";
              src = ./.;
              cargoLock = {
                lockFile = ./Cargo.lock;
                outputHashes = {
                  "omnisstream-0.1.0" = "sha256-RCMQorY/LZjMXvmHlS/+oaUEapFSvCg6ziVm5zUdEUM=";
                };
              };
              nativeBuildInputs = [
                pkgs.clippy
                pkgs.pkg-config
                pkgs.rustfmt
              ];
              preBuild = installCoreSpecProto;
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
          inherit package;
          release-archive = self.packages.${pkgs.stdenv.hostPlatform.system}.release-archive;
          container-image = self.packages.${pkgs.stdenv.hostPlatform.system}.container-image;

          compatibility = pkgs.runCommand "omnisstream-service-compatibility" {
            nativeBuildInputs = [
              pkgs.bash
              pkgs.ripgrep
              pkgs.python3
            ];
            src = ./.;
          } ''
            cp -R "$src" source
            chmod -R u+w source
            cd source
            bash tools/check_compat.sh
            mkdir -p "$out"
          '';

          fmt = mkCargoCheck "fmt" ''
            cargo fmt --check
          '';

          clippy = mkCargoCheck "clippy" ''
            cargo clippy --workspace --all-targets -- -D warnings
          '';

          tests-posix = mkCargoCheck "tests-posix" ''
            cargo test --workspace
          '';

          tests-uring = mkCargoCheck "tests-uring" ''
            export OMNISSTREAM_TEST_DISK_BACKEND=uring
            cargo test --workspace
          '';

          bench-mini = mkCargoCheck "bench-mini" ''
            cargo run -q -p omnisstreamd_bench -- compare --preset ci --out-dir bench_out
          '';

          bench-scripts = pkgs.runCommand "omnisstream-service-bench-scripts" {
            nativeBuildInputs = [
              pkgs.python3
            ];
            src = ./.;
          } ''
            cp -R "$src" source
            chmod -R u+w source
            cd source
            python3 tools/bench_render_test.py
            python3 tools/bench_regress_test.py
            python3 tools/bench_prune_test.py
            mkdir -p "$out"
          '';

          version-smoke = pkgs.runCommand "omnisstream-service-version-smoke" {
            nativeBuildInputs = [
              pkgs.python3
            ];
          } ''
            ${package}/bin/omnisstreamd version | tee version.txt
            python3 - <<'PY'
            import pathlib
            text = pathlib.Path("version.txt").read_text(encoding="utf-8", errors="replace")
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            assert len(lines) >= 3, lines
            keys = {ln.split(" ", 1)[0] for ln in lines[1:]}
            assert "git_commit" in keys
            assert "spec_pin" in keys
            PY
            mkdir -p "$out"
          '';
        }
      );

      apps = forAllSystems (
        pkgs:
        let
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.omnisstream-service;
          bench-report = pkgs.writeShellApplication {
            name = "omnisstream-service-bench-report";
            runtimeInputs = [
              package
              pkgs.coreutils
              pkgs.python3
            ];
            text = ''
              set -euo pipefail

              preset="''${BENCH_PRESET:-default}"
              backend="''${BENCH_BACKEND:-uring}"

              mkdir -p bench_out benchmarks
              omnisstreamd_bench run \
                --backend "$backend" \
                --preset "$preset" \
                --out bench_out/bench.json

              python3 tools/bench_regress.py \
                --baseline benchmarks/latest.json \
                --new bench_out/bench.json \
                --warn 2 \
                --fail 5

              python3 tools/bench_render.py \
                --bench bench_out/bench.json \
                --out-dir benchmarks \
                --readme README.md
              python3 tools/bench_prune.py --dir benchmarks --keep 30

              {
                echo "# OmnisStream service benchmark"
                echo
                echo "- Preset: $preset"
                echo "- Backend: $backend"
                echo "- JSON: bench_out/bench.json"
                echo "- Latest report: benchmarks/latest.md"
                echo
                cat benchmarks/latest.md
              } > "''${REPORT_PATH:-maintenance-report.md}"
            '';
          };
          soak-nightly = pkgs.writeShellApplication {
            name = "omnisstream-service-soak-nightly";
            runtimeInputs = [
              pkgs.cargo
              pkgs.rustc
            ];
            text = ''
              set -euo pipefail
              export RUST_BACKTRACE=1
              export OMNISSTREAM_TEST_DISK_BACKEND="''${OMNISSTREAM_TEST_DISK_BACKEND:-uring}"
              export OMNISSTREAM_SOAK_SECONDS="''${OMNISSTREAM_SOAK_SECONDS:-7200}"
              export OMNISSTREAM_SOAK_CONCURRENCY="''${OMNISSTREAM_SOAK_CONCURRENCY:-32}"
              cargo test -p omnisstream_service --test chaos_soak chaos_soak_nightly -- --ignored --nocapture
            '';
          };
        in
        {
          bench-report = {
            type = "app";
            program = "${bench-report}/bin/omnisstream-service-bench-report";
          };
          soak-nightly = {
            type = "app";
            program = "${soak-nightly}/bin/omnisstream-service-soak-nightly";
          };
        }
      );

      devShells = forAllSystems (
        pkgs:
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.cargo
              pkgs.rustc
              pkgs.rustfmt
              pkgs.clippy
              pkgs.pkg-config
              pkgs.python3
              pkgs.ripgrep
            ];
          };
        }
      );
    };
}
