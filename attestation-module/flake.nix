{
  description = "monero_attestation_module: Monero on LEZ (relaying, attestation reads, inclusion evidence) as a Logos core module.";

  inputs = {
    logos-module-builder.url = "github:logos-co/logos-module-builder";
    # Dependencies: only their contracts are consumed, for the typed clients.
    monero_node_module = {
      url = "github:logos-co/logos-monero-node-module";
      inputs.logos-module-builder.follows = "logos-module-builder";
    };
    lez_core = {
      url = "github:logos-blockchain/logos-execution-zone-module/5abb440364b73549b4c1787f6a3affd9f654f629";
      inputs.logos-module-builder.follows = "logos-module-builder";
    };
    # monero_node_module's own dependency, which it does not publish (below).
    tor_module.follows = "monero_node_module/tor_module";
  };

  outputs = inputs@{ self, logos-module-builder, ... }:
    let
      module = logos-module-builder.lib.mkLogosModule {
        src = ./.;
        configFile = ./metadata.json;
        flakeInputs = inputs;
      };
      lib = logos-module-builder.inputs.nixpkgs.lib;
      # monero_node_module's flake publishes no `config`, so a flake that
      # bundles this module with its dependencies (Basecamp's launcher for
      # ui/, `nix run ./ui`) cannot see that it needs tor_module and leaves
      # it out. Name it with this module's dependencies, for bundling only:
      # metadata.json lists what this module calls.
      withTor = c: c // { dependencies = (c.dependencies or [ ]) ++ [ "tor_module" ]; };
      # `e2e-deps`: every module this one loads with, each as its portable
      # install (`modules/<name>/`), for a portable logosctl's `modules_dirs`.
      tree = name: installs: system:
        logos-module-builder.inputs.nixpkgs.legacyPackages.${system}.runCommand name { } ''
          mkdir -p $out/modules
          ${lib.concatMapStrings (i: "cp -r ${i}/modules/. $out/modules/\n") installs}
        '';
      deps = system: [
        inputs.monero_node_module.packages.${system}.install-portable
        inputs.tor_module.packages.${system}.install-portable
        inputs.lez_core.packages.${system}.install-portable
      ];
    in
    module // {
      configFor = lib.mapAttrs (_: withTor) module.configFor;
      packages = lib.mapAttrs
        (system: pkgs: pkgs // lib.optionalAttrs (lib.hasSuffix "-linux" system) {
          e2e-deps = tree "monero-attestation-e2e-deps" (deps system) system;
        })
        module.packages;
    };
}
