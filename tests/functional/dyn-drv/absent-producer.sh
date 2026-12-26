#!/usr/bin/env bash

source common.sh

producerDrv=$(nix-instantiate ./text-hashed-output.nix -A detachedProducingDrv)
builtDrv=$(nix build "${producerDrv}^out" --no-link --print-out-paths)

nix-store --delete "$producerDrv"
[[ ! -e "$producerDrv" && -e "$builtDrv" ]]

# The produced derivation is still valid and resolved through the build trace,
# so building it must not require the deleted producer derivation to be valid.
out=$(nix build "${producerDrv}^out^out" --no-link --print-out-paths)

[[ "$(cat "$out/hello")" == "Hello World" ]]
[[ ! -e "$producerDrv" ]]
