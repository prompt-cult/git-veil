#!/bin/sh
# Regenerate src/jtd_gen.rs from the RFC 8927 JTD schemas in schemas/.
# The generated validators are committed; keep them in step with the
# schemas (the same policy as the committed man pages/completions).
#
# jtd-codegen emits one self-contained block per schema (header comment,
# `use serde_json::Value;`, then the validator fn). The second block's
# header and import are stripped so the combined file has a single import.
set -eu

repo_root="$(git rev-parse --show-toplevel)"

{
    jtd-codegen --target rust --name TrackedManifestShape \
        "$repo_root/schemas/tracked_manifest.jtd.json"
    jtd-codegen --target rust --name TrackedEntryShape \
        "$repo_root/schemas/tracked_entry.jtd.json" | tail -n +7
} > "$repo_root/src/jtd_gen.rs"
rustfmt "$repo_root/src/jtd_gen.rs"

echo "jtd validators: $repo_root/src/jtd_gen.rs"
