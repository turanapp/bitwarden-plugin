#!/bin/sh
set -eu
plugin_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
build_dir="$plugin_dir/target"
package_dir="$build_dir/plugin-packages/bitwarden"
cargo build --release --locked --manifest-path "$plugin_dir/Cargo.toml" --target-dir "$build_dir" --bin turan-bitwarden
mkdir -p "$package_dir"
install -m 755 "$build_dir/release/turan-bitwarden" "$package_dir/turan-bitwarden"
for name in turan-plugin.json README.md LICENSE; do
    install -m 644 "$plugin_dir/$name" "$package_dir/$name"
done
cargo run --quiet --locked --manifest-path "$plugin_dir/Cargo.toml" --target-dir "$build_dir" --features release-tools --bin package-release
