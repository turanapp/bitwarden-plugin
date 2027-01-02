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
# Sign the staged executable: later Cargo invocations may restore build outputs
# from its cache, so the release signature must not depend on target/release.
if [ -n "${TURAN_DEVELOPER_ID:-}" ]; then
    case "$TURAN_DEVELOPER_ID" in
        "Developer ID Application: "*) ;;
        *) printf '%s\n' "TURAN_DEVELOPER_ID must be a Developer ID Application identity." >&2; exit 1 ;;
    esac
    /usr/bin/codesign --force --options runtime --timestamp --sign "$TURAN_DEVELOPER_ID" "$package_dir/turan-bitwarden"
    /usr/bin/codesign --verify --strict "$package_dir/turan-bitwarden"
fi
cargo run --quiet --locked --manifest-path "$plugin_dir/Cargo.toml" --target-dir "$build_dir" --features release-tools --bin package-release
