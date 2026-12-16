#!/usr/bin/env bash
set -euo pipefail

product=ftlnav-hub
target=x86_64-unknown-linux-gnu
toolchain=1.100.1

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 OUTPUT_DIRECTORY" >&2
    exit 2
fi

output_directory=$1
if [[ $output_directory != /* ]]; then
    output_directory="$PWD/$output_directory"
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
    echo "Package on Linux x86_64." >&2
    exit 1
fi
if [[ $(rustc "+$toolchain" -vV | sed -n 's/^host: //p') != "$target" ]]; then
    echo "The pinned Rust toolchain must use the x86_64 GNU/Linux host target." >&2
    exit 1
fi
if [[ -n $(git status --porcelain=v1 --untracked-files=all) ]]; then
    echo "Build the candidate from a clean Git checkout and put artifacts outside it." >&2
    exit 1
fi

source_commit=$(git rev-parse --verify HEAD)
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
export LC_ALL=C

build_jobs=${FTLNAV_BUILD_JOBS:-2}
target_directory=${CARGO_TARGET_DIR:-target}
bundle="$product-linux-x86_64-$source_commit"
archive="$bundle.tar.gz"

cargo "+$toolchain" build --locked --release --jobs "$build_jobs" \
    --target "$target" --target-dir "$target_directory" --bin "$product"
if [[ $(git rev-parse --verify HEAD) != "$source_commit" ]] ||
   [[ -n $(git status --porcelain=v1 --untracked-files=all) ]]; then
    echo "The source changed during the build." >&2
    exit 1
fi

mkdir -p -- "$output_directory"
stage=$(mktemp -d -- "$output_directory/.ftlnav-package.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
install -d -m 0755 -- "$stage/$bundle"
install -m 0755 -- "$target_directory/$target/release/$product" "$stage/$bundle/$product"
install -m 0644 -- LICENSE README.md "packaging/$product@.service" "$stage/$bundle/"
install -m 0644 -- docs/install.md "$stage/$bundle/INSTALL.md"
install -m 0644 -- docs/install.zh-CN.md "$stage/$bundle/INSTALL.zh-CN.md"
{
    printf 'source_commit=%s\n' "$source_commit"
    printf 'target=%s\n' "$target"
    printf 'toolchain=%s\n' "$toolchain"
    "$stage/$bundle/$product" --version
} > "$stage/$bundle/BUILD-INFO.txt"
chmod 0644 -- "$stage/$bundle/BUILD-INFO.txt"

(
    cd -- "$stage"
    tar --sort=name --format=ustar --mtime="@$SOURCE_DATE_EPOCH" \
        --owner=0 --group=0 --numeric-owner -cf - "$bundle" |
        gzip -n > "$archive"
    sha256sum -- "$archive" > "$archive.sha256"
)
mv -- "$stage/$archive" "$stage/$archive.sha256" "$output_directory/"
printf '%s/%s\n%s/%s.sha256\n' "$output_directory" "$archive" "$output_directory" "$archive"
