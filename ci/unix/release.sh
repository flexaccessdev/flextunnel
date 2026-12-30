#!/usr/bin/env bash
# What each target of a release made without GitHub Actions builds
# (scripts/publish-release.sh; the contract is at the top of
# ../devtools/release/publish-release.sh). It makes what
# .github/workflows/release.yml makes: change the two together. The Windows
# binary and installer are ci/windows/ci.ps1 -Package. Like the workflow, it
# runs no clippy and no tests.
#
# Dialect: bash 3.2 (macvm).
set -euo pipefail

cd "$(dirname "$0")/../.."
export PATH="$HOME/.cargo/bin:$PATH"
target_dir="${CARGO_TARGET_DIR:-$PWD/target}"
# The notarytool profile in macvm's login keychain: the team's App Store Connect
# API key, which serves any of its apps (docs/macos-signing.md).
notary_profile=s3player-notary

# package_cli BINARY ASSET — the CLI, gzipped.
package_cli() {
  install -m 755 "$1" "tmp/release/$2"
  gzip "tmp/release/$2"
}

# The CLI against glibc 2.28, in the image the workflow uses, with this machine's
# Rust and crates. Between releases the image is in the target dir, so in the
# build cache, and is fetched anew once a month.
build_linux_cli() {
  local image archive had
  image="quay.io/pypa/manylinux_2_28_$(uname -m)"
  archive="$target_dir/manylinux-image.tar"
  mkdir -p "$target_dir/manylinux" "$HOME/.cargo"
  had="$(docker images -q "$image")"
  if [ -n "$(find "$archive" -mtime -30 2>/dev/null)" ]; then
    [ -n "$had" ] || docker load -q -i "$archive"
  else
    docker pull -q "$image"
    rm -f "$archive"
    docker save -o "$archive" "$image"
  fi
  docker run --rm --network host \
    -v "$PWD:/src" -w /src \
    -v "$target_dir/manylinux:/target" -e CARGO_TARGET_DIR=/target \
    -v "$HOME/.cargo:/cargo" -e CARGO_HOME=/cargo \
    -v "$(rustc --print sysroot):/rust:ro" \
    "$image" bash -euo pipefail -c '
      export PATH="/rust/bin:$PATH"
      cargo build --release --locked -p flextunnel-cli
      needs="$(objdump -T /target/release/flextunnel | grep -o "GLIBC_[0-9.]*" | sed s/GLIBC_// | sort -uV | tail -n 1)"
      echo ">> flextunnel needs glibc $needs"
      [ -n "$needs" ] && [ "$(printf "%s\n" "$needs" 2.28 | sort -V | tail -n 1)" = 2.28 ] \
        || { echo "flextunnel needs glibc $needs, newer than 2.28" >&2; exit 1; }'
  [ -n "$had" ] || docker rmi "$image" >/dev/null
}

# This machine's half of libflextunnel-android.zip, for `finish`.
build_android() {
  ./build-android.sh release
  cp "dist/android/jniLibs/$1/libflextunnel.so" "tmp/release/android-$1.so"
}

case $1 in
  prepare) ;;

  'check')
    [ "$2" = macos-arm64 ] || { echo "no check for $2" >&2; exit 2; }
    ./build-macos-dmg.sh --check --notary-profile "$notary_profile"
    ;;

  linux-amd64 | linux-arm64)
    build_linux_cli
    # Dockerfile.build's last stage only copies the binary in.
    install -m 755 "$target_dir/manylinux/release/flextunnel" tmp/image/flextunnel
    package_cli "$target_dir/manylinux/release/flextunnel" "flextunnel-$1"
    if [ "$1" = linux-amd64 ]; then build_android x86_64; fi
    ;;

  macos-arm64)
    cargo build --release --locked -p flextunnel-cli --target aarch64-apple-darwin
    package_cli "$target_dir/aarch64-apple-darwin/release/flextunnel" flextunnel-macos-arm64
    # A test build has Apple check the key, then signs only: nothing is uploaded
    # and there is no verdict to wait for.
    notarize=(--notary-profile "$notary_profile")
    if [ "$RELEASE_PUBLISH" != true ]; then
      ./build-macos-dmg.sh --check "${notarize[@]}"
      notarize=(--skip-notarize)
    fi
    # CI=true: no Finder layout, as in the workflow.
    CI=true ./build-macos-dmg.sh "${notarize[@]}" aarch64-apple-darwin
    cp dist/macos/flextunnel-desktop-macos-arm64.dmg tmp/release/
    ./build-ios.sh release
    (cd dist/ios && zip -qr "$OLDPWD/tmp/release/libflextunnel-ios.xcframework.zip" libflextunnel.xcframework flextunnel.h)
    build_android arm64-v8a
    ;;

  finish)
    # One jniLibs tree for every ABI, which ../flextunnel-android downloads.
    for abi in arm64-v8a x86_64; do
      mkdir -p "tmp/jniLibs/$abi"
      mv "$2/android-$abi.so" "tmp/jniLibs/$abi/libflextunnel.so"
    done
    (cd tmp && zip -r "$2/libflextunnel-android.zip" jniLibs)
    ;;

  *) echo "no target $1" >&2; exit 2 ;;
esac
