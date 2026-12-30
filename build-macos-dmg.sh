#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  ./build-macos-dmg.sh [options] [TARGET]

Builds the desktop app's drag-to-Applications disk image into dist/macos, signed
with Developer ID, notarized by Apple and stapled, so that it opens on any Mac
without a Gatekeeper warning. TARGET is a Rust target triple
(aarch64-apple-darwin); the host's by default.

cargo-packager makes flextunnel.app, which is signed, notarized and stapled;
create-dmg then wraps it, and the image is signed, notarized and stapled too.
cargo-packager's own dmg format is not used because it always takes the app icon
as the mounted volume's icon; here the volume gets icons/dmg-volume.icns instead
— a white drive with the app icon on it, the usual installer-volume look
(regenerate it with icons/make-dmg-volume-icon.py after changing the app icon).

Notarization credentials, one of:
  --notary-profile NAME   A notarytool keychain profile, created once with:
                            xcrun notarytool store-credentials NAME \
                              --key AuthKey_XXXX.p8 --key-id KEY_ID \
                              --issuer ISSUER_UUID
  --key PATH --key-id ID --issuer UUID
                          The App Store Connect API key itself.

Options:
  --keychain PATH         Sign with the Developer ID identity in this keychain
                          only, instead of the first one in the search list. CI
                          imports the identity into a throwaway keychain.
  --skip-notarize         Sign only. Gatekeeper still blocks a downloaded copy:
                          for testing the signed build on this Mac.
  --unsigned              Neither sign nor notarize: for a build without an Apple
                          Developer account. Gatekeeper blocks a downloaded copy.
  --check                 Only check that the certificate is there and that Apple
                          accepts the notarization credentials; build nothing.
  -h, --help              Show this help.

Requires cargo-packager, create-dmg (`brew install create-dmg`) and, unless
--unsigned, a "Developer ID Application" certificate with its private key in the
keychain (Xcode › Settings › Accounts › Manage Certificates › +). The Finder
window layout is applied through AppleScript and the login keychain is locked
over ssh, so run it from a GUI session; with CI=true the layout is skipped (as
cargo-packager does), leaving the default view.
USAGE
}

die() { echo "error: $*" >&2; exit 1; }

TARGET=""
CHECK=0
SIGN=1
NOTARIZE=1
SIGNING_KEYCHAIN=""
NOTARY_PROFILE=""
NOTARY_KEY=""
NOTARY_KEY_ID=""
NOTARY_ISSUER=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --notary-profile|--key|--key-id|--issuer|--keychain)
      [[ -n "${2:-}" ]] || die "$1 requires a value"
      case "$1" in
        --notary-profile) NOTARY_PROFILE="$2" ;;
        --key)            NOTARY_KEY="$2" ;;
        --key-id)         NOTARY_KEY_ID="$2" ;;
        --issuer)         NOTARY_ISSUER="$2" ;;
        --keychain)       SIGNING_KEYCHAIN="$2" ;;
      esac
      shift 2 ;;
    --skip-notarize) NOTARIZE=0; shift ;;
    --unsigned)      SIGN=0; NOTARIZE=0; shift ;;
    --check)         CHECK=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    -*)              die "unknown option: $1 (see --help)" ;;
    *)               [[ -z "$TARGET" ]] || die "unexpected argument: $1 (see --help)"
                     TARGET="$1"; shift ;;
  esac
done

# Everything the signing needs is checked before the build.
NOTARY_ARGS=()
if [[ "$NOTARIZE" -eq 1 ]]; then
  if [[ -n "$NOTARY_PROFILE" ]]; then
    NOTARY_ARGS=(--keychain-profile "$NOTARY_PROFILE")
  elif [[ -n "$NOTARY_KEY" && -n "$NOTARY_KEY_ID" && -n "$NOTARY_ISSUER" ]]; then
    [[ -f "$NOTARY_KEY" ]] || die "--key file not found: $NOTARY_KEY"
    # Absolute: the script changes directory below.
    NOTARY_KEY="$(cd "$(dirname "$NOTARY_KEY")" && pwd)/$(basename "$NOTARY_KEY")"
    NOTARY_ARGS=(--key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER")
  else
    die "notarization needs --notary-profile, or --key with --key-id and --issuer (or pass --skip-notarize or --unsigned; see --help)"
  fi
fi

SIGN_IDENTITY=""
KEYCHAIN_ARGS=()
if [[ "$SIGN" -eq 1 ]]; then
  if [[ -n "$SIGNING_KEYCHAIN" ]]; then
    [[ -f "$SIGNING_KEYCHAIN" ]] || die "--keychain file not found: $SIGNING_KEYCHAIN"
    SIGNING_KEYCHAIN="$(cd "$(dirname "$SIGNING_KEYCHAIN")" && pwd)/$(basename "$SIGNING_KEYCHAIN")"
    KEYCHAIN_ARGS=(--keychain "$SIGNING_KEYCHAIN")
  fi
  # By hash: a keychain may hold several certificates of the same name, which
  # codesign refuses as ambiguous.
  IDENTITIES="$(security find-identity -v -p codesigning ${SIGNING_KEYCHAIN:+"$SIGNING_KEYCHAIN"})"
  SIGN_IDENTITY="$(awk '/"Developer ID Application: / && !found { print $2; found = 1 }' <<<"$IDENTITIES")"
  [[ -n "$SIGN_IDENTITY" ]] || die "no 'Developer ID Application' certificate with its private key in the keychain (or pass --unsigned; see --help)"
  echo "signing with $(grep -m1 "$SIGN_IDENTITY" <<<"$IDENTITIES" | sed 's/^[^"]*//')"
fi

if [[ "$NOTARIZE" -eq 1 ]]; then
  # Any authenticated request will do; this one changes nothing.
  xcrun notarytool history "${NOTARY_ARGS[@]}" >/dev/null \
    || die "Apple did not accept the notarization credentials"
  echo "Apple accepts the notarization credentials"
fi
[[ "$CHECK" -eq 0 ]] || exit 0

cd "$(dirname "${BASH_SOURCE[0]}")"

command -v create-dmg >/dev/null || die "create-dmg not found (brew install create-dmg)"

TARGET_ARGS=()
# Where cargo puts it: ci/unix/remote.sh moves the target dir out of the workspace.
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
RELEASE_DIR="$TARGET_DIR/release"
if [[ -n "$TARGET" ]]; then
  TARGET_ARGS=(--target "$TARGET")
  RELEASE_DIR="$TARGET_DIR/$TARGET/release"
fi
case "${TARGET:-$(uname -m)}" in
  aarch64*|arm64) ARCH="arm64" ;;
  x86_64*)        ARCH="amd64" ;;
  *) die "unsupported target '${TARGET:-$(uname -m)}'" ;;
esac

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT

# Submit a file to Apple and wait for the verdict. `notarytool submit --wait`
# exits 0 for a rejected submission too, so the status is read from its answer,
# and a rejection prints Apple's log, which names the offending files.
notarize() {
  local file="$1" result="$TEMP_DIR/notary.plist" status id
  echo "notarizing $(basename "$file") (uploads to Apple and waits)"
  xcrun notarytool submit "$file" "${NOTARY_ARGS[@]}" --wait --output-format plist >"$result" \
    || { cat "$result" >&2; die "notarytool could not submit $file"; }
  status="$(plutil -extract status raw -o - "$result")"
  id="$(plutil -extract id raw -o - "$result")"
  echo "submission $id: $status"
  [[ "$status" == "Accepted" ]] || {
    xcrun notarytool log "$id" "${NOTARY_ARGS[@]}" >&2 || true
    die "Apple did not notarize $file"
  }
}

cargo build --release -p flextunnel-desktop ${TARGET_ARGS[@]+"${TARGET_ARGS[@]}"}
cargo packager --release -p flextunnel-desktop --formats app ${TARGET_ARGS[@]+"${TARGET_ARGS[@]}"}

STAGE="$TEMP_DIR/stage"
APP="$STAGE/flextunnel.app"
mkdir "$STAGE"
ditto "$RELEASE_DIR/flextunnel.app" "$APP"

if [[ "$SIGN" -eq 1 ]]; then
  # The hardened runtime and a secure timestamp are what notarization asks for.
  # No entitlements: the app needs no exception to the hardened runtime, and
  # neither the login keychain nor the local network takes one. The bundle holds
  # one executable and no nested code, so one signature covers it.
  codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" \
    ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} "$APP"
  codesign --verify --strict --deep --verbose=2 "$APP"
fi
if [[ "$NOTARIZE" -eq 1 ]]; then
  # Before it goes into the image, so that the copy in /Applications carries its
  # own ticket and opens without asking Apple's servers.
  ditto -c -k --keepParent "$APP" "$TEMP_DIR/flextunnel.zip"
  notarize "$TEMP_DIR/flextunnel.zip"
  xcrun stapler staple "$APP"
fi

OUT_DIR="dist/macos"
DMG="$OUT_DIR/flextunnel-desktop-macos-$ARCH.dmg"
mkdir -p "$OUT_DIR"
rm -f "$DMG"

# Same window layout as cargo-packager's dmg defaults.
DMG_ARGS=(
  --volname flextunnel
  --volicon crates/flextunnel-desktop/icons/dmg-volume.icns
  --window-size 600 400
  --icon flextunnel.app 180 170
  --hide-extension flextunnel.app
  --app-drop-link 480 170
)
[[ "${CI:-}" == "true" ]] && DMG_ARGS+=(--skip-jenkins)

# Made in the temp dir and moved out once finished, so that a failed run never
# leaves an image that only looks like a release.
create-dmg "${DMG_ARGS[@]}" "$TEMP_DIR/flextunnel.dmg" "$STAGE"
if [[ "$SIGN" -eq 1 ]]; then
  codesign --force --timestamp --sign "$SIGN_IDENTITY" \
    ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} "$TEMP_DIR/flextunnel.dmg"
fi
if [[ "$NOTARIZE" -eq 1 ]]; then
  notarize "$TEMP_DIR/flextunnel.dmg"
  xcrun stapler staple "$TEMP_DIR/flextunnel.dmg"
  # What Gatekeeper will say of the image and of the app copied out of it.
  spctl -a -t open --context context:primary-signature -vv "$TEMP_DIR/flextunnel.dmg"
  spctl -a -t exec -vv "$APP"
fi
mv "$TEMP_DIR/flextunnel.dmg" "$DMG"
echo "built $DMG"
