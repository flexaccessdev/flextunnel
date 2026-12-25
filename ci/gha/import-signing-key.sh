#!/usr/bin/env bash
#
# release.yml: put the Developer ID certificate into a keychain that lasts for
# the job and the notarization key into a file, from the secrets in the
# environment (docs/macos-signing.md). `remove` takes both away again.
#
#   $RUNNER_TEMP/app-signing.keychain-db
#   $RUNNER_TEMP/AuthKey.p8
set -euo pipefail

keychain="$RUNNER_TEMP/app-signing.keychain-db"
cert="$RUNNER_TEMP/developer-id.p12"
key="$RUNNER_TEMP/AuthKey.p8"

if [[ "${1:-}" == "remove" ]]; then
  # Deleting the keychain also takes it off the search list, which outlives the
  # job on a self-hosted runner.
  security delete-keychain "$keychain" 2>/dev/null || true
  rm -f "$key" "$cert"
  exit 0
fi

fail() { echo "::error::$* (docs/macos-signing.md)"; exit 1; }

missing=()
for name in DEVELOPER_ID_CERT_P12 DEVELOPER_ID_CERT_PASSWORD ASC_API_KEY_P8 ASC_API_KEY_ID ASC_API_ISSUER_ID; do
  [[ -n "${!name:-}" ]] || missing+=("$name")
done
[[ ${#missing[@]} -eq 0 ]] || fail "Secrets not set: ${missing[*]}"

umask 077
trap 'rm -f "$cert"' EXIT
base64 --decode <<<"$ASC_API_KEY_P8" >"$key" || fail "ASC_API_KEY_P8 is not base64"
openssl pkey -in "$key" -noout 2>/dev/null \
  || fail "ASC_API_KEY_P8 is not a private key: it must be the base64 of the whole AuthKey_XXXX.p8 file"
base64 --decode <<<"$DEVELOPER_ID_CERT_P12" >"$cert" || fail "DEVELOPER_ID_CERT_P12 is not base64"

# The keychain's password is as short-lived as the keychain.
password="$(openssl rand -base64 24)"
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$cert" -P "$DEVELOPER_ID_CERT_PASSWORD" -f pkcs12 -k "$keychain" \
  -T /usr/bin/codesign -T /usr/bin/security \
  || fail "DEVELOPER_ID_CERT_P12 could not be imported: it must be the base64 of a .p12, and DEVELOPER_ID_CERT_PASSWORD its export password"

# codesign only finds the key in a keychain on the search list: put this one
# first and keep the others (one quoted path per line).
existing=()
while IFS= read -r k; do
  [[ -n "$k" ]] && existing+=("$k")
done < <(security list-keychains -d user | sed -e 's/^[[:space:]]*"//' -e 's/"[[:space:]]*$//')
security list-keychains -d user -s "$keychain" ${existing[@]+"${existing[@]}"}

# Checked before the key's access list is touched, which fails with a cryptic
# error when there is no key.
[[ "$(security find-identity -v -p codesigning "$keychain")" == *"Developer ID Application"* ]] \
  || fail "No 'Developer ID Application' identity after the import: DEVELOPER_ID_CERT_P12 must be exported with its private key"
# Let codesign use the key without a password dialog.
security set-key-partition-list -S apple-tool:,apple: -k "$password" "$keychain" >/dev/null
