# Signing and notarizing the macOS app

The desktop app's `.dmg` is signed with an Apple **Developer ID**, notarized by
Apple and stapled, both the image and the app inside it, so a copy downloaded
with a browser opens without a Gatekeeper warning.
[`build-macos-dmg.sh`](../build-macos-dmg.sh) does all of it; the **Release
(Manual)** workflow (`.github/workflows/release.yml`) and
[`scripts/publish-release.sh`](local-ci.md#releasing-without-github-actions) run
the same script.

The app is distributed outside the App Store and uses no restricted
entitlement, so it needs no App ID and no provisioning profile. It is signed
with the hardened runtime and no entitlements.

## One-time setup on Apple's side

1. A **Developer ID Application** certificate: Xcode › Settings › Accounts ›
   Manage Certificates › **+** › *Developer ID Application*.
2. An **App Store Connect API key** for notarization: App Store Connect › Users
   and Access › Integrations › App Store Connect API. The *Developer* role is
   enough. Download its `AuthKey_XXXX.p8`, which Apple offers only once.

One certificate and one key serve any number of apps, so the ones ezvpn-apple
signs with work here too.

## Building locally

Store the API key as a notarytool profile once:

```sh
xcrun notarytool store-credentials flexaccess-notary \
  --key AuthKey_XXXX.p8 --key-id <KEY_ID> --issuer <ISSUER_UUID>
```

Then, from a desktop session (over ssh the login keychain is locked):

```sh
./build-macos-dmg.sh --notary-profile flexaccess-notary
```

The result is `dist/macos/flextunnel-desktop-macos-arm64.dmg`.
`--skip-notarize` signs only, and `--unsigned` builds the image without an
Apple Developer account; Gatekeeper blocks a downloaded copy of either.
`--check` only checks the certificate and the API key.

`scripts/publish-release.sh` signs on macvm, in its desktop session, with the
certificate and the notarytool profile in that Mac's login keychain. The profile
is `s3player-notary`, the team's one there (`notary_profile` in
[`ci/unix/release.sh`](../ci/unix/release.sh)). To check both without building:

```sh
ci/unix/remote.sh -H macvm run ./build-macos-dmg.sh --check --notary-profile s3player-notary
```

## The release workflow's secrets

The workflow reads these repository secrets. Its first job imports the
certificate and has Apple check the API key, so a missing or wrong one stops the
run before anything is built:

| Secret | Value |
| --- | --- |
| `DEVELOPER_ID_CERT_P12` | base64 of the Developer ID Application identity, exported from Keychain Access as a `.p12` **with its private key** |
| `DEVELOPER_ID_CERT_PASSWORD` | the password given to that export |
| `ASC_API_KEY_P8` | base64 of `AuthKey_XXXX.p8` |
| `ASC_API_KEY_ID` | the key's ID, the `XXXX` of the file name |
| `ASC_API_ISSUER_ID` | the issuer UUID shown above the keys in App Store Connect |

On the Mac that has the files:

```sh
R=flexaccessdev/flextunnel
base64 -i DeveloperID.p12 | gh secret set DEVELOPER_ID_CERT_P12 -R $R
gh secret set DEVELOPER_ID_CERT_PASSWORD -R $R   # asks for the value
base64 -i AuthKey_XXXX.p8 | gh secret set ASC_API_KEY_P8 -R $R
gh secret set ASC_API_KEY_ID -R $R
gh secret set ASC_API_ISSUER_ID -R $R
```

They are a signing identity and an API key: keep the workflow
`workflow_dispatch`-only. The certificate goes into a keychain that lasts for
the job ([`ci/gha/import-signing-key.sh`](../ci/gha/import-signing-key.sh)), in
the build job only after everything has been compiled.

## Checking an image

```sh
spctl -a -t open --context context:primary-signature -vv flextunnel-desktop-macos-arm64.dmg
xcrun stapler validate flextunnel-desktop-macos-arm64.dmg
spctl -a -t exec -vv /Applications/flextunnel.app
```

`spctl` answers `accepted` and `source=Notarized Developer ID`.
