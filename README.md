# Snap.ContentDelivery

Public source, build provenance, and signed content manifest for the local Hutao Remastered port.

## Contents

- `src/` — MIT-licensed UnlockerIsland source (based on `Rukkhadevata123/Snap.Hutao.Remastered.UnlockerIsland`, with the `zh8416` local customizations).
- `Snap.Hutao.Remastered.UnlockerIsland_7.3.0.dll` — CI-built artifact from commit `e25782b65fb492e05e143e881cb5254a5541d2ef` (run `51387148817`, artifact `17685536703`).
- `Snap.Hutao.Remastered.FullTrust.exe` — unmodified third-party helper required by the host's named-pipe protocol; see `THIRD_PARTY_NOTICES.md`.
- `manifest.json` — schema-versioned artifact list (game version, size, SHA-256, source commit, build run).
- `manifest.sig` — detached ECDSA P-256 / SHA-256 (DER) signature over the exact `manifest.json` bytes.
- `manifest.pub.pem` — public verification key. The client embeds the same key and does not trust the repository copy.
- `scripts/sign-manifest.ps1`, `scripts/verify-manifest.ps1` — maintainer signing and verification tools.

## Client contract

1. The host fetches this repository from the fixed URL `https://github.com/CeruleanCode/Snap.ContentDelivery.git` (branch `main`).
2. It verifies `manifest.sig` over the raw `manifest.json` bytes using the embedded public key.
3. It requires schema version 1, the exact game version `7.3.0`, exact file size, and exact SHA-256 for both the Island DLL and `FullTrust.exe` before injecting anything.
4. Any missing file, signature failure, hash/size mismatch, unsupported schema, or unsupported game version aborts injection.

## Signing a manifest update

Keep the private key offline and never commit it. These scripts require PowerShell 7 (`pwsh`); Windows PowerShell 5.1 lacks `ImportFromPem`:

```powershell
./scripts/sign-manifest.ps1 -Manifest manifest.json -PrivateKey <offline-key.pem> -Signature manifest.sig
./scripts/verify-manifest.ps1 -Manifest manifest.json -Signature manifest.sig -PublicKey manifest.pub.pem -Root .
```

## Building the Island DLL

The `Build UnlockerIsland` workflow builds `src/Snap.Hutao.Remastered.UnlockerIsland.sln` for Release x64 with vcpkg MinHook and uploads `Snap.Hutao.Remastered.UnlockerIsland.dll` as an artifact. Building HEAD is not guaranteed to be byte-identical to the committed 7.3.0 artifact; a new release must update `manifest.json`, re-sign `manifest.sig`, and commit the exact artifact that was built.

## Licensing

Source code is MIT-licensed; see `LICENSE.txt`. `FullTrust.exe` is a third-party binary whose source is unavailable and is not covered by the MIT license; see `THIRD_PARTY_NOTICES.md`.
