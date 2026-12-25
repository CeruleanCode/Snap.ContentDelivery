param(
    [string]$Manifest = "manifest.json",
    [Parameter(Mandatory = $true)][string]$PrivateKey,
    [string]$Signature = "manifest.sig"
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$manifestBytes = [IO.File]::ReadAllBytes((Resolve-Path $Manifest).Path)
$ecdsa = [Security.Cryptography.ECDsa]::Create()
$ecdsa.ImportFromPem([IO.File]::ReadAllText((Resolve-Path $PrivateKey).Path))
$signatureBytes = $ecdsa.SignData($manifestBytes, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText($Signature, [Convert]::ToBase64String($signatureBytes) + "`n", $utf8)
Write-Host "Signed manifest: $Signature"
