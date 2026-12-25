param(
    [string]$Manifest = "manifest.json",
    [string]$Signature = "manifest.sig",
    [string]$PublicKey = "manifest.pub.pem",
    [string]$Root = "."
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$rootPath = (Resolve-Path $Root).Path
$manifestPath = Join-Path $rootPath $Manifest
$signaturePath = Join-Path $rootPath $Signature
$publicKeyPath = Join-Path $rootPath $PublicKey
$manifestBytes = [IO.File]::ReadAllBytes($manifestPath)
$signatureBytes = [Convert]::FromBase64String(([IO.File]::ReadAllText($signaturePath)).Trim())
$ecdsa = [Security.Cryptography.ECDsa]::Create()
$ecdsa.ImportFromPem([IO.File]::ReadAllText($publicKeyPath))
$valid = $ecdsa.VerifyData($manifestBytes, $signatureBytes, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)
if (-not $valid) { throw "Manifest signature is invalid." }
$document = [Text.Json.JsonDocument]::Parse([Text.Encoding]::UTF8.GetString($manifestBytes))
$manifestRoot = $document.RootElement
if ($manifestRoot.GetProperty("schemaVersion").GetInt32() -ne 1) { throw "Unsupported schemaVersion." }
function Test-Artifact($artifact) {
    $fileName = $artifact.GetProperty("fileName").GetString()
    $expectedHash = $artifact.GetProperty("sha256").GetString()
    $expectedSize = $artifact.GetProperty("size").GetInt64()
    $path = Join-Path $rootPath $fileName
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing artifact: $fileName" }
    $item = Get-Item -LiteralPath $path
    if ($item.Length -ne $expectedSize) { throw "Size mismatch: $fileName ($($item.Length) != $expectedSize)" }
    $actualHash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    if ($actualHash -ne $expectedHash) { throw "SHA-256 mismatch: $fileName" }
    Write-Host "OK $fileName $expectedSize bytes $actualHash"
}
Test-Artifact $manifestRoot.GetProperty("fullTrust")
foreach ($island in $manifestRoot.GetProperty("island").EnumerateArray()) { Test-Artifact $island }
Write-Host "Manifest signature and all listed artifacts are valid."
