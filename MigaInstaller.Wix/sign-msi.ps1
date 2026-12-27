[CmdletBinding(DefaultParameterSetName='Sign')]
param(
    [Parameter(Mandatory,ParameterSetName='Create')][switch]$CreateKey,
    [Parameter(Mandatory,ParameterSetName='Sign')][string]$MsiPath
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$homePath = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.miga\windows-release'
$path = Join-Path $homePath 'signing-key.dpapi'
$pinPath = Join-Path $PSScriptRoot 'publisher.sha256'
$scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
function Get-PublisherHash($certificate) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hash.ComputeHash($certificate.GetPublicKey())).Replace('-', '') }
    finally { $hash.Dispose() }
}
if ($CreateKey) {
    if ((Test-Path -LiteralPath $path) -or (Test-Path -LiteralPath $pinPath)) { throw 'Publisher already configured. Restore the original key.' }
    $rsa = [Security.Cryptography.RSACng]::new(3072)
    try {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Exzod', $rsa,
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $usage = [Security.Cryptography.OidCollection]::new()
        [void]$usage.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($usage,$true))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('DigitalSignature',$true))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
        $now = [DateTimeOffset]::UtcNow
        $cert = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddYears(20))
        $pfx = $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx)
        try { $protected = [Security.Cryptography.ProtectedData]::Protect($pfx,$null,$scope) }
        finally { [Array]::Clear($pfx,0,$pfx.Length) }
        [void][IO.Directory]::CreateDirectory($homePath)
        $stream = [IO.File]::Open($path,'CreateNew','Write','None')
        try { $stream.Write($protected,0,$protected.Length) } finally { $stream.Dispose() }
        [IO.File]::WriteAllText($pinPath,(Get-PublisherHash $cert) + [Environment]::NewLine)
    } finally { $rsa.Dispose(); if ($cert) { $cert.Dispose() } }
    return
}
if (!(Test-Path -LiteralPath $path)) {
    Write-Warning 'No local release key. This package cannot be used for in-app updates.'
    return
}
$pin = [IO.File]::ReadAllText($pinPath).Trim()
$plain = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path),$null,$scope)
try { $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($plain,[string]::Empty,[Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet) }
finally { [Array]::Clear($plain,0,$plain.Length) }
try {
    if ((Get-PublisherHash $cert) -ne $pin -or !$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date)) { throw 'Invalid release key.' }
    $file = (Resolve-Path -LiteralPath $MsiPath).ProviderPath
    if ([IO.Path]::GetExtension($file) -ne '.msi' -and [IO.Path]::GetFileName($file) -notin 'MIGA-Setup.exe','engine.exe') { throw 'Expected MSI or MIGA Burn executable.' }
    $signed = Set-AuthenticodeSignature -LiteralPath $file -Certificate $cert -HashAlgorithm SHA256 -IncludeChain Signer
    $check = Get-AuthenticodeSignature -LiteralPath $file
    if (!$check.SignerCertificate -or $check.Status -notin 'Valid','UnknownError','NotTrusted' -or
        $check.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw "Package signature failed: $($signed.StatusMessage)" }
    Write-Host 'Signed MIGA package (Exzod)'
} finally { $cert.Dispose() }
