param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][string]$Changes
)
$ErrorActionPreference = 'Stop'
$files = [ordered]@{}
foreach ($dir in 'public','src') {
    foreach ($file in (Get-ChildItem "$PSScriptRoot/$dir" -File | Sort-Object Name)) {
        if ($dir -eq 'public' -and $file.Name -notin 'index.php','api.php','style.css','favicon.ico') { continue }
        if ($dir -eq 'src' -and $file.Name -notin 'account.php','admin.php','captcha.php','captcha-image.php','mail.php','migrations.php','portal.php','recovery.php','recovery-views.php','repository.php','security.php','smtp.php','updates.php','views.php') { continue }
        $bytes = [IO.File]::ReadAllBytes($file.FullName)
        if ($file.Extension -ne '.ico') {
            $bytes = [Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($bytes).Replace([string][char]13 + [char]10, [string][char]10))
        }
        $files["$dir/$($file.Name)"] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    }
}
$source = Get-Content "$PSScriptRoot/src/repository.php" -Raw
if ($source -notmatch 'const SCHEMA = (\d+);') { throw 'Missing schema' }
$manifest = [ordered]@{version=$Version;schema=[int]$Matches[1];changes=$Changes;files=$files}
$body = ($manifest | ConvertTo-Json).Replace([string][char]13,'').Replace([string][char]10, [string][char]13 + [char]10)
[IO.File]::WriteAllText("$PSScriptRoot/release.json",$body + [char]13 + [char]10,[Text.UTF8Encoding]::new($false))
