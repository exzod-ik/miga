$ErrorActionPreference = 'Stop'
Add-Type -Path "$PSScriptRoot\DriverCompatibility.cs"
$package = [version]'3.6.2.1'
$sample = '8623A9C34531CF73DE4286AD518B84AF03A331C78959769A1CA38723E3258984'
function Test-Compatibility([version]$msi, [version]$file, [uint32]$api, [string]$hash, [bool]$expected) {
    if ([DriverCompatibility]::CanReuse($msi, $file, $api, $hash) -ne $expected) {
        throw "Unexpected compatibility for MSI $msi, file $file, API $api."
    }
}
Test-Compatibility $package $package 0x06023000 ('0' * 64) $false
Test-Compatibility $package $package 0x06023000 $sample $true
Test-Compatibility '3.6.2.0' '3.6.2.0' 0x06023000 $sample $false
Test-Compatibility '3.6.2.2' '3.6.2.2' 0x06023000 $null $true
Test-Compatibility '3.6.2.2' $package 0x06023000 $sample $false
Test-Compatibility '3.6.2.2' '3.6.2.2' 0x06033000 $null $false
if ([DriverCompatibility]::CanRemove($false, $true, $true)) { throw 'Driver removal requires an explicit choice.' }

if ([DriverCompatibility]::CanRemove($true, $false, $true) -or
    [DriverCompatibility]::CanRemove($true, $true, $false) -or
    ![DriverCompatibility]::CanRemove($true, $true, $true)) { throw 'Invalid removal policy.' }
if ([DriverCompatibility]::RemovalBlock('external', 'sample', $false) -ne 'External' -or
    [DriverCompatibility]::RemovalBlock('sample', 'other', $false) -ne 'Unknown' -or
    [DriverCompatibility]::RemovalBlock('sample', 'sample', $true) -ne 'Shared' -or
    [DriverCompatibility]::RemovalBlock('sample', 'sample', $null) -ne 'Unknown' -or
    [DriverCompatibility]::RemovalBlock('sample', 'sample', $false) -ne 'None') { throw 'Invalid ownership decision.' }
'Driver compatibility checks passed.'
