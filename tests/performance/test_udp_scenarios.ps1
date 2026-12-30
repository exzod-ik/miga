$ErrorActionPreference='Stop'
foreach ($name in 'udp_install.ps1','scenarios.ps1','udp_guest.ps1','build-udp-pair.ps1') {
    $parseErrors=$null
    $null=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $name),[ref]$null,[ref]$parseErrors)
    if ($parseErrors.Count) { throw $parseErrors[0] }
}
. "$PSScriptRoot\udp_guest.ps1"
. "$PSScriptRoot\scenarios.ps1"
$denied=$false
try { Assert-MigaGuest } catch { $denied=$_.Exception.Message -eq 'Guest scripts only' }
if (!$denied) { throw 'Missing guest guard' }
foreach ($kind in 'domain-A','domain-AAAA','translation') {
    $query=New-MigaQuestion @{kind=$kind;id=$kind;ipId=0x4321}
    if ($query[0] -ne 67 -or $query[1] -ne 33 -or $query[5] -ne 1 -or $query[-1] -ne 1) { throw 'DNS header' }
    if (($query[-3] -eq 28) -ne ($kind -eq 'domain-AAAA')) { throw 'DNS type' }
}
function Get-MigaControl($Case) {
    [pscustomobject]@{at=1;outbound=$false}
    [pscustomobject]@{at=2;outbound=$false}
    [pscustomobject]@{at=3;outbound=$true}
}
$reply=Wait-MigaControlReply @{id='server-old-live'} 1
if ($reply.at -ne 2) { throw 'Expected fresh inbound reply' }
function Get-MigaProbeLines { }
function Get-MigaRuleSnapshot { [pscustomobject]@{full=$false} }
function Prepare-MigaWindow($Name) {
    $script:Row=@{id=$Name;kind='direct';remote='192.88.99.10';remotePort=42519;protocol=17;order='231'}
    $script:Sock=[IO.MemoryStream]::new()
    $script:Parts=''
}
function New-MigaSocket { [IO.MemoryStream]::new() }
function Send-MigaBytes($Socket,$Data,$Remote,$Port) {
    if ($Port -ne 42530 -or $Remote -ne '10.253.0.53') { throw 'Unexpected target' }
    $script:Control+=[Text.Encoding]::ASCII.GetString($Data)
}
function Read-MigaRoute { 'DIRECT' }
$script:Control=@()
function Prepare-MigaWindowMock($Name) {
    Prepare-MigaWindow $Name
    $script:Sock | Add-Member -MemberType NoteProperty -Name Client -Value ([pscustomobject]@{})
    $script:Sock.Client | Add-Member -MemberType ScriptMethod -Name Poll -Value { return $false }
    $script:Sock | Add-Member -MemberType ScriptMethod -Name Receive -Value {
        param($peer)
        $peer.Value=[Net.IPEndPoint]::new([ipaddress]'192.88.99.10',42519)
        return ,([Text.Encoding]::ASCII.GetBytes('M253:direct-231'.PadRight(96,'.')))
    }
}
Prepare-MigaWindowMock 'direct-231'
foreach ($part in '2','3','1') { $result=Send-MigaId 'direct-231' $part }
Complete-MigaObservation $result @(@{before=@(@{full=$false});after=@(@{full=$false})})
if ($result.order -ne '231' -or $result.result -ne 'delivered' -or !$result.integrity -or !$result.coverage -or
    $result.evidence.receiver.count -ne 1 -or $script:Control.Count -ne 3 -or
    $script:Control[0] -ne 'M253|direct-231|2') { throw 'Fragment probe failed' }
'PASS offline scenarios'