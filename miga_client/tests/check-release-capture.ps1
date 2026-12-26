param([Parameter(Mandatory)][string]$Client)
$ErrorActionPreference = 'Stop'
$imports = & dumpbin /imports:WinDivert.dll $Client
if ($LASTEXITCODE) { throw "dumpbin failed for $Client" }
if ($imports -match '\bWinDivertSend(Ex)?$') { throw 'WinDivert packet injection linked into client' }
$table = $imports | Select-String '^\s*([0-9a-f]+) Import Address Table'
$functions = @($imports | Select-String '^\s*[0-9a-f]+\s+(WinDivert\w+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value })
$offset = $functions.IndexOf('WinDivertOpen')
if (!$table -or $offset -lt 0) { throw 'WinDivertOpen import missing' }
$address = [Convert]::ToUInt64($table.Matches[0].Groups[1].Value, 16) + 8 * $offset
$target = '\[(__imp_WinDivertOpen|' + $address.ToString('X16') + 'h)\]'
$lines = & dumpbin /disasm:nobytes $Client
if ($LASTEXITCODE) { throw "Disassembly failed for $Client" }
$calls = @($lines | Select-String $target | Where-Object { $_.Line -notmatch '\bjmp\s+' })
if ($calls.Count -ne 1 -or $calls[0].Line -notmatch '\bcall\s+qword ptr ') {
    throw 'Expected one direct WinDivertOpen call'
}
$index = $calls[0].LineNumber - 1
for ($i = $index - 1; $i -ge $index - 12; $i--) {
    if ($lines[$i] -match '\bmov\s+edx,3$') {
        'PASS Release x64 WinDivertOpen SOCKET only'
        return
    }
    if ($lines[$i] -match '\b([er]?dx|dl|dh|call|j\w+)\b') { break }
}
throw 'WinDivertOpen layer is not a constant SOCKET'
