param(
    [Parameter(Mandatory)][string]$ClientMac,
    [Parameter(Mandatory)][string]$Peer4,
    [Parameter(Mandatory)][string]$Peer6
)
$ErrorActionPreference='Stop'
for ($n=0; $n -lt 90; $n++) {
    $nic=Get-NetAdapter | Where-Object Status -eq Up | Select-Object -First 1
    if ($nic) { break }
    Start-Sleep 1
}
if (!$nic -or $nic.MacAddress -eq $ClientMac) { exit }
$i=$nic.ifIndex
New-NetIPAddress -InterfaceIndex $i -IPAddress $Peer4 -PrefixLength 24 | Out-Null
New-NetIPAddress -InterfaceIndex $i -IPAddress $Peer6 -PrefixLength 64 | Out-Null
foreach($p in 'TCP','UDP'){New-NetFirewallRule -DisplayName "test11$p" -Direction Inbound -Protocol $p -LocalPort 39011 -Action Allow | Out-Null}
$tcp=[Net.Sockets.TcpListener]::new([Net.IPAddress]::IPv6Any,39011)
$tcp.Server.DualMode=$true
$tcp.Start()
$udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetworkV6)
$udp.Client.DualMode=$true
$udp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::IPv6Any,39011))
$stop=[DateTime]::UtcNow.AddMinutes(30)
while ([DateTime]::UtcNow -lt $stop) {
    if($tcp.Pending()){
        $client=$tcp.AcceptTcpClient()
        $client.ReceiveTimeout=2000
        try {
            $stream=$client.GetStream()
            $data=[byte[]]::new(512)
            $len=$stream.Read($data,0,$data.Length)
            $stream.Write($data,0,$len)
        } catch {} finally { $client.Close() }
    }
    if($udp.Available){
        $remote=[Net.IPEndPoint]::new([Net.IPAddress]::IPv6Any,0)
        $data=$udp.Receive([ref]$remote)
        $udp.Send($data,$data.Length,$remote) | Out-Null
    }
    Start-Sleep -Milliseconds 5
}
