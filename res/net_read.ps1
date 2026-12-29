# Liest alle Netzwerkadapter samt Konfiguration. Ändert nichts.
$ErrorActionPreference = 'SilentlyContinue'
$ad = @(Get-NetAdapter | Sort-Object ifIndex)
$adv = @(Get-NetAdapterAdvancedProperty -Name * ) | Group-Object InterfaceDescription -AsHashTable -AsString
$bind = @(Get-NetAdapterBinding -Name *) | Group-Object InterfaceDescription -AsHashTable -AsString
$ipif = @(Get-NetIPInterface)
$ip6 = @(Get-NetIPAddress -AddressFamily IPv6)
$rt6 = @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
function List($v) { @($v) | Where-Object { $_ -and $_ -ne '0.0.0.0' } | ForEach-Object { "$_" } }
function Split-Dns($s) { "$s" -split '[ ,]+' | Where-Object { $_ } }
function Prefix($mask) { $n = 0; foreach ($b in "$mask".Split('.')) { $n += ([Convert]::ToString([int]$b, 2) -replace '0', '').Length }; $n }
$out = foreach ($a in $ad) {
  $g = $a.InterfaceGuid; $r = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $g; $r6 = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\' + $g
  $k = Get-ItemProperty $r; $k6 = Get-ItemProperty $r6; $dhcp = $k.EnableDHCP -ne 0
  if ($dhcp) { $ip = @(List $k.DhcpIPAddress); $mask = @($k.DhcpSubnetMask); $gw = @(List $k.DhcpDefaultGateway) } else { $ip = @(List $k.IPAddress); $mask = @($k.SubnetMask); $gw = @(List $k.DefaultGateway) }
  $addr = @(for ($i = 0; $i -lt $ip.Count; $i++) { '{0}/{1}' -f $ip[$i], (Prefix $mask[$i]) })
  $i4 = $ipif | Where-Object { $_.ifIndex -eq $a.ifIndex -and $_.AddressFamily -eq 2 } | Select-Object -First 1; $i6 = $ipif | Where-Object { $_.ifIndex -eq $a.ifIndex -and $_.AddressFamily -eq 23 } | Select-Object -First 1
  $mine6 = @($ip6 | Where-Object ifIndex -eq $a.ifIndex)
  [ordered]@{
    index = $a.ifIndex; name = $a.Name; desc = $a.InterfaceDescription; guid = $g; status = "$($a.Status)"; admin = "$($a.AdminStatus)" -eq 'Up'; media = "$($a.PhysicalMediaType) $($a.MediaType)"; virtual = [bool]$a.Virtual; mac = $a.MacAddress; speed = [double]$a.ReceiveLinkSpeed; driver = "$($a.DriverProvider) $($a.DriverVersion), $($a.DriverDate)"
    v4 = [ordered]@{ dhcp = $dhcp; addresses = $addr; gateway = "$($gw | Select-Object -First 1)"; dnsAuto = -not $k.NameServer; dns = @(if ($k.NameServer) { Split-Dns $k.NameServer } else { Split-Dns $k.DhcpNameServer }); mtu = [double]$i4.NlMtu; autoMetric = "$($i4.AutomaticMetric)" -ne 'Disabled'; metric = [double]$i4.InterfaceMetric }
    v6 = [ordered]@{ current = @($mine6 | Where-Object { "$($_.PrefixOrigin)" -ne 'Manual' } | ForEach-Object { '{0}/{1}' -f ($_.IPAddress -replace '%.*'), $_.PrefixLength }); addresses = @($mine6 | Where-Object { "$($_.PrefixOrigin)" -eq 'Manual' } | ForEach-Object { '{0}/{1}' -f ($_.IPAddress -replace '%.*'), $_.PrefixLength }); gateway = "$($rt6 | Where-Object { $_.ifIndex -eq $a.ifIndex -and "$($_.Protocol)" -eq 'NetMgmt' } | Select-Object -First 1 -ExpandProperty NextHop)"; dnsAuto = -not $k6.NameServer; dns = @(Split-Dns $k6.NameServer); mtu = [double]$i6.NlMtu; autoMetric = "$($i6.AutomaticMetric)" -ne 'Disabled'; metric = [double]$i6.InterfaceMetric }
    adv = @($adv[$a.InterfaceDescription] | Where-Object { $_.DisplayName -and $_.RegistryKeyword } | ForEach-Object {
      $p = $_; $c = @(for ($i = 0; $i -lt @($p.ValidRegistryValues).Count; $i++) { if ("$(@($p.ValidRegistryValues)[$i])" -ne '') { [ordered]@{ v = "$(@($p.ValidRegistryValues)[$i])"; t = "$(@($p.ValidDisplayValues)[$i])" } } })
      [ordered]@{ key = $p.RegistryKeyword; name = $p.DisplayName; value = "$(@($p.RegistryValue)[0])"; def = "$($p.DefaultRegistryValue)"; optional = [bool]$p.Optional; choices = $c; numeric = $null -ne $p.NumericParameterMaxValue; min = [double]$p.NumericParameterMinValue; max = [double]$p.NumericParameterMaxValue; step = [double]$p.NumericParameterStepValue; base = [double]$p.NumericParameterBaseValue } })
    bind = @($bind[$a.InterfaceDescription] | ForEach-Object { [ordered]@{ id = $_.ComponentID; name = $_.DisplayName; on = [bool]$_.Enabled } })
  }
}
ConvertTo-Json @($out) -Depth 6 -Compress
