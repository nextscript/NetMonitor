# Wendet Änderungen auf einen Adapter an. $d.dry = nur zeigen, was ausgeführt würde.
param($d)
$log = New-Object Collections.ArrayList; $err = New-Object Collections.ArrayList
$idx = [int]$d.index; $restart = $false
function Netsh { $a = $args; [void]$log.Add('netsh ' + ($a -join ' ')); if ($d.dry) { return }; $o = & "$env:SystemRoot\System32\netsh.exe" @a 2>&1 | Out-String; if ($LASTEXITCODE) { throw $o.Trim() } }
function Cmd($text, [scriptblock]$b) { [void]$log.Add($text); if (-not $d.dry) { & $b } }
function Dns($f, $c) {
  if ($c.dnsAuto) { Netsh interface $f set dnsservers "name=$idx" source=dhcp validate=no; return }
  $i = 0; foreach ($s in @($c.dns)) { $i++; if ($i -eq 1) { Netsh interface $f set dnsservers "name=$idx" source=static "address=$s" validate=no } else { Netsh interface $f add dnsservers "name=$idx" "address=$s" "index=$i" validate=no } }
}
$name = if ($d.dry) { "$($d.name)" } else { (Get-NetAdapter -InterfaceIndex $idx -ErrorAction Stop).Name }
foreach ($c in @($d.changes)) {
  try {
    switch ($c.op) {
      'state' { if ($c.on) { Cmd "Enable-NetAdapter '$name'" { Enable-NetAdapter -Name $name -Confirm:$false -ErrorAction Stop } } else { Cmd "Disable-NetAdapter '$name'" { Disable-NetAdapter -Name $name -Confirm:$false -ErrorAction Stop } } }
      'bind' { if ($c.on) { Cmd "Enable-NetAdapterBinding $($c.id)" { Enable-NetAdapterBinding -Name $name -ComponentID $c.id -ErrorAction Stop } } else { Cmd "Disable-NetAdapterBinding $($c.id)" { Disable-NetAdapterBinding -Name $name -ComponentID $c.id -ErrorAction Stop } } }
      'adv' {
        if ("$($c.value)" -eq '') { Cmd "Reset-NetAdapterAdvancedProperty $($c.key)" { $p = Get-NetAdapterAdvancedProperty -Name $name -RegistryKeyword $c.key -ErrorAction Stop; Reset-NetAdapterAdvancedProperty -Name $name -DisplayName $p.DisplayName -NoRestart -ErrorAction Stop } }
        else { Cmd "Set-NetAdapterAdvancedProperty $($c.key)=$($c.value)" { Set-NetAdapterAdvancedProperty -Name $name -RegistryKeyword $c.key -RegistryValue $c.value -NoRestart -ErrorAction Stop } }
        $restart = $true
      }
      'restart' { if ($restart) { Cmd "Restart-NetAdapter '$name'" { Restart-NetAdapter -Name $name -Confirm:$false -ErrorAction Stop; for ($i = 0; $i -lt 24 -and (Get-NetAdapter -Name $name).Status -ne 'Up'; $i++) { Start-Sleep -Milliseconds 250 } } } }
      'ip4' {
        if ($c.dhcp) { Netsh interface ipv4 set address "name=$idx" source=dhcp }
        else {
          $i = 0; foreach ($x in @($c.addresses)) { $ip, $len = "$x".Split('/'); $len = [int]$len; $m = (0..3 | ForEach-Object { $b = [Math]::Max(0, [Math]::Min(8, $len - 8 * $_)); 256 - [Math]::Pow(2, 8 - $b) }) -join '.'; $i++
            if ($i -eq 1) { if ($c.gateway) { Netsh interface ipv4 set address "name=$idx" source=static "address=$ip" "mask=$m" "gateway=$($c.gateway)" } else { Netsh interface ipv4 set address "name=$idx" source=static "address=$ip" "mask=$m" gateway=none } } else { Netsh interface ipv4 add address "name=$idx" "address=$ip" "mask=$m" } }
        }
      }
      'dns4' { Dns ipv4 $c }
      'dns6' { Dns ipv6 $c }
      'ip6' {
        foreach ($x in @($c.remove)) { if ($x) { Netsh interface ipv6 delete address "interface=$idx" "address=$("$x".Split('/')[0])" } }
        foreach ($x in @($c.add)) { if ($x) { Netsh interface ipv6 add address "interface=$idx" "address=$x" } }
      }
      'gw6' { if ($c.old) { Netsh interface ipv6 delete route prefix=::/0 "interface=$idx" "nexthop=$($c.old)" }; if ($c.gateway) { Netsh interface ipv6 add route prefix=::/0 "interface=$idx" "nexthop=$($c.gateway)" } }
      'mtu' { Netsh interface $c.family set subinterface "interface=$idx" "mtu=$([int]$c.value)" store=persistent }
      'metric' { if ($c.auto) { Netsh interface $c.family set interface "interface=$idx" metric=automatic } else { Netsh interface $c.family set interface "interface=$idx" "metric=$([int]$c.value)" } }
      'rename' { Cmd "Rename-NetAdapter '$name' -> '$($c.name)'" { Rename-NetAdapter -Name $name -NewName $c.name -ErrorAction Stop }; $name = $c.name }
      default { throw "Unbekannte Änderung $($c.op)" }
    }
  } catch { [void]$err.Add("$($c.label): $($_.Exception.Message)") }
}
@{ log = @($log); errors = @($err) } | ConvertTo-Json -Depth 4 -Compress
