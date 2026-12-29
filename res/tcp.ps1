# TCP-Einstellungen lesen oder setzen. $d.set = Liste aus {key,value}; leer = nur lesen.
param($d)
$err = New-Object Collections.ArrayList; $log = New-Object Collections.ArrayList
foreach ($c in @($d.set)) {
  if (-not $c) { continue }
  $a = switch ($c.key) {
    'autotuning' { 'int', 'tcp', 'set', 'global', "autotuninglevel=$($c.value)" }
    'heuristics' { 'int', 'tcp', 'set', 'heuristics', "$($c.value)" }
    'ecn' { 'int', 'tcp', 'set', 'global', "ecncapability=$($c.value)" }
    'timestamps' { 'int', 'tcp', 'set', 'global', "timestamps=$($c.value)" }
    'rss' { 'int', 'tcp', 'set', 'global', "rss=$($c.value)" }
    'rsc' { 'int', 'tcp', 'set', 'global', "rsc=$($c.value)" }
    'pacing' { 'int', 'tcp', 'set', 'global', "pacingprofile=$($c.value)" }
    'congestion' { 'int', 'tcp', 'set', 'supplemental', 'template=internet', "congestionprovider=$($c.value)" }
  }
  if (-not $a) { [void]$err.Add("Unbekannt: $($c.key)"); continue }
  [void]$log.Add('netsh ' + ($a -join ' ')); if ($d.dry) { continue }
  $o = & "$env:SystemRoot\System32\netsh.exe" @a 2>&1 | Out-String; if ($LASTEXITCODE) { [void]$err.Add("$($c.key): $($o.Trim())") }
}
$t = Get-NetTCPSetting -SettingName Internet -ErrorAction SilentlyContinue; $g = Get-NetOffloadGlobalSetting -ErrorAction SilentlyContinue
$pace = [regex]::Match((& "$env:SystemRoot\System32\netsh.exe" int tcp show global | Out-String), '(?m):\s*(off|initialwindow|slowstart|always)\s*$').Groups[1].Value # nur netsh kennt diesen Wert
$v = [ordered]@{ pacing = $pace; autotuning = "$($t.AutoTuningLevelLocal)"; heuristics = "$($t.ScalingHeuristics)"; ecn = "$($t.EcnCapability)"; timestamps = "$($t.Timestamps)"; rss = "$($g.ReceiveSideScaling)"; rsc = "$($g.ReceiveSegmentCoalescing)"; congestion = "$($t.CongestionProvider)" }
foreach ($k in @($v.Keys)) { $v[$k] = $v[$k].ToLowerInvariant() }
@{ values = $v; errors = @($err); log = @($log) } | ConvertTo-Json -Depth 4 -Compress
