# Floods a loopback server with handshakes that never finish and measures
# what a legitimate client gets meanwhile. The server is held to two logical
# cores, as the campaign server had two, the flooder and the client run on
# cores of their own, and every program seals its own ledger.
#
# For each of two server policies, a Retry only once 8 handshakes are
# running (the default) and no Retry at all, and for each arm (TLS 1.3,
# Tier 3, Tier 4), the client makes -Count connections on a quiet server and
# then again while caltrop-flood starts -Rate unanswered ClientHellos per
# second from 200 loopback addresses. Results go to data\flood\<stamp>.
#
#   powershell -ExecutionPolicy Bypass -File scripts\windows\flood.ps1 [-Rate 200] [-Count 40]

param([int]$Rate = 200, [int]$Count = 40, [int]$SettleSeconds = 5, [int]$DrainSeconds = 25)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$bin = Join-Path $repo 'target\release'
foreach ($exe in 'caltrop-server', 'caltrop-client', 'caltrop-flood') {
    if (-not (Test-Path (Join-Path $bin "$exe.exe"))) { throw "Build first: $exe.exe is missing from $bin" }
}
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss') + 'Z'
$out = Join-Path $repo "data\flood\$stamp"
New-Item -ItemType Directory -Force $out | Out-Null

# Logical cores 0 and 2 (two separate performance cores) for the server,
# 4 to 7 for the client and 8 to 31 for the flooder.
$serverMask = [IntPtr]0x5
$clientMask = [IntPtr]0xF0
$floodMask = [IntPtr][int64]4294967040   # 0xFFFFFF00
$policies = @(
    @{ Name = 'retry-above-8'; Args = @() },
    @{ Name = 'no-retry'; Args = @('--retry-above', '1000000') }
)
$arms = @('tls', '3', '4')
$phases = New-Object System.Collections.Generic.List[string]
$phases.Add('policy,arm,phase,start_unix_ms,end_unix_ms,server_cpu_s,flood_rate,client_vantage')

function Now-Ms { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
function Server-Cpu($p) { $p.Refresh(); $p.TotalProcessorTime.TotalSeconds }
function Start-Held($exe, $argList, $mask, $log) {
    $p = Start-Process -FilePath (Join-Path $bin "$exe.exe") -ArgumentList $argList -PassThru -NoNewWindow `
        -RedirectStandardOutput "$log.out" -RedirectStandardError "$log.err"
    $p.ProcessorAffinity = $mask
    $p
}

foreach ($policy in $policies) {
    $dir = Join-Path $out $policy.Name
    New-Item -ItemType Directory -Force $dir | Out-Null
    $bundle = Join-Path $dir 'trust.bundle'
    $stopServer = Join-Path $dir 'stop.server'
    $serverArgs = @('--listen', '127.0.0.1:4433', '--baseline-listen', '127.0.0.1:4443', '--tiers', '3,4',
        '--bundle-out', "`"$bundle`"", '--ledger-dir', "`"$dir`"", '--batch-signers', '1',
        '--stop-file', "`"$stopServer`"") + $policy.Args
    Write-Host "Starting the server ($($policy.Name)) on two cores..."
    $server = Start-Held 'caltrop-server' $serverArgs $serverMask (Join-Path $dir 'server')
    $deadline = (Get-Date).AddMinutes(5)
    while (-not (Test-Path $bundle)) {
        if ($server.HasExited) { throw "The server stopped; see $dir\server.err" }
        if ((Get-Date) -gt $deadline) { throw 'The server did not write its trust bundle within five minutes.' }
        Start-Sleep -Milliseconds 500
    }
    Start-Sleep -Seconds 2
    foreach ($arm in $arms) {
        foreach ($phase in 'quiet', 'flood') {
            $vantage = "loopback-$($policy.Name)-$arm-$phase"
            $flood = $null
            $start = Now-Ms
            $cpu0 = Server-Cpu $server
            if ($phase -eq 'flood') {
                $stopFlood = Join-Path $dir "stop.flood-$arm"
                $floodArgs = @('--server', '127.0.0.1:4433', '--baseline-port', '4443', '--bundle', "`"$bundle`"",
                    '--tier', $arm, '--rate', $Rate, '--seconds', '1800', '--until-file', "`"$stopFlood`"",
                    '--addresses', '200', '--label', "flood-$($policy.Name)-$arm", '--out', "`"$dir`"")
                $flood = Start-Held 'caltrop-flood' $floodArgs $floodMask (Join-Path $dir "flood-$arm")
                Start-Sleep -Seconds $SettleSeconds
            }
            Write-Host "  $vantage"
            $clientArgs = @('--server', '127.0.0.1:4433', '--baseline-port', '4443', '--bundle', "`"$bundle`"",
                '--tiers', $arm, '--count', $Count, '--vantage', $vantage, '--out', "`"$dir`"")
            $client = Start-Held 'caltrop-client' $clientArgs $clientMask (Join-Path $dir "client-$arm-$phase")
            $client.WaitForExit()
            $end = Now-Ms
            $cpu1 = Server-Cpu $server
            if ($flood) {
                New-Item -ItemType File -Force $stopFlood | Out-Null
                if (-not $flood.WaitForExit(60000)) { throw 'The flooder did not stop.' }
            }
            $phases.Add(('{0},{1},{2},{3},{4},{5:F3},{6},{7}' -f $policy.Name, $arm, $phase, $start, $end,
                ($cpu1 - $cpu0), $(if ($flood) { $Rate } else { 0 }), $vantage))
            if ($flood) { Start-Sleep -Seconds $DrainSeconds }
        }
    }
    New-Item -ItemType File -Force $stopServer | Out-Null
    if (-not $server.WaitForExit(60000)) { throw 'The server did not stop.' }
}
$phases | Set-Content -Encoding ascii (Join-Path $out 'phases.csv')
Write-Host "Results in $out"
