# One slot of the field campaign from the laptop in Al-Khobar. Task Scheduler
# started it every two hours, on the even hour in UTC. It does what campaign.sh
# does on the cloud machines and skips the slot while another measurement, a
# build or a test run keeps the laptop busy. The client has to be built first:
#
#     cargo build --release -p caltrop-quic
#
# Results go to data\field\campaign and data\field\campaign-wide.

$ErrorActionPreference = 'Continue'
$server = '78.18.15.82'
$vantage = 'Al-Khobar, Saudi Arabia'
$start = [DateTime]::SpecifyKind([DateTime]'2026-12-20T16:00:00', 'Utc')
$end = [DateTime]::SpecifyKind([DateTime]'2026-12-28T15:55:00', 'Utc')
$now = (Get-Date).ToUniversalTime()
if ($now -ge $end) { exit 0 }
$env:CALTROP_OPERATOR = 'MSBJ'
$env:CALTROP_MACHINE = 'ASUS ROG Strix G16'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$out = Join-Path $repo 'data\field\campaign'
$outWide = Join-Path $repo 'data\field\campaign-wide'
$bundles = Join-Path $repo 'target\campaign'
New-Item -ItemType Directory -Force -Path $out, $outWide, $bundles | Out-Null
$stamp = $now.ToString('yyyyMMdd-HHmmss') + 'Z'
$log = Join-Path $out "run-$stamp-al-khobar.log"
$slot = [math]::Floor(($now - $start).TotalHours / 2 + 0.25)

# Every line goes to the log as UTF-8. The redirection operators of Windows
# PowerShell would append UTF-16 instead.
function Write-Log { process { "$_" | Add-Content -Path $log -Encoding UTF8 } }

$busy = Get-CimInstance Win32_Process |
    Where-Object { $_.Name -match '^(caltrop-(bench|pageload|netem|client|budget)|cargo|rustc|proverif)\.exe$' }
if ($busy) {
    "Skipped slot $slot at ${stamp}: another job is running on this machine ($($busy.Name -join ', '))." | Write-Log
    exit 0
}
"Slot $slot of the field campaign from ${vantage}, started $stamp." | Write-Log

$key = Join-Path $env:USERPROFILE '.ssh\caltrop_ed25519'
$scp = "$env:SystemRoot\System32\OpenSSH\scp.exe"
foreach ($name in 'trust.bundle', 'trust-wide.bundle') {
    & $scp -q -i $key -o StrictHostKeyChecking=accept-new -o ConnectTimeout=20 `
        "root@${server}:/opt/caltrop/run/$name" (Join-Path $bundles $name) 2>&1 | Write-Log
}

$client = Join-Path $repo 'target\release\caltrop-client.exe'
function Measure-Standard {
    'Measuring the standard initial window.' | Write-Log
    & $client --server "${server}:4433" --bundle (Join-Path $bundles 'trust.bundle') `
        --count 100 --vantage $vantage --out $out 2>&1 | Write-Log
}
function Measure-Wide {
    'Measuring the 64,000-byte initial window.' | Write-Log
    & $client --server "${server}:4435" --baseline-port 4445 --bundle (Join-Path $bundles 'trust-wide.bundle') `
        --initial-window 64000 --count 100 --vantage $vantage --out $outWide 2>&1 | Write-Log
}
Push-Location $repo
if ($slot % 2 -eq 0) { Measure-Standard; Measure-Wide } else { Measure-Wide; Measure-Standard }
Pop-Location
"Slot $slot finished at $((Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss'))Z." | Write-Log
