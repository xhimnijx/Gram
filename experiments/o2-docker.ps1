# O-2 Docker rehearsal (Windows host, Docker Desktop 29.8.1, Linux amd64 containers).
#
# Exercises: build -> run -> healthcheck -> advance chain -> verify -> rebuild as a
# "new version" image -> replace the container on the same volume -> verify the chain,
# wallet and node key survived -> roll the image back -> verify -> optional --read-only run.
# Prints one line per measured step; the log is captured by the caller.
$ErrorActionPreference = 'Continue'
$repo = 'C:\Radix'
$ctx = Join-Path $env:TEMP 'o2-docker-v2'
$v1 = 'radix-node:o2-v1'
$v2 = 'radix-node:o2-v2'
$vol = 'o2-radix-data'
$nameV1 = 'o2-radix-v1'
$nameV2 = 'o2-radix-v2'

function Status($port, $path) {
    $json = curl.exe -sS "http://127.0.0.1:$port/api/status"
    $json | python -c "import json,sys; s=json.load(sys.stdin); v=s; [v:=v[k] for k in sys.argv[1].split('.')]; print(v)" $path
}
function WaitHealthy($name, $timeoutSeconds = 90) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt ($timeoutSeconds * 2); $i++) {
        Start-Sleep -Milliseconds 500
        $state = (docker inspect --format '{{.State.Status}}' $name 2>$null)
        $health = (docker inspect --format '{{.State.Health.Status}}' $name 2>$null)
        if ($health -eq 'healthy') { $sw.Stop(); return [math]::Round($sw.Elapsed.TotalSeconds, 2) }
        if ($state -ne 'running') { $sw.Stop(); return "EXITED($state)" }
    }
    $sw.Stop()
    return "TIMEOUT($([math]::Round($sw.Elapsed.TotalSeconds, 2)))"
}
function VerifySame($label, $port, $expectedVersion, $expectedHeight, $tip, $fp, $key) {
    $h = Status $port "height"
    $t = Status $port "tip"
    $f = Status $port "wallet.fingerprint"
    $k = Status $port "p2p.identity"
    $v = Status $port "version"
    Write-Host "$label version=$v height=$h wallet=$f node_key=$k"
    $ok = ($h -eq "$expectedHeight") -and ($t -eq $tip) -and ($f -eq $fp) -and ($k -eq $key) -and ($v -eq $expectedVersion)
    if (-not $ok) {
        Write-Host "FAIL $label expected version=$expectedVersion height=$expectedHeight tip=$tip fp=$fp key=$key"
        exit 1
    }
    Write-Host "PASS $label preserved chain/wallet/node key"
}

# ---------------------------------------------------------------- clean slate
docker rm -f $nameV1 $nameV2 o2-radix-ro 2>$null | Out-Null
docker volume rm $vol o2-radix-ro-data 2>$null | Out-Null

# ---------------------------------------------------------------- v1 run
Write-Host '########## docker run v1 (non-root, named volume, published on 127.0.0.1:18642) ##########'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
docker run -d --name $nameV1 -p 127.0.0.1:18642:8642 -v ${vol}:/var/lib/radix $v1 | Out-Null
$healthy = WaitHealthy $nameV1
$sw.Stop()
Write-Host "RUN_V1_HEALTHY_S=$healthy  WALL_CLOCK_S=$([math]::Round($sw.Elapsed.TotalSeconds,2))"
if ($healthy -isnot [double]) { docker logs $nameV1; exit 1 }
docker inspect --format 'USER={{.Config.User}} HEALTH={{.State.Health.Status}} RESTARTS={{.RestartCount}}' $nameV1
Status 18642 "height"
Status 18642 "wallet"
$tip0 = Status 18642 "tip"
$fp0 = Status 18642 "wallet.fingerprint"
$key0 = Status 18642 "p2p.identity"
Write-Host "BASELINE tip=$tip0 wallet=$fp0 node_key=$key0"

# ---------------------------------------------------------------- advance chain to height 2
Write-Host '########## advance the chain to height 2 inside the volume (service stopped) ##########'
docker cp "$repo\experiments\o2-advance-chain.py" "${nameV1}:/var/lib/radix/o2-advance-chain.py"
docker stop $nameV1 | Out-Null
docker run --rm -v ${vol}:/var/lib/radix --entrypoint /opt/venv/bin/python $v1 /var/lib/radix/o2-advance-chain.py /var/lib/radix
if ($LASTEXITCODE -ne 0) { Write-Host 'FAIL advance chain'; exit 1 }
docker start $nameV1 | Out-Null
$healthy = WaitHealthy $nameV1
Write-Host "RESTART_V1_HEALTHY_S=$healthy"
Status 18642 "height"
# Re-capture the baseline AFTER the chain was advanced: an upgrade must preserve THIS chain.
$tip0 = Status 18642 "tip"
$fp0 = Status 18642 "wallet.fingerprint"
$key0 = Status 18642 "p2p.identity"
Write-Host "BASELINE-AFTER-ADVANCE tip=$tip0 wallet=$fp0 node_key=$key0"

Write-Host '########## chain_tool check + verified backup inside the container ##########'
$t0 = Get-Date
docker exec $nameV1 /opt/venv/bin/python /app/scripts/chain_tool.py check /var/lib/radix | Select-Object -Last 3
Write-Host "DOCKER_CHAIN_TOOL_CHECK_MS=$([math]::Round(((Get-Date)-$t0).TotalMilliseconds))"
$t0 = Get-Date
docker exec $nameV1 /opt/venv/bin/python /app/scripts/chain_tool.py backup /var/lib/radix /var/lib/radix/pre-upgrade.db | Select-Object -Last 3
Write-Host "DOCKER_CHAIN_TOOL_BACKUP_MS=$([math]::Round(((Get-Date)-$t0).TotalMilliseconds))"
if ($LASTEXITCODE -ne 0) { Write-Host 'FAIL backup'; exit 1 }

# ---------------------------------------------------------------- build v2 image
Write-Host '########## build the simulated v0.2.0 image from a temporary context ##########'
if (Test-Path $ctx) { Remove-Item -Recurse -Force $ctx }
New-Item -ItemType Directory -Path $ctx | Out-Null
robocopy $repo\radix_testnet $ctx\radix_testnet /E /XD __pycache__ /XF *.pyc /NFL /NDL /NJH /NJS | Out-Null
robocopy $repo\radix_core $ctx\radix_core /E /XD __pycache__ /XF *.pyc /NFL /NDL /NJH /NJS | Out-Null
robocopy $repo\scripts $ctx\scripts chain_tool.py upgrade_checks.py /NFL /NDL /NJH /NJS | Out-Null
robocopy $repo\deploy $ctx\deploy docker-entrypoint.sh docker-healthcheck.py /NFL /NDL /NJH /NJS | Out-Null
robocopy $repo\packaging $ctx\packaging runtime.lock /S /NFL /NDL /NJH /NJS | Out-Null
Copy-Item $repo\Dockerfile $ctx\Dockerfile
Copy-Item $repo\.dockerignore $ctx\.dockerignore
$init = Join-Path $ctx 'radix_testnet\__init__.py'
(Get-Content $init -Raw) -replace '__version__ = "0\.1\.0"', '__version__ = "0.2.0"' | Set-Content $init -NoNewline
Select-String -Path $init -Pattern '__version__'
$t0 = Get-Date
docker build -t $v2 $ctx 2>&1 | Select-Object -Last 3
Write-Host "DOCKER_BUILD_V2_S=$([math]::Round(((Get-Date)-$t0).TotalSeconds,2))"
if ($LASTEXITCODE -ne 0) { Write-Host 'FAIL docker build v2'; exit 1 }

# ---------------------------------------------------------------- upgrade: replace container on same volume
Write-Host '########## upgrade: stop/remove v1 container, run v2 on the SAME volume ##########'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
docker stop $nameV1 | Out-Null
docker rm $nameV1 | Out-Null
docker run -d --name $nameV2 -p 127.0.0.1:18642:8642 -v ${vol}:/var/lib/radix $v2 | Out-Null
$healthy = WaitHealthy $nameV2
$sw.Stop()
Write-Host "DOCKER_UPGRADE_TO_HEALTHY_S=$([math]::Round($sw.Elapsed.TotalSeconds,2)) health=$healthy"
if ($healthy -isnot [double]) { docker logs $nameV2; exit 1 }
VerifySame 'UPGRADE' 18642 '0.2.0' '2' $tip0 $fp0 $key0

# ---------------------------------------------------------------- rollback: old image, same volume
Write-Host '########## rollback: stop/remove v2 container, run v1 image on the SAME volume ##########'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
docker stop $nameV2 | Out-Null
docker rm $nameV2 | Out-Null
docker run -d --name $nameV1 -p 127.0.0.1:18642:8642 -v ${vol}:/var/lib/radix $v1 | Out-Null
$healthy = WaitHealthy $nameV1
$sw.Stop()
Write-Host "DOCKER_ROLLBACK_TO_HEALTHY_S=$([math]::Round($sw.Elapsed.TotalSeconds,2)) health=$healthy"
if ($healthy -isnot [double]) { docker logs $nameV1; exit 1 }
VerifySame 'ROLLBACK' 18642 '0.1.0' '2' $tip0 $fp0 $key0

# ---------------------------------------------------------------- optional read-only rootfs
Write-Host '########## optional hardening: --read-only --tmpfs /tmp --cap-drop=ALL ##########'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
docker run -d --name o2-radix-ro --read-only --tmpfs /tmp --cap-drop=ALL `
    -p 127.0.0.1:18643:8642 -v o2-radix-ro-data:/var/lib/radix $v1 | Out-Null
$healthy = WaitHealthy o2-radix-ro
$sw.Stop()
Write-Host "READONLY_ROOTFS_HEALTHY_S=$([math]::Round($sw.Elapsed.TotalSeconds,2)) health=$healthy"
if ($healthy -isnot [double]) { docker logs o2-radix-ro; exit 1 }
Status 18643 "height"
Status 18643 "wallet.fresh"
docker exec o2-radix-ro /opt/venv/bin/python /app/deploy/docker-healthcheck.py
if ($LASTEXITCODE -ne 0) { Write-Host 'FAIL healthcheck script inside read-only container'; exit 1 }

Write-Host '########## cleanup ##########'
docker rm -f $nameV1 o2-radix-ro 2>$null | Out-Null
docker volume rm $vol o2-radix-ro-data 2>$null | Out-Null
docker rm -f $nameV2 2>$null | Out-Null
Write-Host 'DOCKER REHEARSAL COMPLETE'
