#requires -Version 5.1
<#
.SYNOPSIS
    Manage isolated MicroOps test dependencies (PostgreSQL 16 + VictoriaMetrics, optional Redis)
    on Kiri / Docker using a Windows PowerShell 5.1 compatible script.

.DESCRIPTION
    Resources are named "micro-ops-test-*" and labelled "com.micro-ops.test-env=true".
    Only those exact, labelled resources are ever created, started, stopped, or removed.
    Existing containers such as "gateway-demo-*" are never referenced by this script.

    Password resolution order:
      1. $env:MICROMGR_TEST_PG_PASSWORD
      2. $env:MICROMGR_PG_PASSWORD
      3. built-in TEST-ONLY default (see docs/testing/kiri-test-env.md) - never for production

.PARAMETER Action
    up      Create/start the environment and wait until it is ready.
    status  Show container and health state; exit code 0 only when healthy.
    verify  Run read/write smoke checks (psql version + temp database, VM write/query).
    down    Stop and remove the test containers. Data volumes are kept unless -RemoveVolumes.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\kiri-test-env.ps1 up
.EXAMPLE
    .\scripts\kiri-test-env.ps1 verify
.EXAMPLE
    .\scripts\kiri-test-env.ps1 down -RemoveVolumes
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('up', 'status', 'verify', 'down')]
    [string]$Action = 'status',

    [switch]$WithRedis,
    [switch]$RemoveVolumes,
    [switch]$AlwaysPull,

    [int]$PostgresPort = 15432,
    [int]$VmPort = 18428,
    [int]$RedisPort = 16379,

    [string]$PgImage = 'docker.m.daocloud.io/library/postgres:16-alpine',
    [string]$VmImage = 'docker.m.daocloud.io/victoriametrics/victoria-metrics:v1.111.0',
    [string]$RedisImage = 'docker.m.daocloud.io/library/redis:7-alpine'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Constants (fixed resource names keep ownership checks unambiguous)
# ---------------------------------------------------------------------------
$script:LabelKey = 'com.micro-ops.test-env'
$script:LabelValue = 'true'
$script:NetworkName = 'micro-ops-test-net'
$script:PgName = 'micro-ops-test-postgres'
$script:VmName = 'micro-ops-test-victoriametrics'
$script:RedisName = 'micro-ops-test-redis'
$script:PgVolume = 'micro-ops-test-pg-data'
$script:VmVolume = 'micro-ops-test-vm-data'
$script:RedisVolume = 'micro-ops-test-redis-data'
$script:PgUser = 'micromgr'
$script:PgDb = 'micromgr'
$script:PgCheckDb = 'micromgr_envcheck'
# Public, test-only default for the local kiri environment. NEVER use in production.
$script:DefaultTestPassword = 'micromgr_test_only_password'

# ---------------------------------------------------------------------------
# Small output / process helpers
# ---------------------------------------------------------------------------
function Write-Step([string]$Message) { Write-Host "==> $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host "[OK]   $Message" -ForegroundColor Green }
function Write-Warn([string]$Message) { Write-Host "[WARN] $Message" -ForegroundColor Yellow }
function Write-Fail([string]$Message) { Write-Host "[FAIL] $Message" -ForegroundColor Red }

function Invoke-Docker {
    param([string[]]$Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & docker @Arguments 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    $text = (@($output) | ForEach-Object { "$_" }) -join "`n"
    return [pscustomobject]@{ ExitCode = [int]$code; Output = $text }
}

function Invoke-VmHttp {
    # Uses .NET HttpWebRequest with Proxy=$null: avoids system proxies and Windows curl.exe
    # argument-quoting issues with embedded double quotes in PromQL / Prometheus text format.
    param(
        [ValidateSet('GET', 'POST')][string]$Method,
        [string]$Url,
        [string]$Body = '',
        [int]$TimeoutSec = 10
    )
    $request = [System.Net.HttpWebRequest]::Create($Url)
    $request.Method = $Method
    $request.Proxy = $null
    $request.Timeout = $TimeoutSec * 1000
    $request.ReadWriteTimeout = $TimeoutSec * 1000
    $request.KeepAlive = $false
    if ($Method -eq 'POST') {
        $request.ContentType = 'text/plain; charset=utf-8'
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
        $request.ContentLength = $bytes.Length
        $requestStream = $request.GetRequestStream()
        try { $requestStream.Write($bytes, 0, $bytes.Length) } finally { $requestStream.Dispose() }
    }
    try {
        $response = $request.GetResponse()
        try {
            $reader = [System.IO.StreamReader]::new($response.GetResponseStream(), [System.Text.Encoding]::UTF8)
            try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
            return [pscustomobject]@{ StatusCode = [int]$response.StatusCode; Output = $text; Error = '' }
        }
        finally { $response.Dispose() }
    }
    catch [System.Net.WebException] {
        $webResponse = $_.Exception.Response
        if ($null -ne $webResponse) {
            try {
                $code = [int]$webResponse.StatusCode
                $reader = [System.IO.StreamReader]::new($webResponse.GetResponseStream(), [System.Text.Encoding]::UTF8)
                try { $errorText = $reader.ReadToEnd() } finally { $reader.Dispose() }
                return [pscustomobject]@{ StatusCode = $code; Output = $errorText; Error = $_.Exception.Message }
            }
            finally { $webResponse.Dispose() }
        }
        return [pscustomobject]@{ StatusCode = 0; Output = ''; Error = $_.Exception.Message }
    }
    catch {
        return [pscustomobject]@{ StatusCode = 0; Output = ''; Error = $_.Exception.Message }
    }
}

function Get-PgPasswordInfo {
    if (-not [string]::IsNullOrEmpty($env:MICROMGR_TEST_PG_PASSWORD)) {
        return @{ Value = $env:MICROMGR_TEST_PG_PASSWORD; Source = 'env MICROMGR_TEST_PG_PASSWORD' }
    }
    if (-not [string]::IsNullOrEmpty($env:MICROMGR_PG_PASSWORD)) {
        return @{ Value = $env:MICROMGR_PG_PASSWORD; Source = 'env MICROMGR_PG_PASSWORD' }
    }
    return @{ Value = $script:DefaultTestPassword; Source = 'built-in test-only default (not for production)' }
}

# ---------------------------------------------------------------------------
# Ownership / discovery helpers
# ---------------------------------------------------------------------------
function Test-LabelJson {
    param([string]$Json)
    if ([string]::IsNullOrWhiteSpace($Json)) { return $false }
    $text = $Json.Trim()
    if ($text -eq 'null' -or $text -eq '<no value>') { return $false }
    try { $obj = $text | ConvertFrom-Json } catch { return $false }
    if ($null -eq $obj) { return $false }
    $prop = $obj.PSObject.Properties[$script:LabelKey]
    if ($null -eq $prop) { return $false }
    return ([string]$prop.Value -eq $script:LabelValue)
}

function Get-ContainerState {
    param([string]$Name)
    $r = Invoke-Docker -Arguments @('inspect', '--format', '{{.State.Status}}', $Name)
    if ($r.ExitCode -ne 0) { return $null }
    $state = $r.Output.Trim()
    if (-not $state) { return $null }
    return $state
}

function Test-ContainerOwned {
    param([string]$Name)
    $r = Invoke-Docker -Arguments @('inspect', '--format', '{{json .Config.Labels}}', $Name)
    if ($r.ExitCode -ne 0) { return $false }
    return (Test-LabelJson -Json $r.Output)
}

function Get-ContainerHostPort {
    param([string]$Name, [int]$FallbackPort)
    $r = Invoke-Docker -Arguments @('inspect', '--format', '{{index .Config.Labels "com.micro-ops.test-env.host-port"}}', $Name)
    if ($r.ExitCode -eq 0) {
        $parsed = 0
        if ([int]::TryParse($r.Output.Trim(), [ref]$parsed) -and $parsed -gt 0) {
            return $parsed
        }
    }
    return $FallbackPort
}

function Get-ContainerIp {
    param([string]$Name)
    $r = Invoke-Docker -Arguments @('inspect', '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', $Name)
    if ($r.ExitCode -ne 0) { return $null }
    $ip = $r.Output.Trim()
    if (-not $ip) { return $null }
    return $ip
}

function Test-LocalPortInUse {
    param([int]$Port)
    $listener = $null
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        return $false
    }
    catch {
        return $true
    }
    finally {
        if ($null -ne $listener) {
            try { $listener.Stop() } catch { }
        }
    }
}

# ---------------------------------------------------------------------------
# PostgreSQL helpers (psql lives inside the postgres container; no host psql needed)
# ---------------------------------------------------------------------------
function Invoke-PgPsql {
    param(
        [string]$Password,
        [string]$Database,
        [string]$Sql,
        [switch]$TuplesOnly
    )
    # IMPORTANT: the official postgres image trusts loopback (127.0.0.1) via pg_hba.conf, so connecting
    # to 127.0.0.1 inside the container would NOT test the password. Connect to the container's bridge
    # IP instead: that path hits the "host all all all scram-sha-256" rule and really enforces auth.
    # The password is handed to docker exec via inherited environment (no secret in command args).
    $pgHost = Get-ContainerIp -Name $script:PgName
    if (-not $pgHost) {
        return [pscustomobject]@{ ExitCode = 1; Output = "container $($script:PgName) has no IP address on network $($script:NetworkName) yet" }
    }
    $oldPassword = $env:PGPASSWORD
    $oldTimeout = $env:PGCONNECT_TIMEOUT
    $dockerArgs = @(
        'exec', '-i', '-e', 'PGPASSWORD', '-e', 'PGCONNECT_TIMEOUT',
        $script:PgName, 'psql',
        '-h', $pgHost, '-p', '5432',
        '-U', $script:PgUser, '-d', $Database,
        '-X', '-v', 'ON_ERROR_STOP=1'
    )
    if ($TuplesOnly) { $dockerArgs += @('-A', '-t') }
    $dockerArgs += @('-c', $Sql)
    try {
        $env:PGPASSWORD = $Password
        $env:PGCONNECT_TIMEOUT = '5'
        return Invoke-Docker -Arguments $dockerArgs
    }
    finally {
        if ($null -eq $oldPassword) { Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue }
        else { $env:PGPASSWORD = $oldPassword }
        if ($null -eq $oldTimeout) { Remove-Item Env:PGCONNECT_TIMEOUT -ErrorAction SilentlyContinue }
        else { $env:PGCONNECT_TIMEOUT = $oldTimeout }
    }
}

function Get-VmHealth {
    param([int]$Port)
    $r = Invoke-VmHttp -Method GET -Url "http://127.0.0.1:$Port/health" -TimeoutSec 5
    if ($r.StatusCode -eq 200 -and $r.Output.Trim() -eq 'OK') { return 'OK' }
    return $null
}

# ---------------------------------------------------------------------------
# Lifecycle primitives
# ---------------------------------------------------------------------------
function Ensure-Network {
    $existing = Invoke-Docker -Arguments @('network', 'inspect', '--format', '{{json .Labels}}', $script:NetworkName)
    if ($existing.ExitCode -eq 0) {
        if (-not (Test-LabelJson -Json $existing.Output)) {
            throw "Network '$($script:NetworkName)' already exists but is not labelled '$($script:LabelKey)=$($script:LabelValue)'; refusing to reuse it."
        }
        Write-Ok "network ready: $($script:NetworkName)"
        return
    }
    $created = Invoke-Docker -Arguments @(
        'network', 'create',
        '--label', "$($script:LabelKey)=$($script:LabelValue)",
        '--label', 'com.micro-ops.test-env.role=network',
        $script:NetworkName
    )
    if ($created.ExitCode -ne 0) { throw "docker network create failed: $($created.Output.Trim())" }
    Write-Ok "created network: $($script:NetworkName)"
}

function Ensure-Volume {
    param([string]$Name)
    $existing = Invoke-Docker -Arguments @('volume', 'inspect', '--format', '{{json .Labels}}', $Name)
    if ($existing.ExitCode -eq 0) {
        if (-not (Test-LabelJson -Json $existing.Output)) {
            throw "Volume '$Name' already exists but is not labelled '$($script:LabelKey)=$($script:LabelValue)'; refusing to reuse it."
        }
        Write-Ok "volume ready: $Name"
        return
    }
    $created = Invoke-Docker -Arguments @(
        'volume', 'create',
        '--label', "$($script:LabelKey)=$($script:LabelValue)",
        '--label', 'com.micro-ops.test-env.role=data',
        $Name
    )
    if ($created.ExitCode -ne 0) { throw "docker volume create $Name failed: $($created.Output.Trim())" }
    Write-Ok "created volume: $Name"
}

function Ensure-Image {
    param([string]$Image, [switch]$ForcePull)
    if (-not $ForcePull) {
        $exists = Invoke-Docker -Arguments @('image', 'inspect', '--format', '{{.Id}}', $Image)
        if ($exists.ExitCode -eq 0 -and $exists.Output.Trim()) {
            Write-Ok "image cached: $Image"
            return
        }
    }
    Write-Step "pulling image: $Image"
    $pulled = Invoke-Docker -Arguments @('pull', $Image)
    if ($pulled.ExitCode -ne 0) { throw "docker pull failed for $Image`n$($pulled.Output.Trim())" }
    Write-Ok "pulled image: $Image"
}

function Start-Or-ReuseContainer {
    param([string]$Name)
    $state = Get-ContainerState -Name $Name
    if ($null -eq $state) { return $false }
    if (-not (Test-ContainerOwned -Name $Name)) {
        throw "Container '$Name' already exists but is not labelled '$($script:LabelKey)=$($script:LabelValue)'; refusing to touch it."
    }
    if ($state -eq 'running') {
        Write-Ok "container already running: $Name"
        return $true
    }
    $start = Invoke-Docker -Arguments @('start', $Name)
    if ($start.ExitCode -ne 0) { throw "docker start $Name failed: $($start.Output.Trim())" }
    Write-Ok "started existing container: $Name (previous state: $state)"
    return $true
}

function Ensure-Postgres {
    param([string]$Password, [int]$Port)
    if (Start-Or-ReuseContainer -Name $script:PgName) { return }
    if (Test-LocalPortInUse -Port $Port) {
        throw "Host port 127.0.0.1:$Port is already in use. Rerun with -PostgresPort <free port> (or stop the conflicting process)."
    }
    $run = Invoke-Docker -Arguments @(
        'run', '-d',
        '--name', $script:PgName,
        '--label', "$($script:LabelKey)=$($script:LabelValue)",
        '--label', 'com.micro-ops.test-env.role=postgres',
        '--label', "com.micro-ops.test-env.host-port=$Port",
        '--network', $script:NetworkName,
        '--restart', 'unless-stopped',
        '-p', "127.0.0.1:$($Port):5432",
        '-e', "POSTGRES_DB=$($script:PgDb)",
        '-e', "POSTGRES_USER=$($script:PgUser)",
        '-e', "POSTGRES_PASSWORD=$Password",
        '-e', 'POSTGRES_INITDB_ARGS=--encoding=UTF8',
        '--health-cmd', "pg_isready -U $($script:PgUser) -d $($script:PgDb)",
        '--health-interval', '5s',
        '--health-timeout', '3s',
        '--health-retries', '20',
        '-v', "$($script:PgVolume):/var/lib/postgresql/data",
        $PgImage
    )
    if ($run.ExitCode -ne 0) { throw "docker run $($script:PgName) failed: $($run.Output.Trim())" }
    $id = $run.Output.Trim()
    if ($id.Length -gt 12) { $id = $id.Substring(0, 12) }
    Write-Ok "created container: $($script:PgName) ($id) on 127.0.0.1:$Port"
}

function Ensure-VictoriaMetrics {
    param([int]$Port)
    if (Start-Or-ReuseContainer -Name $script:VmName) { return }
    if (Test-LocalPortInUse -Port $Port) {
        throw "Host port 127.0.0.1:$Port is already in use. Rerun with -VmPort <free port> (or stop the conflicting process)."
    }
    $run = Invoke-Docker -Arguments @(
        'run', '-d',
        '--name', $script:VmName,
        '--label', "$($script:LabelKey)=$($script:LabelValue)",
        '--label', 'com.micro-ops.test-env.role=victoriametrics',
        '--label', "com.micro-ops.test-env.host-port=$Port",
        '--network', $script:NetworkName,
        '--restart', 'unless-stopped',
        '-p', "127.0.0.1:$($Port):8428",
        '-v', "$($script:VmVolume):/storage",
        $VmImage,
        '-storageDataPath=/storage',
        '-retentionPeriod=30d',
        '-search.latencyOffset=0s',
        '-memory.allowedPercent=45',
        '-httpListenAddr=:8428',
        '-maxConcurrentInserts=4',
        '-search.maxConcurrentRequests=8',
        '-search.maxQueryDuration=30s'
    )
    if ($run.ExitCode -ne 0) { throw "docker run $($script:VmName) failed: $($run.Output.Trim())" }
    $id = $run.Output.Trim()
    if ($id.Length -gt 12) { $id = $id.Substring(0, 12) }
    Write-Ok "created container: $($script:VmName) ($id) on 127.0.0.1:$Port"
}

function Ensure-Redis {
    param([int]$Port)
    if (Start-Or-ReuseContainer -Name $script:RedisName) { return }
    if (Test-LocalPortInUse -Port $Port) {
        throw "Host port 127.0.0.1:$Port is already in use. Rerun with -RedisPort <free port> (or stop the conflicting process)."
    }
    $run = Invoke-Docker -Arguments @(
        'run', '-d',
        '--name', $script:RedisName,
        '--label', "$($script:LabelKey)=$($script:LabelValue)",
        '--label', 'com.micro-ops.test-env.role=redis',
        '--label', "com.micro-ops.test-env.host-port=$Port",
        '--network', $script:NetworkName,
        '--restart', 'unless-stopped',
        '-p', "127.0.0.1:$($Port):6379",
        '--health-cmd', 'redis-cli ping',
        '--health-interval', '5s',
        '--health-timeout', '3s',
        '--health-retries', '20',
        '-v', "$($script:RedisVolume):/data",
        $RedisImage,
        'redis-server', '--appendonly', 'yes'
    )
    if ($run.ExitCode -ne 0) { throw "docker run $($script:RedisName) failed: $($run.Output.Trim())" }
    $id = $run.Output.Trim()
    if ($id.Length -gt 12) { $id = $id.Substring(0, 12) }
    Write-Ok "created container: $($script:RedisName) ($id) on 127.0.0.1:$Port"
}

function Wait-PostgresReady {
    param([string]$Password, [int]$TimeoutSeconds = 90)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $last = 'no response yet'
    while ((Get-Date) -lt $deadline) {
        $state = Get-ContainerState -Name $script:PgName
        if ($state -eq 'running') {
            $r = Invoke-PgPsql -Password $Password -Database $script:PgDb -Sql 'SELECT 1;' -TuplesOnly
            if ($r.ExitCode -eq 0 -and $r.Output.Trim() -eq '1') {
                Write-Ok "PostgreSQL is ready (scram password auth verified via container IP $(Get-ContainerIp -Name $script:PgName):5432)"
                return
            }
            $last = (($r.Output -replace '\s+', ' ').Trim())
            if ($last.Length -gt 180) { $last = $last.Substring(0, 180) }
        }
        else {
            $last = "container state=$state"
        }
        Start-Sleep -Milliseconds 1000
    }
    throw "PostgreSQL was not ready within ${TimeoutSeconds}s (last: $last). If the data volume was initialised with a different password, run '.\scripts\kiri-test-env.ps1 down -RemoveVolumes' then 'up' again, or set MICROMGR_TEST_PG_PASSWORD / MICROMGR_PG_PASSWORD to the password used at first initialisation."
}

function Wait-VmReady {
    param([int]$Port, [int]$TimeoutSeconds = 60)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ((Get-VmHealth -Port $Port) -eq 'OK') {
            Write-Ok "VictoriaMetrics /health = OK (http://127.0.0.1:$Port/health)"
            return
        }
        Start-Sleep -Milliseconds 1000
    }
    throw "VictoriaMetrics /health did not return OK at http://127.0.0.1:$Port/health within ${TimeoutSeconds}s. Check 'docker logs $($script:VmName)'."
}

function Wait-RedisReady {
    param([int]$TimeoutSeconds = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $r = Invoke-Docker -Arguments @('exec', $script:RedisName, 'redis-cli', 'ping')
        if ($r.ExitCode -eq 0 -and $r.Output.Trim() -eq 'PONG') {
            Write-Ok 'Redis is ready (redis-cli ping -> PONG)'
            return
        }
        Start-Sleep -Milliseconds 1000
    }
    throw "Redis did not answer PING within ${TimeoutSeconds}s. Check 'docker logs $($script:RedisName)'."
}

# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------
function Invoke-Up {
    $pwInfo = Get-PgPasswordInfo
    $password = $pwInfo.Value
    Write-Step "MicroOps test env: up (isolated micro-ops-test-* resources only)"
    Write-Host "  password source: $($pwInfo.Source) (value not printed)"

    Ensure-Network

    Ensure-Image -Image $PgImage -ForcePull:$AlwaysPull
    Ensure-Volume -Name $script:PgVolume
    Ensure-Postgres -Password $password -Port $PostgresPort

    Ensure-Image -Image $VmImage -ForcePull:$AlwaysPull
    Ensure-Volume -Name $script:VmVolume
    Ensure-VictoriaMetrics -Port $VmPort

    if ($WithRedis) {
        Ensure-Image -Image $RedisImage -ForcePull:$AlwaysPull
        Ensure-Volume -Name $script:RedisVolume
        Ensure-Redis -Port $RedisPort
    }
    elseif ($null -ne (Get-ContainerState -Name $script:RedisName)) {
        Write-Host "[INFO] optional Redis container already exists; pass -WithRedis to include/start it."
    }

    Write-Step 'waiting for services to become ready'
    Wait-PostgresReady -Password $password -TimeoutSeconds 90
    Wait-VmReady -Port $VmPort -TimeoutSeconds 60
    if ($WithRedis) { Wait-RedisReady -TimeoutSeconds 30 }

    $redisPresent = $null -ne (Get-ContainerState -Name $script:RedisName)
    Write-Host ''
    Write-Ok 'MicroOps isolated test dependencies are up.'
    Write-Host "  PostgreSQL       : 127.0.0.1:$PostgresPort -> 5432  (container $($script:PgName))"
    Write-Host "  PostgreSQL URL   : postgres://$($script:PgUser)@127.0.0.1:$PostgresPort/$($script:PgDb)?sslmode=disable  + PGPASSWORD"
    Write-Host "  VictoriaMetrics  : http://127.0.0.1:$VmPort  (container $($script:VmName))"
    if ($redisPresent) { Write-Host "  Redis (optional) : 127.0.0.1:$RedisPort -> 6379  (container $($script:RedisName))" }
    Write-Host "  Password source  : $($pwInfo.Source)"
    Write-Host '  Next             : .\scripts\kiri-test-env.ps1 status   |   .\scripts\kiri-test-env.ps1 verify'
}

function Invoke-Status {
    $pwInfo = Get-PgPasswordInfo
    $password = $pwInfo.Value
    $allOk = $true

    Write-Step 'MicroOps test env status'
    Write-Host "  password source: $($pwInfo.Source) (value not printed)"

    # --- PostgreSQL ---
    $pgState = Get-ContainerState -Name $script:PgName
    if ($null -eq $pgState) {
        Write-Fail "PostgreSQL: container $($script:PgName) not found (run 'up')"
        $allOk = $false
    }
    elseif (-not (Test-ContainerOwned -Name $script:PgName)) {
        Write-Fail "PostgreSQL: container $($script:PgName) exists but is not labelled as this test env's resource"
        $allOk = $false
    }
    elseif ($pgState -ne 'running') {
        Write-Fail "PostgreSQL: container $($script:PgName) state=$pgState"
        $allOk = $false
    }
    else {
        $pgPort = Get-ContainerHostPort -Name $script:PgName -FallbackPort $PostgresPort
        $v = Invoke-PgPsql -Password $password -Database $script:PgDb -Sql 'SELECT version();' -TuplesOnly
        if ($v.ExitCode -eq 0 -and $v.Output -match 'PostgreSQL 16\.') {
            $short = ((($v.Output -split "`n") | Where-Object { $_ -match '\S' } | Select-Object -First 1)).Trim()
            Write-Ok "PostgreSQL: running, scram password auth OK via container IP $(Get-ContainerIp -Name $script:PgName):5432, 127.0.0.1:$pgPort -> 5432, $short"
        }
        else {
            $msg = (($v.Output -replace '\s+', ' ').Trim())
            Write-Fail "PostgreSQL: container is running but psql check failed: $msg"
            $allOk = $false
        }
    }

    # --- VictoriaMetrics ---
    $vmState = Get-ContainerState -Name $script:VmName
    if ($null -eq $vmState) {
        Write-Fail "VictoriaMetrics: container $($script:VmName) not found (run 'up')"
        $allOk = $false
    }
    elseif (-not (Test-ContainerOwned -Name $script:VmName)) {
        Write-Fail "VictoriaMetrics: container $($script:VmName) exists but is not labelled as this test env's resource"
        $allOk = $false
    }
    elseif ($vmState -ne 'running') {
        Write-Fail "VictoriaMetrics: container $($script:VmName) state=$vmState"
        $allOk = $false
    }
    else {
        $vmPort = Get-ContainerHostPort -Name $script:VmName -FallbackPort $VmPort
        if ((Get-VmHealth -Port $vmPort) -eq 'OK') {
            Write-Ok "VictoriaMetrics: running, GET http://127.0.0.1:$vmPort/health -> OK"
        }
        else {
            Write-Fail "VictoriaMetrics: container is running but http://127.0.0.1:$vmPort/health is not OK"
            $allOk = $false
        }
    }

    # --- Optional Redis ---
    $redisState = Get-ContainerState -Name $script:RedisName
    if ($null -eq $redisState) {
        if ($WithRedis) {
            Write-Fail "Redis: -WithRedis was given but container $($script:RedisName) was not found"
            $allOk = $false
        }
        else {
            Write-Host "[SKIP] Redis (optional): container $($script:RedisName) not found; pass -WithRedis to enable."
        }
    }
    elseif (-not (Test-ContainerOwned -Name $script:RedisName)) {
        Write-Fail "Redis: container $($script:RedisName) exists but is not labelled as this test env's resource"
        $allOk = $false
    }
    elseif ($redisState -ne 'running') {
        Write-Fail "Redis: container $($script:RedisName) state=$redisState"
        $allOk = $false
    }
    else {
        $redisPort = Get-ContainerHostPort -Name $script:RedisName -FallbackPort $RedisPort
        $ping = Invoke-Docker -Arguments @('exec', $script:RedisName, 'redis-cli', 'ping')
        if ($ping.ExitCode -eq 0 -and $ping.Output.Trim() -eq 'PONG') {
            Write-Ok "Redis (optional): running, redis-cli ping -> PONG, 127.0.0.1:$redisPort -> 6379"
        }
        else {
            Write-Fail "Redis (optional): PING failed: $(($ping.Output -replace '\s+', ' ').Trim())"
            $allOk = $false
        }
    }

    # --- Data volumes owned by this env ---
    $kept = @()
    foreach ($vol in @($script:PgVolume, $script:VmVolume, $script:RedisVolume)) {
        $vi = Invoke-Docker -Arguments @('volume', 'inspect', '--format', '{{json .Labels}}', $vol)
        if ($vi.ExitCode -eq 0 -and (Test-LabelJson -Json $vi.Output)) { $kept += $vol }
    }
    if ($kept.Count -gt 0) {
        Write-Host "[INFO] data volumes present (owned by micro-ops test env): $($kept -join ', ')"
    }
    else {
        Write-Host '[INFO] no data volumes created yet'
    }

    if ($allOk) { Write-Ok 'status: healthy' } else { Write-Fail 'status: degraded or not created' }
    return $allOk
}

function Test-VmSample {
    param([int]$Port)
    $metricName = 'micro_ops_env_probe'
    $labelValue = 'kiri-test-env'
    $metricLine = "$metricName{source=`"$labelValue`"} 1"
    $import = Invoke-VmHttp -Method POST -Url "http://127.0.0.1:$Port/api/v1/import/prometheus" -Body $metricLine -TimeoutSec 10
    if ($import.StatusCode -ne 204) {
        $msg = (($import.Error + ' ' + $import.Output) -replace '\s+', ' ').Trim()
        return [pscustomobject]@{ Ok = $false; Detail = "POST /api/v1/import/prometheus returned HTTP $($import.StatusCode): $msg" }
    }

    $promql = "$metricName{source=`"$labelValue`"}"
    $queryUrl = "http://127.0.0.1:$Port/api/v1/query?query=" + [uri]::EscapeDataString($promql)
    $deadline = (Get-Date).AddSeconds(15)
    $last = 'no query attempted'
    while ((Get-Date) -lt $deadline) {
        $q = Invoke-VmHttp -Method GET -Url $queryUrl -TimeoutSec 10
        if ($q.StatusCode -eq 200) {
            try {
                $json = $q.Output | ConvertFrom-Json
                $result = @($json.data.result)
                if ($json.status -eq 'success' -and $result.Count -gt 0) {
                    $value = [string]$result[0].value[1]
                    $nameProp = $result[0].metric.PSObject.Properties['__name__']
                    $srcProp = $result[0].metric.PSObject.Properties['source']
                    $gotName = if ($null -ne $nameProp) { [string]$nameProp.Value } else { $metricName }
                    $gotSource = if ($null -ne $srcProp) { [string]$srcProp.Value } else { $labelValue }
                    if ($value -eq '1') {
                        return [pscustomobject]@{ Ok = $true; Detail = "VictoriaMetrics write+query OK: POST /api/v1/import/prometheus '$metricLine' -> HTTP 204; GET /api/v1/query '$promql' -> $gotName{source=`"$gotSource`"} = $value" }
                    }
                    $last = "query returned unexpected value '$value'"
                }
                else {
                    $last = 'query returned 0 samples'
                }
            }
            catch {
                $last = "could not parse query response: $($_.Exception.Message)"
            }
        }
        else {
            $last = "GET /api/v1/query returned HTTP $($q.StatusCode): $((($q.Error + ' ' + $q.Output) -replace '\s+', ' ').Trim())"
        }
        Start-Sleep -Milliseconds 500
    }
    return [pscustomobject]@{ Ok = $false; Detail = "sample not readable within 15s (last: $last)" }
}

function Invoke-Verify {
    $pwInfo = Get-PgPasswordInfo
    $password = $pwInfo.Value
    Write-Step 'MicroOps test env verify (read/write smoke checks)'
    Write-Host "  password source: $($pwInfo.Source) (value not printed)"

    foreach ($name in @($script:PgName, $script:VmName)) {
        $state = Get-ContainerState -Name $name
        if ($state -ne 'running') {
            throw "container $name is not running (state: $state). Run '.\scripts\kiri-test-env.ps1 up' first."
        }
        if (-not (Test-ContainerOwned -Name $name)) {
            throw "container $name is not labelled as this test env's resource; refusing to verify against it."
        }
    }
    $pgPort = Get-ContainerHostPort -Name $script:PgName -FallbackPort $PostgresPort
    $vmPort = Get-ContainerHostPort -Name $script:VmName -FallbackPort $VmPort

    # 1) PostgreSQL: version + password encryption + TCP auth
    $ver = Invoke-PgPsql -Password $password -Database $script:PgDb -Sql 'SELECT version();' -TuplesOnly
    if ($ver.ExitCode -ne 0) { throw "psql SELECT version() failed: $(($ver.Output -replace '\s+', ' ').Trim())" }
    $version = ((($ver.Output -split "`n") | Where-Object { $_ -match '\S' } | Select-Object -First 1)).Trim()
    if ($version -notmatch '^PostgreSQL 16\.') { throw "unexpected PostgreSQL version (expected 16.x): $version" }
    Write-Ok "PostgreSQL 127.0.0.1:$pgPort -> 5432 (psql via container IP $(Get-ContainerIp -Name $script:PgName):5432); SELECT version() = $version"

    $enc = Invoke-PgPsql -Password $password -Database $script:PgDb -Sql 'SHOW password_encryption;' -TuplesOnly
    if ($enc.ExitCode -ne 0) { throw "SHOW password_encryption failed: $(($enc.Output -replace '\s+', ' ').Trim())" }
    Write-Ok "PostgreSQL password auth enforced over non-loopback TCP and accepted (password_encryption = $($enc.Output.Trim()))"

    # 2) PostgreSQL: create database, connect to it, drop it (no leftover database)
    $dropBefore = Invoke-PgPsql -Password $password -Database $script:PgDb -Sql "DROP DATABASE IF EXISTS $($script:PgCheckDb);"
    if ($dropBefore.ExitCode -ne 0) { throw "DROP DATABASE IF EXISTS $($script:PgCheckDb) failed: $(($dropBefore.Output -replace '\s+', ' ').Trim())" }
    $create = Invoke-PgPsql -Password $password -Database $script:PgDb -Sql "CREATE DATABASE $($script:PgCheckDb) OWNER $($script:PgUser);"
    if ($create.ExitCode -ne 0) { throw "CREATE DATABASE $($script:PgCheckDb) failed: $(($create.Output -replace '\s+', ' ').Trim())" }
    try {
        $use = Invoke-PgPsql -Password $password -Database $script:PgCheckDb -Sql "SELECT current_database() || '|' || current_user;" -TuplesOnly
        $expected = "$($script:PgCheckDb)|$($script:PgUser)"
        if ($use.ExitCode -ne 0 -or $use.Output.Trim() -ne $expected) {
            throw "connect/query on freshly created database failed: $(($use.Output -replace '\s+', ' ').Trim())"
        }
        Write-Ok "CREATE DATABASE $($script:PgCheckDb) OWNER $($script:PgUser) + connect + SELECT current_database()|current_user = $expected"
    }
    finally {
        $dropAfter = Invoke-PgPsql -Password $password -Database $script:PgDb -Sql "DROP DATABASE IF EXISTS $($script:PgCheckDb);"
        if ($dropAfter.ExitCode -ne 0) {
            Write-Warn "could not drop temporary database $($script:PgCheckDb): $(($dropAfter.Output -replace '\s+', ' ').Trim())"
        }
        else {
            Write-Ok "dropped temporary database $($script:PgCheckDb) (no leftover test database)"
        }
    }

    # 3) VictoriaMetrics: health + write sample + read it back
    if ((Get-VmHealth -Port $vmPort) -ne 'OK') { throw "VictoriaMetrics /health is not OK at http://127.0.0.1:$vmPort/health" }
    Write-Ok "VictoriaMetrics GET http://127.0.0.1:$vmPort/health -> OK"
    $sample = Test-VmSample -Port $vmPort
    if (-not $sample.Ok) { throw "VictoriaMetrics write/query smoke failed: $($sample.Detail)" }
    Write-Ok $sample.Detail

    # 4) Optional Redis
    $redisState = Get-ContainerState -Name $script:RedisName
    if ($null -eq $redisState) {
        Write-Host '[SKIP] Redis (optional): not running; use up -WithRedis to enable it.'
    }
    elseif ($redisState -ne 'running') {
        throw "Redis container $($script:RedisName) exists but state=$redisState. Run 'up -WithRedis'."
    }
    else {
        $ping = Invoke-Docker -Arguments @('exec', $script:RedisName, 'redis-cli', 'ping')
        if ($ping.ExitCode -ne 0 -or $ping.Output.Trim() -ne 'PONG') { throw "redis-cli ping failed: $(($ping.Output -replace '\s+', ' ').Trim())" }
        $redisPort = Get-ContainerHostPort -Name $script:RedisName -FallbackPort $RedisPort
        Write-Ok "Redis (optional) 127.0.0.1:$redisPort -> 6379; redis-cli ping = PONG"
    }

    Write-Ok 'all verification checks passed.'
}

function Invoke-Down {
    param([switch]$PurgeVolumes)
    Write-Step 'MicroOps test env: down (only micro-ops-test-* resources are touched)'
    foreach ($name in @($script:PgName, $script:VmName, $script:RedisName)) {
        $state = Get-ContainerState -Name $name
        if ($null -eq $state) {
            Write-Host "[SKIP] container not found: $name"
            continue
        }
        if (-not (Test-ContainerOwned -Name $name)) {
            throw "Container '$name' exists but is not labelled '$($script:LabelKey)=$($script:LabelValue)'; refusing to touch it."
        }
        if ($state -eq 'running') {
            $stop = Invoke-Docker -Arguments @('stop', '-t', '20', $name)
            if ($stop.ExitCode -ne 0) {
                Write-Warn "docker stop $name returned non-zero; falling back to force removal. $(($stop.Output -replace '\s+', ' ').Trim())"
            }
        }
        $rm = Invoke-Docker -Arguments @('rm', $name)
        if ($rm.ExitCode -ne 0) {
            $rm = Invoke-Docker -Arguments @('rm', '-f', $name)
        }
        if ($rm.ExitCode -ne 0) { throw "failed to remove container $name`: $(($rm.Output -replace '\s+', ' ').Trim())" }
        Write-Ok "removed container: $name"
    }

    $net = Invoke-Docker -Arguments @('network', 'inspect', '--format', '{{json .Labels}}', $script:NetworkName)
    if ($net.ExitCode -eq 0) {
        if (-not (Test-LabelJson -Json $net.Output)) {
            throw "Network '$($script:NetworkName)' exists but is not labelled as this test env's resource; refusing to remove it."
        }
        $nrm = Invoke-Docker -Arguments @('network', 'rm', $script:NetworkName)
        if ($nrm.ExitCode -eq 0) { Write-Ok "removed network: $($script:NetworkName)" }
        else { Write-Warn "could not remove network $($script:NetworkName) (still in use?): $(($nrm.Output -replace '\s+', ' ').Trim())" }
    }

    if ($PurgeVolumes) {
        foreach ($vol in @($script:PgVolume, $script:VmVolume, $script:RedisVolume)) {
            $vi = Invoke-Docker -Arguments @('volume', 'inspect', '--format', '{{json .Labels}}', $vol)
            if ($vi.ExitCode -ne 0) {
                Write-Host "[SKIP] volume not found: $vol"
                continue
            }
            if (-not (Test-LabelJson -Json $vi.Output)) {
                throw "Volume '$vol' exists but is not labelled as this test env's resource; refusing to remove it."
            }
            $vrm = Invoke-Docker -Arguments @('volume', 'rm', $vol)
            if ($vrm.ExitCode -ne 0) { throw "failed to remove volume $vol`: $(($vrm.Output -replace '\s+', ' ').Trim())" }
            Write-Ok "removed data volume: $vol"
        }
    }
    else {
        $kept = @()
        foreach ($vol in @($script:PgVolume, $script:VmVolume, $script:RedisVolume)) {
            $vi = Invoke-Docker -Arguments @('volume', 'inspect', '--format', '{{json .Labels}}', $vol)
            if ($vi.ExitCode -eq 0 -and (Test-LabelJson -Json $vi.Output)) { $kept += $vol }
        }
        if ($kept.Count -gt 0) {
            Write-Host "[INFO] data volumes kept: $($kept -join ', ')"
            Write-Host '[INFO] rerun with -RemoveVolumes to delete the test data volumes.'
        }
    }
    Write-Ok 'down completed.'
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
try {
    switch ($Action) {
        'up' { Invoke-Up; exit 0 }
        'status' {
            $healthy = Invoke-Status
            if ($healthy) { exit 0 } else { exit 1 }
        }
        'verify' { Invoke-Verify; exit 0 }
        'down' { Invoke-Down -PurgeVolumes:$RemoveVolumes; exit 0 }
    }
}
catch {
    Write-Fail $_.Exception.Message
    exit 1
}
