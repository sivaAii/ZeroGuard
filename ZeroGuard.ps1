#Requires -Version 5.1
<#
  Copyright (c) 2026 sivaAii. All rights reserved.
  이 파일은 독점 라이선스(LICENSE)를 따릅니다. 허락 없는 복제, 수정, 재배포, 상업적 이용을 금지합니다.

  ZeroGuard - 통합 악성코드 검사 도구
  - Windows Defender 엔진(매 검사 전 최신 업데이트) + 자체 규칙 검사
  - 지우지 않고 격리 -> 언제든 복구 가능
#>
param(
    [ValidateSet('menu', 'quick', 'full', 'update', 'restore', 'lib', 'auto', 'watch', 'install', 'uninstall')]
    [string]$Mode = 'menu',
    [switch]$Auto,          # 높음 등급은 묻지 않고 격리
    [switch]$ReportOnly,    # 검사만 하고 치료 안 함 (예약 검사용)
    [switch]$NoDefender     # Defender 검사 생략 (빠른 확인용)
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$ZG_Version = '1.0.0'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$ConfigPath = Join-Path $Root 'config.json'
$RulesPath = Join-Path $Root 'rules.json'
$QuarantineDir = Join-Path $Root 'Quarantine'
$ReportDir = Join-Path $Root 'Reports'
$LogPath = Join-Path $Root 'zeroguard.log'
$IntelDir = Join-Path $Root 'Intel'
$WhitelistPath = Join-Path $Root 'whitelist.json'
foreach ($d in $QuarantineDir, $ReportDir, $IntelDir) { if (-not (Test-Path $d)) { New-Item -ItemType Directory $d | Out-Null } }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# ───────────────────────── 공통 ─────────────────────────
function Write-Log([string]$msg) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $msg
    Add-Content -Path $LogPath -Value $line -Encoding UTF8
}
function Say([string]$msg, [string]$color = 'Gray') { Write-Host $msg -ForegroundColor $color }
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Config {
    $default = [ordered]@{
        UpdateSource         = ''      # 서명된 배포 폴더 주소. 예: https://raw.githubusercontent.com/<계정>/<저장소>/main/release
        RulesUrl             = ''      # (선택) rules.json 하나만 받을 주소
        AutoUpdateRules      = $true
        AbuseChAuthKey       = ''      # https://auth.abuse.ch 에서 무료 발급 (ThreatFox/URLhaus/MalwareBazaar 공용)
        IntelUpdateHours     = 6       # 위협 정보 목록을 몇 시간마다 새로 받을지
        ThreatFoxApi         = 'https://threatfox-api.abuse.ch/api/v1/'
        ThreatFoxDays        = 7       # ThreatFox API 는 최대 7일 치
        URLhausApi           = 'https://urlhaus-api.abuse.ch/v1/urls/recent/'
        IntelKeepDays        = 180     # 이 기간 동안 다시 안 보인 항목은 목록에서 뺌
        OnlineHashLookup     = $true   # 의심 파일 해시를 MalwareBazaar 에 조회 (키가 있을 때만, 해시값만 전송)
        MalwareBazaarAuthKey = ''      # (구버전 호환) 비어 있으면 AbuseChAuthKey 사용
        MultiEngineMax       = 40      # 다중 엔진 판정을 할 의심 파일 최대 개수 (검사 1번당)
    }
    if (Test-Path $ConfigPath) {
        $c = Get-Content $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = $false
        foreach ($k in @($default.Keys)) { if ($null -ne $c.$k) { $default[$k] = $c.$k } else { $missing = $true } }
        if ($missing) { $default | ConvertTo-Json | Set-Content $ConfigPath -Encoding UTF8 }  # 새 설정 항목 추가
    }
    else {
        $default | ConvertTo-Json | Set-Content $ConfigPath -Encoding UTF8
    }
    if (-not $default.MalwareBazaarAuthKey) { $default.MalwareBazaarAuthKey = $default.AbuseChAuthKey }
    return [pscustomobject]$default
}

function Get-Rules {
    if (-not (Test-Path $RulesPath)) { throw "rules.json 이 없습니다: $RulesPath" }
    return (Get-Content $RulesPath -Raw -Encoding UTF8 | ConvertFrom-Json)
}

$script:SigCache = @{}
function Get-Sig([string]$path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    if ($script:SigCache.ContainsKey($path)) { return $script:SigCache[$path] }
    $s = Get-AuthenticodeSignature -LiteralPath $path
    $signer = ''
    if ($s.SignerCertificate) { $signer = ($s.SignerCertificate.Subject -replace '^CN="?([^,"]+).*', '$1') }
    $r = [pscustomobject]@{ Valid = ($s.Status -eq 'Valid'); Signer = $signer }
    $script:SigCache[$path] = $r
    return $r
}

function Get-Sha256([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    $len = (Get-Item -LiteralPath $path).Length
    if ($len -gt 200MB) { return $null }
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
}

# ───────────────────────── 위협 정보 (abuse.ch) ─────────────────────────
$script:Intel = @{ Domains = @{}; IPs = @{}; Hashes = @{}; Updated = $null }

function Test-SharedHost([string]$h) {
    foreach ($s in $script:Rules.sharedHostingDomains) { if ($h -eq $s -or $h.EndsWith('.' + $s)) { return $true } }
    return $false
}

function Write-IntelError([string]$feed, $err, [string]$key) {
    $msg = $err.Exception.Message
    $resp = $err.Exception.Response
    if ($resp) {
        $msg += " (HTTP $([int]$resp.StatusCode))"
        try {
            $body = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
            $body = ($body -replace '<[^>]+>', ' ' -replace '\s+', ' ').Trim()
            if ($body) { $msg += ' 서버 응답: ' + $body.Substring(0, [Math]::Min(300, $body.Length)) }
        }
        catch {}
    }
    if ($key) { $msg = $msg.Replace($key, '***') }   # 키가 기록에 남지 않게
    Say "    $feed 받기 실패: $msg" DarkYellow
    if ($env:GITHUB_ACTIONS) { Write-Host "::warning title=$feed 받기 실패::$msg" }
}

# 위협 정보 파일 한 줄 = 값<TAB>악성코드 이름<TAB>마지막으로 본 날짜
function Read-IntelFile([string]$path) {
    $h = @{}
    if (Test-Path $path) {
        foreach ($l in [IO.File]::ReadAllLines($path)) {
            $p = $l.Split("`t")
            if ($p.Count -ge 2 -and $p[0]) { $d = ''; if ($p.Count -ge 3) { $d = $p[2] }; $h[$p[0]] = @($p[1], $d) }
        }
    }
    return $h
}

function Update-ThreatIntel([bool]$force) {
    $key = $script:Config.AbuseChAuthKey
    if (-not $key) { return $false }
    $stamp = Join-Path $IntelDir 'updated.txt'
    if (-not $force -and (Test-Path $stamp)) {
        $last = [datetime]::Parse((Get-Content $stamp -TotalCount 1))
        if (((Get-Date) - $last).TotalHours -lt $script:Config.IntelUpdateHours) { return $true }
    }
    Say '  · 최신 위협 정보 받는 중 (ThreatFox / URLhaus)'
    # API 는 최근 며칠 치만 주므로, 이전 목록에 계속 쌓고 오래된 것은 지움
    $today = (Get-Date).ToString('yyyy-MM-dd')
    $domains = Read-IntelFile (Join-Path $IntelDir 'domains.txt')
    $ips = Read-IntelFile (Join-Path $IntelDir 'ips.txt')
    $hashes = Read-IntelFile (Join-Path $IntelDir 'sha256.txt')
    $before = $domains.Count + $ips.Count + $hashes.Count
    $newCount = 0
    $ok = $false
    $hdr = @{ 'Auth-Key' = $key }
    $ua = "ZeroGuard/$ZG_Version"

    try {
        # ThreatFox: 최근 악성 도메인 / IP / URL / 파일 해시
        $r = Invoke-RestMethod -Method Post -Uri $script:Config.ThreatFoxApi -Headers $hdr -UserAgent $ua -TimeoutSec 120 `
            -ContentType 'application/json' -Body ('{"query":"get_iocs","days":' + [int]$script:Config.ThreatFoxDays + '}')
        if ($r.query_status -ne 'ok') { throw "응답 상태: $($r.query_status)" }
        foreach ($i in $r.data) {
            $v = ([string]$i.ioc).Trim().ToLower(); $name = [string]$i.malware_printable
            if (-not $v) { continue }
            $newCount++
            switch ($i.ioc_type) {
                'domain' { if (-not (Test-SharedHost $v)) { $domains[$v] = @($name, $today) } }
                'ip:port' { $ips[($v -split ':')[0]] = @($name, $today) }
                'url' { try { $h = ([uri]$v).Host; if ($h -match '^\d+\.\d+\.\d+\.\d+$') { $ips[$h] = @($name, $today) } elseif (-not (Test-SharedHost $h)) { $domains[$h] = @($name, $today) } } catch {} }
                'sha256_hash' { $hashes[$v.ToUpper()] = @($name, $today) }
            }
        }
        $ok = $true
    }
    catch { Write-IntelError 'ThreatFox' $_ $key }
    try {
        # URLhaus: 최근 악성코드 유포 주소
        $r = Invoke-RestMethod -Method Get -Uri $script:Config.URLhausApi -Headers $hdr -UserAgent $ua -TimeoutSec 120
        if ($r.query_status -ne 'ok') { throw "응답 상태: $($r.query_status)" }
        foreach ($u in $r.urls) {
            try {
                $h = ([uri]([string]$u.url)).Host.ToLower()
                if (-not $h) { continue }
                $newCount++
                $name = 'URLhaus: ' + $u.threat
                if ($h -match '^\d+\.\d+\.\d+\.\d+$') { $ips[$h] = @($name, $today) } elseif (-not (Test-SharedHost $h)) { $domains[$h] = @($name, $today) }
            }
            catch {}
        }
        $ok = $true
    }
    catch { Write-IntelError 'URLhaus' $_ $key }

    if ($ok) {
        # 오래된 항목 정리 (날짜 없는 옛 형식은 오늘 날짜로)
        $cut = (Get-Date).AddDays(-[int]$script:Config.IntelKeepDays).ToString('yyyy-MM-dd')
        $enc = New-Object Text.UTF8Encoding $false
        foreach ($pair in @(@($domains, 'domains.txt'), @($ips, 'ips.txt'), @($hashes, 'sha256.txt'))) {
            $tbl = $pair[0]
            $out = foreach ($k in @($tbl.Keys | Sort-Object)) {
                $v = $tbl[$k]; $d = $v[1]; if (-not $d) { $d = $today }
                if ($d -ge $cut) { "$k`t$($v[0])`t$d" }
            }
            [IO.File]::WriteAllLines((Join-Path $IntelDir $pair[1]), [string[]]@($out), $enc)
        }
        (Get-Date).ToString('o') | Set-Content $stamp
        $total = $domains.Count + $ips.Count + $hashes.Count
        Say ("    새로 받은 항목 {0:N0}개 / 누적 도메인 {1:N0} · IP {2:N0} · 해시 {3:N0}" -f $newCount, $domains.Count, $ips.Count, $hashes.Count) DarkGray
        Write-Log "위협정보 업데이트: 받음 $newCount, 누적 $before -> $total"
    }
    return $ok
}

function Import-ThreatIntel {
    foreach ($pair in @(@('Domains', 'domains.txt'), @('IPs', 'ips.txt'), @('Hashes', 'sha256.txt'))) {
        $h = @{}
        foreach ($e in (Read-IntelFile (Join-Path $IntelDir $pair[1])).GetEnumerator()) { $h[$e.Key] = $e.Value[0] }
        $script:Intel[$pair[0]] = $h
    }
    $stamp = Join-Path $IntelDir 'updated.txt'
    if (Test-Path $stamp) { $script:Intel.Updated = [datetime]::Parse((Get-Content $stamp -TotalCount 1)) }
}

# 악성 해시인지 (자체 규칙 + 위협 정보)
function Get-BadHashName([string]$hash) {
    if (-not $hash) { return $null }
    $hash = $hash.ToUpper()
    $n = $script:Rules.iocHashes.$hash
    if ($n) { return $n }
    if ($script:Intel.Hashes.ContainsKey($hash)) { return 'ThreatFox: ' + $script:Intel.Hashes[$hash] }
    return $null
}
# 악성 도메인인지 (상위 도메인까지 확인)
function Get-BadDomainName([string]$d) {
    if (-not $d) { return $null }
    $d = $d.ToLower().TrimEnd('.')
    foreach ($x in $script:Rules.iocDomains) { if ($d -eq $x -or $d.EndsWith('.' + $x)) { return '자체 규칙' } }
    $parts = $d.Split('.')
    for ($i = 0; $i -le $parts.Count - 2; $i++) {
        $s = ($parts[$i..($parts.Count - 1)] -join '.')
        if ($script:Intel.Domains.ContainsKey($s)) { return $script:Intel.Domains[$s] }
    }
    return $null
}

# ───────────────────────── 예외 목록 (사용자 전용, 규칙 업데이트에도 유지) ─────────────────────────
function Get-Whitelist {
    if (Test-Path $WhitelistPath) {
        $w = Get-Content $WhitelistPath -Raw -Encoding UTF8 | ConvertFrom-Json
        return [pscustomobject]@{ Targets = @($w.Targets | Where-Object { $_ }); PathPatterns = @($w.PathPatterns | Where-Object { $_ }) }
    }
    return [pscustomobject]@{ Targets = @(); PathPatterns = @() }
}
function Save-Whitelist($w) {
    [ordered]@{ Targets = @($w.Targets); PathPatterns = @($w.PathPatterns) } | ConvertTo-Json | Set-Content $WhitelistPath -Encoding UTF8
}
function Add-ToWhitelist([string]$target) {
    if (-not $target) { return }
    $w = Get-Whitelist
    if ($w.Targets -notcontains $target) { $w.Targets += $target; Save-Whitelist $w }
    Write-Log "예외 등록: $target"
}
function Test-Whitelisted($f) {
    $w = $script:Whitelist
    if ($w.Targets -contains $f.Target) { return $true }
    foreach ($p in $w.PathPatterns) { if ($f.Target -like $p) { return $true } }
    foreach ($p in $script:Rules.exceptions) { if ($f.Target -match $p) { return $true } }
    return $false
}

function Test-UserWritable([string]$p) {
    if (-not $p) { return $false }
    return ($p -match '\\AppData\\|\\Temp\\|^[A-Za-z]:\\ProgramData\\|\\Users\\Public\\|\\Downloads\\|\\Desktop\\')
}
function Test-Trusted([string]$p) {
    if (-not $p) { return $false }
    foreach ($e in $script:Rules.trustedPaths) { if ($p -match $e) { return $true } }
    return $false
}
function Test-Excluded([string]$p) {
    foreach ($e in $script:Rules.excludePaths) { if ($p -match $e) { return $true } }
    return $false
}

# 명령줄에서 실제 실행 파일 경로 뽑기
function Get-ExePath([string]$cmd) {
    if (-not $cmd) { return $null }
    try { return (Get-ExePathCore $cmd) } catch { return $null }   # 이상한 경로가 있어도 검사는 계속
}
function Get-ExePathCore([string]$cmd) {
    $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim()) -replace '""', ''
    $p = $null
    if ($c -match '^"([^"]+)"') { $p = $matches[1] }
    else {
        $parts = $c -split ' '
        $acc = ''; $cand = $null
        foreach ($t in $parts) {
            if ($acc) { $acc += ' ' + $t } else { $acc = $t }
            if (Test-Path -LiteralPath $acc -PathType Leaf) { $p = $acc; break }
            if (-not $cand -and $acc -match '\.(exe|dll|bat|cmd|ps1|vbs|js|lnk|scr|com)$') { $cand = $acc }
        }
        if (-not $p) { if ($cand) { $p = $cand } else { $p = $parts[0] } }
    }
    $leaf = Split-Path $p -Leaf
    if ($leaf -match '^(rundll32|regsvr32|wscript|cscript|mshta)(\.exe)?$') {
        if ($c -match '"?([A-Za-z]:\\[^",]+?\.(dll|vbs|js|hta|jse|wsf|ocx|cpl))') { return $matches[1] }
    }
    if (-not [IO.Path]::IsPathRooted($p)) {
        $w = Get-Command $p -ErrorAction SilentlyContinue
        if ($w) { $p = $w.Source }
    }
    return $p
}

# 실행 항목 위험도 평가
function Measure-Entry([string]$cmd, [string]$valueName) {
    $reasons = New-Object System.Collections.Generic.List[string]
    $score = 0
    $path = Get-ExePath $cmd
    $exists = $path -and (Test-Path -LiteralPath $path -PathType Leaf)
    $leaf = ''
    if ($path) { $leaf = Split-Path $path -Leaf }

    $trusted = Test-Trusted $path
    $sigValid = $false
    if ($exists) {
        $hash = Get-Sha256 $path
        $bad = Get-BadHashName $hash
        if ($bad) { $score += 10; $reasons.Add('알려진 악성코드: ' + $bad) }
    }
    if (-not $trusted) {
        if (Test-UserWritable $path) { $score += 1; $reasons.Add('사용자 폴더(AppData 등)에서 실행') }
        if ($exists) {
            $sig = Get-Sig $path
            $sigValid = [bool]$sig.Valid
            if (-not $sigValid) { $score += 2; $reasons.Add('디지털 서명 없음') }
        }
    }
    $isWinDir = $path -match '^[A-Za-z]:\\Windows\\'
    $userPath = Test-UserWritable $path
    if ($leaf -and -not $isWinDir -and -not $trusted -and ($script:Rules.systemNames -contains $leaf)) {
        if (-not $sigValid) { $score += 3; $reasons.Add("윈도우 시스템 파일 이름($leaf) 위장") }
        elseif ($userPath) { $score += 4; $reasons.Add("윈도우 시스템 파일($leaf)이 사용자 폴더에 복사되어 실행됨") }
    }
    # 이름을 바꾼 윈도우 기본 프로그램 (서명은 진짜라 백신을 피해 가는 수법: LOLBin 위장)
    if ($exists -and $sigValid -and $userPath -and -not $trusted -and $sig.Signer -match '^Microsoft') {
        $orig = ([string](Get-Item -LiteralPath $path).VersionInfo.OriginalFilename) -replace '\.mui$', ''
        if ($orig -and $orig -ine $leaf) { $score += 4; $reasons.Add("이름을 바꾼 윈도우 프로그램 (원래 이름: $orig)") }
    }
    if ($valueName) {
        foreach ($pat in $script:Rules.systemLikeValueNames) {
            if ($valueName -match $pat -and -not $isWinDir) { $score += 1; $reasons.Add("윈도우 보안 항목처럼 보이는 이름($valueName)"); break }
        }
    }
    $badArgs = @()
    foreach ($a in $script:Rules.suspiciousArgs) {
        if ($cmd -match $a.pattern) { $score += 3; $reasons.Add('의심 옵션: ' + $a.desc); $badArgs += $a.pattern }
    }
    return [pscustomobject]@{ Score = $score; Reasons = $reasons; Path = $path; Exists = $exists; BadArgs = $badArgs }
}

function Get-Severity([int]$score) {
    if ($score -ge 5) { return '높음' }
    if ($score -ge 3) { return '중간' }
    return $null
}

# ───────────────────────── 발견 항목 ─────────────────────────
$script:Findings = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param($Severity, $Category, $Title, $Detail, $Target, $Fix, $Data)
    foreach ($f in $script:Findings) { if ($f.Fix -eq $Fix -and $f.Target -eq $Target -and $Target) { return } }
    $script:Findings.Add([pscustomobject]@{
            Severity = $Severity; Category = $Category; Title = $Title; Detail = $Detail
            Target = $Target; Fix = $Fix; Data = $Data; Status = ''
        })
}
function Get-SevRank($s) { switch ($s) { '높음' { 3 } '중간' { 2 } default { 1 } } }

# ───────────────────────── 검사 모듈 ─────────────────────────
function Get-SteamPath {
    $p = (Get-ItemProperty 'HKCU:\Software\Valve\Steam').SteamPath
    if ($p -and (Test-Path (Join-Path ($p -replace '/', '\') 'steam.exe'))) { return ($p -replace '/', '\') }   # 지운 뒤 남은 레지스트리는 무시
    foreach ($c in "${env:ProgramFiles(x86)}\Steam", "$env:ProgramFiles\Steam") { if (Test-Path "$c\steam.exe") { return $c } }
    return $null
}
function Get-SteamLibraries([string]$steam) {
    $libs = @("$steam\steamapps")
    $vdf = "$steam\steamapps\libraryfolders.vdf"
    if (Test-Path $vdf) {
        Select-String -Path $vdf -Pattern '"path"\s+"(.+)"' | ForEach-Object {
            $libs += (($_.Matches[0].Groups[1].Value -replace '\\\\', '\') + '\steamapps')
        }
    }
    return ($libs | Select-Object -Unique)
}

# 모드 폴더 코드 위험도 평가
function Measure-ModFolder([string]$dir) {
    $score = 0; $hits = @{}
    $files = Get-ChildItem $dir -Recurse -File | Where-Object { $script:Rules.modFileExtensions -contains $_.Extension.ToLower() -and $_.Length -lt 3MB }
    foreach ($f in $files) {
        $txt = [IO.File]::ReadAllText($f.FullName)
        foreach ($mp in $script:Rules.modPatterns) {
            if (-not $hits.ContainsKey($mp.desc) -and $txt -match $mp.pattern) { $hits[$mp.desc] = $f.Name; $score += $mp.weight }
        }
    }
    $sev = $null
    if ($score -ge $script:Rules.modHighScore) { $sev = '높음' } elseif ($score -ge $script:Rules.modMediumScore) { $sev = '중간' }
    return [pscustomobject]@{ Score = $score; Severity = $sev; Hits = (($hits.GetEnumerator() | ForEach-Object { "$($_.Key)($($_.Value))" }) -join ', ') }
}

# 규칙 경로의 변수 풀기 (%LOCALAPPDATA% 같은 환경변수 + %STEAM%)
function Expand-RulePath([string]$p) {
    $steam = Get-SteamPath
    if ($p -match '%STEAM%') { if (-not $steam) { return @() } ; $p = $p.Replace('%STEAM%', $steam) }
    $p = [Environment]::ExpandEnvironmentVariables($p)
    if ($p -match '[\*\?]') { return @(Get-ChildItem -Path $p -Force | Select-Object -ExpandProperty FullName) }
    if (Test-Path -LiteralPath $p) { return @($p) }
    return @()
}

# 규칙 1개가 이 PC에 해당하는지 확인 -> 해당하는 대상 목록 반환
function Resolve-Signature($s) {
    $hits = @()
    switch ($s.type) {
        { $_ -in 'file', 'directory' } {
            foreach ($p in (Expand-RulePath $s.path)) {
                $isDir = Test-Path -LiteralPath $p -PathType Container
                if (($s.type -eq 'directory') -ne $isDir) { continue }
                if ($s.sha256 -and (Get-Sha256 $p) -ne $s.sha256.ToUpper()) { continue }
                $hits += [pscustomobject]@{ Target = $p; Fix = 'Quarantine'; Data = $null; Desc = $p }
            }
        }
        'registry' {
            if (-not (Test-Path $s.key)) { break }
            if ($s.value) {
                $props = Get-ItemProperty $s.key
                foreach ($pr in $props.PSObject.Properties) {
                    if ($pr.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
                    if ($pr.Name -notlike $s.value) { continue }
                    if ($s.data -and ([string]$pr.Value) -notmatch $s.data) { continue }
                    $hits += [pscustomobject]@{ Target = "$($s.key)|$($pr.Name)"; Fix = 'RemoveRun'; Data = @{ Key = $s.key; Name = $pr.Name; Value = [string]$pr.Value; File = (Get-ExePath ([string]$pr.Value)) }; Desc = "$($s.key)\$($pr.Name) = $($pr.Value)" }
                }
            }
            else {
                $hits += [pscustomobject]@{ Target = $s.key; Fix = 'RemoveRegKey'; Data = @{ Key = $s.key }; Desc = $s.key }
            }
        }
        'service' {
            foreach ($svc in (Get-CimInstance Win32_Service | Where-Object { $_.Name -like $s.name })) {
                if ($s.path -and $svc.PathName -notmatch $s.path) { continue }
                $hits += [pscustomobject]@{ Target = $svc.Name; Fix = 'DisableService'; Data = @{ Name = $svc.Name; StartMode = $svc.StartMode }; Desc = "$($svc.Name): $($svc.PathName)" }
            }
        }
        'task' {
            foreach ($t in (Get-ScheduledTask | Where-Object { $_.TaskName -like $s.name -and $_.State -ne 'Disabled' })) {
                $hits += [pscustomobject]@{ Target = ($t.TaskPath + $t.TaskName); Fix = 'DisableTask'; Data = @{ TaskPath = $t.TaskPath; TaskName = $t.TaskName }; Desc = ($t.TaskPath + $t.TaskName) }
            }
        }
        'combo' {
            # 모든 조건이 동시에 있을 때만 해당 (오탐 방지)
            $all = @()
            foreach ($sub in $s.all) {
                $r = @(Resolve-Signature $sub)
                if (-not $r.Count) { return @() }
                $all += $r
            }
            $hits = $all
        }
    }
    return $hits
}

function Scan-Signatures {
    Say '  · 탐지 규칙 검사 (파일/폴더/레지스트리/서비스/예약작업/조합)'
    foreach ($s in $script:Rules.signatures) {
        $hits = @(Resolve-Signature $s)
        if (-not $hits.Count) { continue }
        $sev = '중간'
        if ($s.level -eq 'threat') { $sev = '높음' }
        foreach ($h in $hits) {
            Add-Finding $sev '탐지 규칙' "$($s.name): $(Split-Path $h.Desc -Leaf)" "$($h.Desc)`n규칙: $($s.id) $($s.desc)" $h.Target $h.Fix $h.Data
        }
    }
}

function Scan-NetworkIOC {
    $n = $script:Intel.Domains.Count
    $msg = '  · 악성 서버 접속 기록 (DNS 기록 / 현재 연결)'
    if ($n) { $msg += " - 위협 정보 {0:N0}건과 대조" -f ($n + $script:Intel.IPs.Count) }
    Say $msg
    foreach ($e in (Get-DnsClientCache | Select-Object -ExpandProperty Entry -Unique)) {
        $bad = Get-BadDomainName $e
        if ($bad) {
            Add-Finding '높음' '악성 서버 접속' "이 PC가 최근 악성 서버에 접속함: $e" "분류: $bad`n접속한 프로그램이 아직 남아 있을 수 있습니다. 다른 항목을 모두 치료하고 재부팅한 뒤 다시 검사하세요." "dns:$e" 'None' $null
        }
    }
    $badIPs = @{}
    foreach ($ip in $script:Rules.iocIPs) { $badIPs[$ip] = '자체 규칙' }
    foreach ($c in (Get-NetTCPConnection -State Established)) {
        $ip = $c.RemoteAddress
        $name = $null
        if ($badIPs.ContainsKey($ip)) { $name = $badIPs[$ip] } elseif ($script:Intel.IPs.ContainsKey($ip)) { $name = $script:Intel.IPs[$ip] }
        if ($name) {
            $proc = Get-Process -Id $c.OwningProcess
            Add-Finding '높음' '악성 서버 접속' "지금 악성 서버($ip)와 연결 중: $($proc.Name)" "분류: $name`n프로그램: $($proc.Path)" "conn:$ip" 'None' $null
            if ($proc.Path -and (Test-UserWritable $proc.Path)) {
                Add-Finding '높음' '악성 서버 접속' "악성 서버와 통신하는 프로그램: $($proc.Name)" $proc.Path $proc.Path 'Quarantine' $null
            }
        }
    }
}

function Scan-Startup {
    Say '  · 시작프로그램(레지스트리/시작폴더/예약작업/서비스)'
    $keys = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    foreach ($k in $keys) {
        $props = Get-ItemProperty $k
        if (-not $props) { continue }
        foreach ($pr in $props.PSObject.Properties) {
            if ($pr.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
            $val = [string]$pr.Value
            $m = Measure-Entry $val $pr.Name
            if (-not $m.Exists -and (Test-UserWritable $m.Path)) {
                Add-Finding '낮음' '시작프로그램' "파일이 없는 시작 항목: $($pr.Name)" $val "$k|$($pr.Name)" 'RemoveRun' @{Key = $k; Name = $pr.Name; Value = $val }
                continue
            }
            $sev = Get-Severity $m.Score
            if (-not $sev) { continue }
            $detail = "$val`n이유: " + ($m.Reasons -join ', ')
            # 정상 프로그램에 위험 옵션만 붙은 경우 -> 옵션만 제거
            $onlyArgs = ($m.BadArgs.Count -gt 0) -and ($m.Score - 3 * $m.BadArgs.Count -le 0)
            if ($onlyArgs) {
                $clean = $val
                foreach ($b in $m.BadArgs) { $clean = [regex]::Replace($clean, '\s*' + $b + '(\s+\S+)?', '') }
                Add-Finding $sev '시작프로그램' "위험한 실행 옵션: $($pr.Name)" $detail "$k|$($pr.Name)" 'SetRun' @{Key = $k; Name = $pr.Name; Value = $val; NewValue = $clean.Trim() }
            }
            else {
                Add-Finding $sev '시작프로그램' "의심스러운 자동 실행: $($pr.Name)" $detail "$k|$($pr.Name)" 'RemoveRun' @{Key = $k; Name = $pr.Name; Value = $val; File = $m.Path }
            }
        }
    }

    # 시작 폴더 + 바로가기(.lnk) 옵션 위장
    $sh = New-Object -ComObject WScript.Shell
    $lnkDirs = "$env:APPDATA\Microsoft\Windows\Start Menu", "$env:ProgramData\Microsoft\Windows\Start Menu",
    "$env:USERPROFILE\Desktop", "$env:PUBLIC\Desktop", "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch"
    $startupDirs = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
    foreach ($f in (Get-ChildItem $lnkDirs -Recurse -Filter *.lnk -Force)) {
        $l = $sh.CreateShortcut($f.FullName)
        $inStartup = $false
        foreach ($s in $startupDirs) { if ($f.FullName.StartsWith($s, 'OrdinalIgnoreCase')) { $inStartup = $true } }
        $cmd = '"' + $l.TargetPath + '" ' + $l.Arguments
        $m = Measure-Entry $cmd $null
        if ($m.BadArgs.Count -gt 0) {
            $clean = $l.Arguments
            foreach ($b in $m.BadArgs) { $clean = [regex]::Replace($clean, '\s*' + $b + '(\s+\S+)?', '') }
            Add-Finding '중간' '바로가기' "바로가기에 위험한 옵션: $($f.Name)" "$($f.FullName)`n옵션: $($l.Arguments)" $f.FullName 'FixShortcut' @{Lnk = $f.FullName; Args = $l.Arguments; NewArgs = $clean.Trim() }
        }
        elseif ($inStartup) {
            $sev = Get-Severity $m.Score
            if ($sev) { Add-Finding $sev '시작프로그램' "의심스러운 시작폴더 항목: $($f.Name)" ($cmd + "`n이유: " + ($m.Reasons -join ', ')) $f.FullName 'Quarantine' $null }
        }
    }
    foreach ($s in $startupDirs) {
        Get-ChildItem $s -File -Force | Where-Object { $_.Extension -match '\.(exe|bat|cmd|vbs|js|ps1|scr|hta)$' } | ForEach-Object {
            # 스크립트를 시작폴더에 직접 넣는 건 악성코드의 대표 수법 -> 높음 (격리라 되돌릴 수 있음)
            $sv = if ($_.Extension -match '\.(vbs|js|ps1|hta|bat|cmd)$') { '높음' } else { '중간' }
            Add-Finding $sv '시작프로그램' "시작폴더에 실행파일 직접 있음: $($_.Name)" $_.FullName $_.FullName 'Quarantine' $null
        }
    }

    # IFEO 디버거 가로채기: 어떤 프로그램이든 실행될 때 다른 프로그램이 대신 실행되게 하는 수법
    $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    $ifeoKeys = @()
    try { $ifeoKeys = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options').GetSubKeyNames() } catch {}
    foreach ($n in $ifeoKeys) {
        try {
            $sub = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$n")
            $dbg = $sub.GetValue('Debugger')
            if ($dbg) {
                $sev = '높음'
                if ($dbg -match 'vsjitdebugger|windbg|procexp|devenv') { $sev = '낮음' }   # 개발/관리 도구
                Add-Finding $sev '레지스트리' "실행 가로채기(IFEO): $n" "$n 을 실행하면 대신 실행되는 것: $dbg" "$ifeo\$n|Debugger" 'RemoveRun' @{ Key = "$ifeo\$n"; Name = 'Debugger'; Value = $dbg }
            }
        }
        catch {}
    }

    # 예약 작업 (Microsoft 기본 작업 제외)
    foreach ($t in (Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })) {
        # ZeroGuard 자신의 자동 보호 작업은 건너뜀 (이름과 실행 파일 위치가 둘 다 맞을 때만)
        $own = $t.TaskName -in $AutoTaskName, $WatchTaskName -and (@($t.Actions | Where-Object { $_.Arguments -like "*$(Join-Path $InstallDir 'ZeroGuard.ps1')*" -or $_.Arguments -like "*$(Join-Path $Root 'ZeroGuard.ps1')*" }).Count -gt 0)
        if ($own) { continue }
        foreach ($a in $t.Actions) {
            if (-not $a.Execute) { continue }
            $cmd = '"' + $a.Execute + '" ' + $a.Arguments
            $m = Measure-Entry $cmd $t.TaskName
            $sev = Get-Severity $m.Score
            if ($sev) {
                Add-Finding $sev '예약 작업' "의심스러운 예약 작업: $($t.TaskName)" ($cmd + "`n이유: " + ($m.Reasons -join ', ')) ($t.TaskPath + $t.TaskName) 'DisableTask' @{TaskPath = $t.TaskPath; TaskName = $t.TaskName }
            }
        }
    }

    # 서비스
    foreach ($svc in (Get-CimInstance Win32_Service | Where-Object { $_.PathName })) {
        $m = Measure-Entry $svc.PathName $svc.DisplayName
        if (-not (Test-UserWritable $m.Path) -and $m.Score -lt 10) { continue }
        $sev = Get-Severity $m.Score
        if ($sev) {
            Add-Finding $sev '서비스' "의심스러운 서비스: $($svc.DisplayName)" ($svc.PathName + "`n이유: " + ($m.Reasons -join ', ')) $svc.Name 'DisableService' @{Name = $svc.Name; StartMode = $svc.StartMode }
        }
    }
}

function Scan-Steam([bool]$deep) {
    $steam = Get-SteamPath
    if (-not $steam) { Say '  · 스팀: 설치되어 있지 않아 건너뜀' DarkGray; return }
    Say '  · 스팀(원격 조종 통로, DLL 위장, 변조 파일, 창작마당 모드)'

    $flag = Join-Path $steam '.cef-enable-remote-debugging'
    if (Test-Path -LiteralPath $flag) {
        Add-Finding '높음' '스팀' '스팀 원격 조종 통로 활성화 파일' "$flag`n스팀을 켤 때마다 다른 프로그램이 스팀을 조종할 수 있는 포트가 열립니다." $flag 'Quarantine' $null
    }
    $cfg = Join-Path $steam 'steam.cfg'
    if ((Test-Path $cfg) -and (Select-String -Path $cfg -Pattern 'BootStrapperInhibit' -Quiet)) {
        Add-Finding '중간' '스팀' '스팀 자동 업데이트 차단 파일' "$cfg`n변조된 스팀 파일이 원래대로 복구되지 못하게 막습니다." $cfg 'Quarantine' $null
    }
    # 스팀 폴더 DLL 위장 (서명 없는 DLL)
    foreach ($dll in (Get-ChildItem $steam -File -Force -Filter *.dll)) {
        $sig = Get-Sig $dll.FullName
        if ($sig.Valid) { continue }
        $sev = '중간'; $why = '서명 없는 DLL이 스팀 폴더에 있음'
        if ($script:Rules.hijackDllNames -contains $dll.Name.ToLower()) { $sev = '높음'; $why = "윈도우 DLL 이름($($dll.Name))으로 위장해 스팀 실행 시 같이 로드됨" }
        Add-Finding $sev '스팀' "스팀 폴더의 의심 DLL: $($dll.Name)" "$($dll.FullName)`n$why (생성 $($dll.CreationTime))" $dll.FullName 'Quarantine' $null
    }
    # 스팀 UI 변조
    $ui = Join-Path $steam 'steamui'
    if (Test-Path $ui) {
        foreach ($js in (Get-ChildItem $ui -Recurse -File -Filter *.js)) {
            foreach ($p in $script:Rules.steamuiPatterns) {
                if (Select-String -LiteralPath $js.FullName -Pattern $p -Quiet) {
                    Add-Finding '높음' '스팀' "변조된 스팀 화면 파일: $($js.Name)" "$($js.FullName)`n격리하면 스팀이 다음 실행 때 원본을 다시 받습니다." $js.FullName 'Quarantine' $null
                    break
                }
            }
        }
    }
    # 실행 중인 원격 디버그 포트
    $dbg = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match '--remote-debugging-port=(\d+)' }
    foreach ($p in ($dbg | Group-Object Name)) {
        $p.Group[0].CommandLine -match '--remote-debugging-port=(\d+)' | Out-Null
        Add-Finding '중간' '원격 조종' "$($p.Name) 가 원격 조종 포트($($matches[1]))를 열고 실행 중" '위의 스팀/바로가기 항목을 치료한 뒤 프로그램을 다시 켜면 닫힙니다.' "port:$($p.Name)" 'None' $null
    }

    # 창작마당 모드 코드 검사
    foreach ($lib in (Get-SteamLibraries $steam)) {
        $ws = Join-Path $lib 'workshop\content'
        if (-not (Test-Path $ws)) { continue }
        foreach ($app in (Get-ChildItem $ws -Directory)) {
            foreach ($item in (Get-ChildItem $app.FullName -Directory)) {
                if (-not $deep -and $item.LastWriteTime -lt (Get-Date).AddDays(-$script:Rules.recentDaysFull)) { continue }
                $r = Measure-ModFolder $item.FullName
                $sev = $r.Severity
                if ($sev) {
                    $list = $r.Hits
                    Add-Finding $sev '창작마당 모드' "의심스러운 모드: 게임 $($app.Name) / 아이템 $($item.Name)" "$($item.FullName)`n발견: $list`n스팀에서 이 모드 구독을 꼭 취소하세요: https://steamcommunity.com/sharedfiles/filedetails/?id=$($item.Name)" $item.FullName 'Quarantine' $null
                }
            }
        }
    }
}

# ───────────────────────── 브라우저 (방문 기록 / 확장 프로그램) ─────────────────────────
# 방문 기록은 PC 안에서 악성 사이트 목록과 대조만 하고, 일치한 주소 말고는 어디에도 남기지 않음
function Get-BrowserProfiles {
    $la = $env:LOCALAPPDATA
    $roots = [ordered]@{
        '크롬' = "$la\Google\Chrome\User Data"; '엣지' = "$la\Microsoft\Edge\User Data"
        '웨일' = "$la\Naver\Naver Whale\User Data"; '브레이브' = "$la\BraveSoftware\Brave-Browser\User Data"
    }
    foreach ($b in $roots.Keys) {
        if (-not (Test-Path $roots[$b])) { continue }
        foreach ($d in (Get-ChildItem $roots[$b] -Directory | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })) {
            [pscustomobject]@{ Browser = $b; Kind = 'chromium'; Dir = $d.FullName; Name = "$b ($($d.Name))" }
        }
    }
    foreach ($d in (Get-ChildItem "$env:APPDATA\Mozilla\Firefox\Profiles" -Directory)) {
        [pscustomobject]@{ Browser = '파이어폭스'; Kind = 'firefox'; Dir = $d.FullName; Name = "파이어폭스 ($($d.Name))" }
    }
}

# 브라우저가 켜져 있어도 읽을 수 있게 공유 모드로 읽음
function Read-SharedText([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    try {
        $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite, Delete')
        try { $ms = New-Object IO.MemoryStream; $fs.CopyTo($ms); return [Text.Encoding]::GetEncoding(28591).GetString($ms.ToArray()) }
        finally { $fs.Dispose() }
    }
    catch { return '' }
}

function Get-ExtName([string]$extDir, $manifest) {
    $n = [string]$manifest.name
    if ($n -match '^__MSG_(.+)__$') {
        $key = $matches[1]
        foreach ($loc in @('ko', 'en', 'en_US', [string]$manifest.default_locale)) {
            $mf = Join-Path $extDir "_locales\$loc\messages.json"
            if ($loc -and (Test-Path $mf)) {
                try { $m = Get-Content $mf -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($pr in $m.PSObject.Properties) { if ($pr.Name -ieq $key) { return $pr.Value.message } } } catch {}
            }
        }
    }
    return $n
}

function Scan-Browser {
    $profiles = @(Get-BrowserProfiles)
    if (-not $profiles.Count) { Say '  · 브라우저: 검사할 브라우저 없음' DarkGray; return }
    Say ("  · 브라우저 방문 기록 / 확장 프로그램 ({0})" -f (($profiles.Browser | Select-Object -Unique) -join ', '))

    # 1) 방문 기록 → 악성 사이트 대조
    $rx = [regex]'https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})'
    foreach ($pf in $profiles) {
        $file = if ($pf.Kind -eq 'chromium') { Join-Path $pf.Dir 'History' } else { Join-Path $pf.Dir 'places.sqlite' }
        $txt = (Read-SharedText $file) + (Read-SharedText ($file + $(if ($pf.Kind -eq 'chromium') { '-journal' } else { '-wal' })))
        if (-not $txt) { continue }
        $hosts = @{}
        foreach ($m in $rx.Matches($txt)) { $hosts[$m.Groups[1].Value.ToLower()] = 1 }
        $txt = $null
        foreach ($h in $hosts.Keys) {
            $bad = Get-BadDomainName $h
            if ($bad) {
                Add-Finding '중간' '브라우저' "방문 기록에 악성 사이트: $h" "$($pf.Name)`n분류: $bad`n이 사이트에서 받은 파일이 있다면 지우고, 그 사이트에 입력한 비밀번호는 바꾸세요." "history:$h" 'None' $null
            }
        }
    }

    # 2) 확장 프로그램
    $risky = 'cookies', 'webRequest', 'webRequestBlocking', 'debugger', 'nativeMessaging', 'proxy', 'management', 'declarativeNetRequest', 'scripting', 'clipboardRead', 'history', 'downloads'
    foreach ($pf in ($profiles | Where-Object { $_.Kind -eq 'chromium' })) {
        $settings = $null
        foreach ($pfile in 'Secure Preferences', 'Preferences') {
            try { $j = (Read-SharedText (Join-Path $pf.Dir $pfile)); if ($j) { $s = ([Text.Encoding]::UTF8.GetString([Text.Encoding]::GetEncoding(28591).GetBytes($j)) | ConvertFrom-Json).extensions.settings; if ($s) { $settings = $s; break } } } catch {}
        }
        $extRoot = Join-Path $pf.Dir 'Extensions'
        $ids = @()
        if (Test-Path $extRoot) { $ids += (Get-ChildItem $extRoot -Directory).Name }
        if ($settings) { foreach ($pr in $settings.PSObject.Properties) { if ($pr.Value.path -and [IO.Path]::IsPathRooted([string]$pr.Value.path)) { $ids += $pr.Name } } }
        foreach ($id in ($ids | Select-Object -Unique)) {
            if ($id -eq 'Temp') { continue }
            $st = $null; if ($settings) { $st = $settings.$id }
            # 확장 폴더 찾기 (스토어 설치 = Extensions\id\버전, 직접 설치 = 설정의 path)
            $dir = $null
            if ($st -and $st.path -and [IO.Path]::IsPathRooted([string]$st.path)) { $dir = [string]$st.path }
            elseif (Test-Path (Join-Path $extRoot $id)) { $dir = (Get-ChildItem (Join-Path $extRoot $id) -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName }
            if (-not $dir -or -not (Test-Path (Join-Path $dir 'manifest.json'))) { continue }
            try { $mf = Get-Content (Join-Path $dir 'manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json } catch { continue }
            if ($st -and $st.location -eq 5) { continue }   # 브라우저 내장 구성요소
            $name = Get-ExtName $dir $mf
            if ($script:Rules.badExtensionIds.$id) {
                Add-Finding '높음' '브라우저' "악성 확장 프로그램: $name" "$($pf.Name) / ID $id`n분류: $($script:Rules.badExtensionIds.$id)" $dir 'Quarantine' $null
                continue
            }
            $perms = @($mf.permissions) + @($mf.host_permissions) + @($mf.optional_permissions) | Where-Object { $_ -is [string] }
            $allSites = @($perms | Where-Object { $_ -in '<all_urls>', '*://*/*', 'http://*/*', 'https://*/*' }).Count -gt 0
            if (-not $allSites -and $mf.content_scripts) { $allSites = @($mf.content_scripts.matches | Where-Object { $_ -in '<all_urls>', '*://*/*', 'http://*/*', 'https://*/*' }).Count -gt 0 }
            $bad = @($perms | Where-Object { $risky -contains $_ })
            $fromStore = $true
            if ($st) { $fromStore = [bool]$st.from_webstore -or ([string]$mf.update_url -match 'clients2\.google\.com|edge\.microsoft\.com|store\.whale\.naver\.com') }
            elseif ($mf.update_url -notmatch 'clients2\.google\.com|edge\.microsoft\.com|store\.whale\.naver\.com') { $fromStore = $false }
            $score = 0; $why = @()
            if (-not $fromStore) { $score += 3; $why += '스토어가 아닌 곳에서 몰래 설치됨' }
            if ($allSites) { $score += 2; $why += '모든 사이트의 내용을 읽고 바꿀 수 있음' }
            if ($bad.Count) { $score += [Math]::Min(3, $bad.Count); $why += "위험 권한: $($bad -join ', ')" }
            if ($mf.background -and -not $fromStore) { $score += 1 }
            $detail = "$($pf.Name) / ID $id`n$($why -join ' / ')`n폴더: $dir"
            if ($score -ge 7 -and -not $fromStore) { Add-Finding '높음' '브라우저' "의심스러운 확장 프로그램: $name" $detail $dir 'Quarantine' $null }
            elseif ($score -ge 5 -and -not $fromStore) { Add-Finding '중간' '브라우저' "확인 필요한 확장 프로그램: $name" ($detail + "`n직접 설치한 게 아니라면 브라우저 확장 프로그램 메뉴에서 삭제하세요.") $dir 'Quarantine' $null }
            elseif ($score -ge 5) { Add-Finding '낮음' '브라우저' "권한이 많은 확장 프로그램: $name" ($detail + "`n스토어에서 받은 것이지만 권한이 많습니다. 쓰지 않으면 삭제하세요.") "ext:$id" 'None' $null }   # 여러 프로필에 같은 확장이 있으면 한 번만
        }
    }

    # 3) 정책으로 강제 설치된 확장 (악성코드가 지우지 못하게 쓰는 수법)
    $pol = @{ '크롬' = 'Google\Chrome'; '엣지' = 'Microsoft\Edge'; '웨일' = 'Naver\Whale'; '브레이브' = 'BraveSoftware\Brave' }
    foreach ($b in $pol.Keys) {
        foreach ($hive in 'HKLM', 'HKCU') {
            $k = "${hive}:\Software\Policies\$($pol[$b])\ExtensionInstallForcelist"
            if (-not (Test-Path $k)) { continue }
            $props = (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }
            foreach ($pr in $props) {
                $v = [string]$pr.Value
                $store = $v -match ';https://(clients2\.google\.com|edge\.microsoft\.com|store\.whale\.naver\.com)/' -or $v -notmatch ';'
                if ($store) { Add-Finding '낮음' '브라우저' "정책으로 강제 설치된 확장 ($b): $(($v -split ';')[0])" "$k`n회사에서 설정한 게 아니라면 확인이 필요합니다." "$k\$($pr.Name)" 'None' $null }
                else { Add-Finding '높음' '브라우저' "외부 주소에서 강제 설치되는 확장 ($b)" "$k`n값: $v`n악성코드가 사용자가 지우지 못하게 확장을 심는 수법입니다." "$k\$($pr.Name)" 'RemoveRun' @{ Key = $k; Name = $pr.Name; Value = $v } }
            }
        }
    }
}
function Scan-Network {
    Say '  · 프록시 / hosts 파일'
    $is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $v = Get-ItemProperty $is
    if ($v.ProxyEnable -eq 1 -or $v.AutoConfigURL) {
        $d = "프록시: $($v.ProxyServer)  자동구성: $($v.AutoConfigURL)"
        Add-Finding '중간' '네트워크' '인터넷 프록시가 설정되어 있음' "$d`n직접 설정한 게 아니라면 인터넷 내용을 엿보는 악성 설정일 수 있습니다." 'proxy' 'ResetProxy' @{ProxyEnable = $v.ProxyEnable; ProxyServer = $v.ProxyServer; AutoConfigURL = $v.AutoConfigURL }
    }
    $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
    $bad = @()
    foreach ($line in (Get-Content $hosts)) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        foreach ($d in $script:Rules.protectedDomains) { if ($t -match ('\s(\S+\.)?' + [regex]::Escape($d) + '(\s|$)')) { $bad += $t; break } }
    }
    if ($bad.Count) {
        Add-Finding '높음' '네트워크' 'hosts 파일이 주요 사이트 주소를 바꿔치기함' ($bad -join "`n") $hosts 'CleanHosts' @{Lines = $bad }
    }
}

function Scan-Files([bool]$deep) {
    $days = $script:Rules.recentDays; $depth = 3
    if ($deep) { $days = $script:Rules.recentDaysFull; $depth = 6 }
    Say "  · 최근 ${days}일 사이 사용자 폴더에 생긴 실행파일"
    $since = (Get-Date).AddDays(-$days)
    $roots = $env:LOCALAPPDATA, $env:APPDATA, $env:TEMP, $env:ProgramData, $env:PUBLIC, "$env:USERPROFILE\Downloads"
    foreach ($r in $roots) {
        $files = Get-ChildItem $r -Recurse -Depth $depth -File -Force | Where-Object { $_.Extension -match '^\.(exe|dll|scr|com|cpl)$' }
        foreach ($f in $files) {
            if ((Test-Excluded $f.FullName) -or (Test-Trusted $f.FullName)) { continue }
            if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            $isSysName = $script:Rules.systemNames -contains $f.Name
            $recent = $f.CreationTime -ge $since
            if (-not $isSysName -and -not $recent) { continue }
            $hash = $null
            if ($recent -or $isSysName) { $hash = Get-Sha256 $f.FullName }
            $bad = Get-BadHashName $hash
            if ($bad) {
                Add-Finding '높음' '알려진 악성코드' "알려진 악성 파일: $($f.Name)" "$($f.FullName)`n$bad" $f.FullName 'Quarantine' @{Hash = $hash }
                continue
            }
            $sig = Get-Sig $f.FullName
            if ($sig.Valid) { continue }
            if ($isSysName) {
                Add-Finding '높음' '위장 파일' "윈도우 시스템 파일 이름 위장: $($f.Name)" "$($f.FullName)`n진짜 $($f.Name)은 Windows 폴더에만 있어야 합니다. 서명도 없습니다." $f.FullName 'Quarantine' @{Hash = $hash }
            }
            elseif ($f.Extension -ne '.dll') {
                Add-Finding '낮음' '최근 파일' "서명 없는 새 실행파일: $($f.Name)" "$($f.FullName) (생성 $($f.CreationTime))`n직접 받은 프로그램이 아니라면 확인이 필요합니다." $f.FullName 'Quarantine' @{Hash = $hash }
            }
        }
    }
}

function Scan-DefenderHealth {
    Say '  · Windows Defender 상태 / 예외 설정'
    $st = Get-MpComputerStatus
    if (-not $st) {
        Add-Finding '중간' 'Defender' 'Windows Defender 상태를 읽을 수 없음' '다른 백신이 설치되어 있거나 Defender가 꺼져 있습니다.' 'defender' 'None' $null
        return
    }
    if (-not $st.RealTimeProtectionEnabled) {
        Add-Finding '높음' 'Defender' '실시간 보호가 꺼져 있음' '악성코드가 백신을 끄는 경우가 많습니다. 치료하면 다시 켭니다. (다른 백신을 쓰는 중이면 정상일 수 있음)' 'rtp' 'EnableRTP' $null
    }
    $pref = Get-MpPreference
    $exList = @()
    foreach ($x in $pref.ExclusionPath) { if ($x -and $x -notmatch '^N/A') { $exList += [pscustomobject]@{Type = 'Path'; Value = $x } } }
    foreach ($x in $pref.ExclusionProcess) { if ($x -and $x -notmatch '^N/A') { $exList += [pscustomobject]@{Type = 'Process'; Value = $x } } }
    foreach ($x in $pref.ExclusionExtension) { if ($x -and $x -notmatch '^N/A') { $exList += [pscustomobject]@{Type = 'Extension'; Value = $x } } }
    foreach ($e in $exList) {
        $sev = '중간'
        if ((Test-UserWritable $e.Value) -or $e.Value -match '^[A-Za-z]:\\?$' -or $e.Type -eq 'Extension') { $sev = '높음' }
        Add-Finding $sev 'Defender' "Defender 검사 예외: $($e.Value)" "종류: $($e.Type)`n악성코드는 자기 자신을 예외로 등록해 숨습니다. 직접 등록한 게 아니면 제거하세요." "excl:$($e.Type):$($e.Value)" 'RemoveExclusion' @{Type = $e.Type; Value = $e.Value }
    }
    if (($pref.ExclusionPath -join '') -match 'N/A') {
        Say '    (관리자 권한이 아니라 예외 목록을 확인하지 못했습니다)' DarkYellow
    }
}

function Invoke-Defender([bool]$deep) {
    Say '  · Windows Defender 엔진 최신 업데이트'
    Update-MpSignature | Out-Null
    $st = Get-MpComputerStatus
    if ($st) { Say ("    엔진 정의 버전 {0} ({1:yyyy-MM-dd HH:mm})" -f $st.AntivirusSignatureVersion, $st.AntivirusSignatureLastUpdated) DarkGray }
    $type = 'QuickScan'
    if ($deep) { $type = 'FullScan'; Say '  · Defender 전체 검사 중... (30분~수 시간 걸릴 수 있습니다)' Yellow }
    else { Say '  · Defender 빠른 검사 중... (수 분)' }
    $start = Get-Date
    Start-MpScan -ScanType $type
    foreach ($t in (Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $start.AddDays(-1) })) {
        $name = (Get-MpThreat | Where-Object ThreatID -eq $t.ThreatID).ThreatName
        $res = ($t.Resources -join "`n")
        $done = '처리 완료(Defender가 격리함)'
        if (-not $t.ActionSuccess) { $done = '처리 실패 - Windows 보안에서 직접 확인 필요' }
        Add-Finding '높음' 'Defender 탐지' "Defender 탐지: $name" "$res`n$done" "mp:$($t.ThreatID):$res" 'None' $null
        if ($t.ActionSuccess) { $script:Findings[$script:Findings.Count - 1].Status = 'Defender가 치료함' }
    }
}

# ───────────────────────── 메모리 / 파일 없는 악성코드 ─────────────────────────
# WMI 이벤트 구독: 파일 없이 PC 를 켤 때마다 명령을 실행하는 대표적인 숨는 수법
function Scan-WmiPersistence {
    Say '  · 숨은 자동 실행 (WMI 이벤트 구독)'
    $ns = 'root\subscription'
    foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        foreach ($c in @(Get-CimInstance -Namespace $ns -ClassName $cls)) {
            $cmd = if ($cls -eq 'CommandLineEventConsumer') { "$($c.ExecutablePath) $($c.CommandLineTemplate)".Trim() } else { "[$($c.ScriptingEngine)] " + ([string]$c.ScriptText + [string]$c.ScriptFileName).Substring(0, [Math]::Min(300, ([string]$c.ScriptText + [string]$c.ScriptFileName).Length)) }
            Add-Finding '높음' '숨은 자동 실행' "WMI 로 숨겨 둔 자동 실행: $($c.Name)" "종류: $cls`n실행 내용: $cmd`n파일 없이 숨어 PC 를 켤 때마다 실행되는 악성코드 수법입니다." "wmi:$cls`:$($c.Name)" 'RemoveWmi' @{ Class = $cls; Name = $c.Name; Command = $cmd }
        }
    }
}

# 다운로드 + 실행 을 한 줄로 하는 스크립트 (파일 없는 악성코드의 전형)
function Test-MaliciousCommandLine([string]$cl) {
    if (-not $cl) { return $null }
    $txt = $cl
    if ($cl -match '-[Ee][Nn][Cc]\w*\s+([A-Za-z0-9+/=]{20,})') { try { $txt += ' ' + [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($matches[1])) } catch {} }
    $dl = $txt -match '(?i)DownloadString|DownloadData|DownloadFile|Net\.WebClient|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Start-BitsTransfer|bitsadmin|certutil.*-urlcache|https?://'
    $ex = $txt -match '(?i)\bIEX\b|Invoke-Expression|Reflection\.Assembly\]::Load|\.Invoke\(|FromBase64String|-[Ee][Nn][Cc]|mshta|regsvr32.*/i:http|rundll32.*javascript'
    if ($dl -and $ex) { return '인터넷에서 코드를 받아 바로 실행' }
    if ($txt -match '(?i)AmsiUtils|amsiInitFailed|Set-MpPreference\s+-Disable|Add-MpPreference\s+-Exclusion') { return '백신(Defender/AMSI) 무력화 시도' }
    return $null
}

function Scan-Processes {
    Say '  · 실행 중인 프로그램 (메모리)'
    $me = $PID
    foreach ($pr in @(Get-CimInstance Win32_Process)) {
        if ($pr.ProcessId -eq $me -or $pr.ParentProcessId -eq $me) { continue }
        $cl = [string]$pr.CommandLine
        if ($cl -match 'ZeroGuard\.ps1') { continue }
        $name = $pr.Name
        # 1) 스크립트 엔진이 다운로드+실행 명령으로 돌고 있음
        if ($name -match '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$') {
            $why = Test-MaliciousCommandLine $cl
            if ($why) {
                $short = $cl.Substring(0, [Math]::Min(300, $cl.Length))
                Add-Finding '높음' '실행 중' "위험한 명령 실행 중: $name (PID $($pr.ProcessId))" "$why`n명령: $short" "proc:$($pr.ProcessId)" 'StopProcess' @{ Pid = $pr.ProcessId; Name = $name; Cmd = $short }
            }
            continue
        }
        $exe = [string]$pr.ExecutablePath
        if (-not $exe) { continue }
        # 2) 실행 파일이 지워진 채로 메모리에서만 돌고 있음
        if (-not (Test-Path -LiteralPath $exe)) {
            Add-Finding '중간' '실행 중' "파일이 지워진 채 실행 중: $name (PID $($pr.ProcessId))" "$exe`n흔적을 지우고 메모리에서만 도는 악성코드일 수 있습니다." "proc:$($pr.ProcessId)" 'StopProcess' @{ Pid = $pr.ProcessId; Name = $name; Cmd = $exe }
            continue
        }
        # 3) 사용자 폴더(AppData/Temp/다운로드)에서 서명 없이 실행 중 -> 다중 엔진 판정 대상
        if ((Test-UserWritable $exe) -and -not (Test-Trusted $exe)) {
            $sig = Get-Sig $exe
            if (-not $sig.Valid -and $exe -match '(?i)\\(AppData|Temp|Downloads|ProgramData|Public)\\') {
                Add-Finding '낮음' '실행 중' "서명 없는 프로그램 실행 중: $name" "$exe`n사용자 폴더에서 실행 중인 서명 없는 프로그램입니다." $exe 'Quarantine' $null
            }
        }
    }
}
# ───────────────────────── 다중 엔진 판정 (VirusTotal 방식) ─────────────────────────
# 의심 파일 하나를 여러 엔진이 각자 판정하고, 악성이라고 한 엔진 수로 등급을 정함
# 파일은 어디에도 올리지 않음: Defender 는 PC 안에서 검사, 나머지는 해시값만 조회
function Test-EngineDefender([string]$path) {
    $exe = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (-not (Test-Path $exe)) { return $null }
    $out = & $exe -Scan -ScanType 3 -File $path -DisableRemediation 2>&1 | Out-String
    if ($LASTEXITCODE -eq 2) {
        $name = ''; if ($out -match 'Threat\s*:\s*(\S+)') { $name = $matches[1] }
        return [pscustomobject]@{ Bad = $true; Note = $(if ($name) { $name } else { '악성' }) }
    }
    if ($LASTEXITCODE -eq 0) { return [pscustomobject]@{ Bad = $false; Note = '깨끗' } }
    return $null
}

function Test-EngineMalwareBazaar([string]$sha256) {
    if (-not $script:Config.MalwareBazaarAuthKey) { return $null }
    try {
        $r = Invoke-RestMethod -Method Post -Uri 'https://mb-api.abuse.ch/api/v1/' -Headers @{ 'Auth-Key' = $script:Config.MalwareBazaarAuthKey } -Body @{ query = 'get_info'; hash = $sha256 } -TimeoutSec 15
        if ($r.query_status -eq 'ok') { return [pscustomobject]@{ Bad = $true; Note = [string]$r.data[0].signature } }
        return [pscustomobject]@{ Bad = $false; Note = '없음' }
    }
    catch { return $null }
}

# Team Cymru 악성 해시 등록부: DNS 로 SHA1 조회, 응답 = "마지막 확인 시각 탐지율(%)"
function Test-EngineCymru([string]$sha1) {
    try {
        $r = Resolve-DnsName -Name "$($sha1.ToLower()).hash.cymru.com" -Type TXT -DnsOnly -QuickTimeout -ErrorAction Stop
        $txt = ($r | Where-Object { $_.Strings } | Select-Object -First 1).Strings -join ' '
        if ($txt -match '^\d+\s+(\d+|NO_DATA)') {
            $pct = $matches[1]
            if ($pct -eq 'NO_DATA') { return [pscustomobject]@{ Bad = $true; Note = '악성 등록됨' } }
            return [pscustomobject]@{ Bad = ([int]$pct -ge 10); Note = "백신 $pct% 탐지" }
        }
        return [pscustomobject]@{ Bad = $false; Note = '없음' }
    }
    catch {
        if ($_.Exception.Message -match 'not exist|DNS name does not exist|9003') { return [pscustomobject]@{ Bad = $false; Note = '없음' } }
        return $null
    }
}

# CIRCL hashlookup: 알려진 정상 파일 DB (NSRL 등). 정상으로 확인되면 오탐 줄이는 데 씀
function Test-EngineCircl([string]$sha256) {
    try {
        $r = Invoke-RestMethod -Uri "https://hashlookup.circl.lu/lookup/sha256/$sha256" -TimeoutSec 15 -UserAgent "ZeroGuard/$ZG_Version"
        if ($r.KnownMalicious) { return [pscustomobject]@{ Bad = $true; Good = $false; Note = "악성 목록: $($r.KnownMalicious)" } }
        return [pscustomobject]@{ Bad = $false; Good = $true; Note = '정상 파일로 등록됨' }
    }
    catch {
        $code = 0; if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        if ($code -eq 404) { return [pscustomobject]@{ Bad = $false; Good = $false; Note = '없음' } }
        return $null
    }
}

function Invoke-MultiEngine {
    $cands = @($script:Findings | Where-Object { $_.Fix -eq 'Quarantine' -and $_.Target -and (Test-Path -LiteralPath $_.Target -PathType Leaf) } | Select-Object -First ([int]$script:Config.MultiEngineMax))
    if (-not $cands.Count) { return }
    Say ("  · 다중 엔진 판정 (의심 파일 {0}개 × 엔진 6개, 파일은 올리지 않음)" -f $cands.Count)
    foreach ($f in $cands) {
        $path = $f.Target
        $sha256 = if ($f.Data -and $f.Data.Hash) { $f.Data.Hash } else { Get-Sha256 $path }
        if (-not $sha256) { continue }
        $sha1 = (Get-FileHash -LiteralPath $path -Algorithm SHA1).Hash
        $res = [ordered]@{}
        $res['Defender'] = Test-EngineDefender $path
        $res['MalwareBazaar'] = Test-EngineMalwareBazaar $sha256
        $tf = Get-BadHashName $sha256
        $res['ThreatFox'] = [pscustomobject]@{ Bad = [bool]$tf; Note = $(if ($tf) { $tf } else { '없음' }) }
        $res['Team Cymru'] = if ($sha1) { Test-EngineCymru $sha1 } else { $null }
        $circl = Test-EngineCircl $sha256
        $res['CIRCL'] = $circl
        $heur = $f.Severity -in '높음', '중간'
        $res['수법 검사'] = [pscustomobject]@{ Bad = $heur; Note = $(if ($heur) { $f.Title } else { '약한 의심' }) }

        $used = @($res.Values | Where-Object { $_ }).Count
        $bad = @($res.Values | Where-Object { $_ -and $_.Bad }).Count
        $line = ($res.Keys | ForEach-Object { $v = $res[$_]; if (-not $v) { "${_}: 사용 안 함 –" } elseif ($v.Bad) { "${_}: $($v.Note) ✘" } else { "${_}: $($v.Note) ✔" } }) -join '  |  '
        $f.Detail += "`n[다중 엔진] ${used}개 중 ${bad}개 악성 판정`n   $line"
        $f.Data = @{ Hash = $sha256 }
        $old = $f.Severity
        if ($bad -ge 2) { $f.Severity = '높음' }
        elseif ($bad -eq 1 -and -not $heur) { $f.Severity = '중간' }
        elseif ($bad -eq 1 -and $heur -and $circl -and $circl.Good) { $f.Severity = '낮음' }   # 수법 검사만 의심했는데 알려진 정상 파일
        elseif ($bad -eq 0 -and $circl -and $circl.Good) { $f.Detail += "`n   → 알려진 정상 파일입니다." }
        if ($f.Severity -ne $old) { Say ("    {0}: {1} → {2} (엔진 {3}/{4})" -f (Split-Path $path -Leaf), $old, $f.Severity, $bad, $used) $(if ($f.Severity -eq '높음') { 'Red' } else { 'Yellow' }) }
    }
}
# ───────────────────────── 격리 / 치료 / 복구 ─────────────────────────
function New-QEntry($type, $original, $restore) {
    $id = '{0:yyyyMMdd_HHmmss}_{1}' -f (Get-Date), ([guid]::NewGuid().ToString().Substring(0, 6))
    $dir = Join-Path $QuarantineDir $id
    New-Item -ItemType Directory $dir | Out-Null
    $meta = [ordered]@{ Id = $id; Type = $type; Original = $original; Target = $script:CurrentTarget; Date = (Get-Date).ToString('s'); Restore = $restore }
    $meta | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $dir 'meta.json') -Encoding UTF8
    return $dir
}

function Stop-ProcessesUsing([string]$path) {
    Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($path, 'OrdinalIgnoreCase') } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
}

# 파일을 붙잡고 있는 프로세스 (실행 파일이거나 DLL 로 불러온 경우)
function Get-LockingProcesses([string]$path) {
    foreach ($pr in (Get-Process)) {
        try { if (@($pr.Modules | Where-Object { $_.FileName -eq $path }).Count) { $pr } } catch {}
    }
}

# 재부팅할 때 지우도록 예약 (Windows 기본 기능)
function Register-DeleteOnReboot([string]$path) {
    if (-not ('ZG.NativeFile' -as [type])) {
        Add-Type -Namespace ZG -Name NativeFile -MemberDefinition '[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool MoveFileEx(string a, string b, int f);'
    }
    return [ZG.NativeFile]::MoveFileEx($path, $null, 4)   # MOVEFILE_DELAY_UNTIL_REBOOT
}

$script:NeedReboot = $false
$CriticalProcs = 'System', 'Idle', 'smss', 'csrss', 'wininit', 'winlogon', 'services', 'lsass', 'svchost', 'dwm', 'fontdrvhost', 'MsMpEng', 'Registry'

function Move-ToQuarantine([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return $true }
    Stop-ProcessesUsing $path
    $steam = Get-SteamPath
    if ($steam -and $path.StartsWith($steam, 'OrdinalIgnoreCase')) {
        Get-Process steam, steamwebhelper | Stop-Process -Force
        Start-Sleep -Milliseconds 800
    }
    $hash = $null
    if (Test-Path -LiteralPath $path -PathType Leaf) { $hash = Get-Sha256 $path }
    $dir = New-QEntry 'file' $path @{ Hash = $hash }
    $dest = Join-Path $dir 'payload'
    # 이 파일을 불러와 쓰는 프로그램 (DLL 주입 등) -> 그 프로그램만 끔 (Windows 핵심 프로그램은 제외)
    $lockers = @()
    if (Test-Path -LiteralPath $path -PathType Leaf) { $lockers = @(Get-LockingProcesses $path | Where-Object { $CriticalProcs -notcontains $_.ProcessName }) }
    $restartExplorer = $false
    foreach ($pr in $lockers) {
        if ($pr.ProcessName -eq 'explorer') { $restartExplorer = $true }
        Write-Log "악성 파일을 쓰던 프로그램 종료: $($pr.ProcessName) (PID $($pr.Id))"
        Stop-Process -Id $pr.Id -Force
    }
    if ($lockers.Count) { Start-Sleep -Milliseconds 1200 }
    $moved = $false
    try { Move-Item -LiteralPath $path -Destination $dest -Force -ErrorAction Stop; $moved = $true } catch {}
    if ($restartExplorer -and -not (Get-Process explorer)) {
        Start-Process explorer.exe   # 바탕화면/작업 표시줄 바로 되살림
        Write-Log '탐색기(explorer) 다시 켬'
    }
    if (-not $moved) {
        try { Copy-Item -LiteralPath $path -Destination $dest -Recurse -Force -ErrorAction Stop } catch { Remove-Item $dir -Recurse -Force; return $false }
        try { Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop }
        catch {
            # 그래도 안 지워지면 재부팅할 때 지우도록 예약
            if ((Test-Path -LiteralPath $path -PathType Leaf) -and (Register-DeleteOnReboot $path)) {
                $script:NeedReboot = $true
                Write-Log "재부팅 시 삭제 예약: $path"
            }
            else { Remove-Item $dir -Recurse -Force; return $false }
        }
    }
    # 실행 못 하게 확장자 변경
    Get-ChildItem $dest -Recurse -File -Force | Where-Object { $_.Extension -match '\.(exe|dll|scr|bat|cmd|ps1|vbs|js|com)$' } |
    ForEach-Object { Rename-Item -LiteralPath $_.FullName -NewName ($_.Name + '.quar') }
    if (Test-Path -LiteralPath $dest -PathType Leaf) { if ($dest -notmatch '\.quar$') { Rename-Item $dest 'payload.quar' } }
    Write-Log "격리: $path"
    return $true
}

function Invoke-Fix($f) {
    $d = $f.Data
    $script:CurrentTarget = $f.Target
    switch ($f.Fix) {
        'Quarantine' { return (Move-ToQuarantine $f.Target) }
        'StopProcess' {
            $pr = Get-CimInstance Win32_Process -Filter "ProcessId=$($d.Pid)"
            if (-not $pr) { return $true }
            New-QEntry 'process' "$($d.Name) (PID $($d.Pid))" @{ Cmd = $d.Cmd } | Out-Null
            Stop-Process -Id $d.Pid -Force
            Write-Log "위험한 프로세스 종료: $($d.Name) PID $($d.Pid) / $($d.Cmd)"
            return (-not (Get-Process -Id $d.Pid))
        }
        'RemoveWmi' {
            $ns = 'root\subscription'
            $c = Get-CimInstance -Namespace $ns -ClassName $d.Class -Filter "Name='$($d.Name -replace "'", "''")'"
            if (-not $c) { return $true }
            New-QEntry 'wmi' "WMI $($d.Class): $($d.Name)" @{ Class = $d.Class; Name = $d.Name; Command = $d.Command } | Out-Null
            foreach ($b in @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding | Where-Object { [string]$_.Consumer -match [regex]::Escape($d.Name) })) {
                $fname = ([string]$b.Filter -replace '.*Name\s*=\s*"([^"]+)".*', '$1')
                Remove-CimInstance -InputObject $b
                Get-CimInstance -Namespace $ns -ClassName __EventFilter | Where-Object { $_.Name -eq $fname } | Remove-CimInstance
            }
            Remove-CimInstance -InputObject $c
            Write-Log "WMI 숨은 자동 실행 제거: $($d.Class) $($d.Name) / $($d.Command)"
            return (-not (Get-CimInstance -Namespace $ns -ClassName $d.Class -Filter "Name='$($d.Name -replace "'", "''")'"))
        }        'EnableRTP' {
            Set-MpPreference -DisableRealtimeMonitoring $false
            Write-Log 'Defender 실시간 보호 켬'
            return [bool](Get-MpComputerStatus).RealTimeProtectionEnabled
        }
        'RemoveRegKey' {
            $dir = New-QEntry 'regkey' $d.Key @{ Key = $d.Key }
            $regPath = $d.Key -replace '^HKCU:\\', 'HKCU\' -replace '^HKLM:\\', 'HKLM\'
            reg export $regPath (Join-Path $dir 'backup.reg') /y | Out-Null
            Remove-Item -Path $d.Key -Recurse -Force
            Write-Log "레지스트리 키 제거: $($d.Key)"
            return (-not (Test-Path $d.Key))
        }
        'RemoveRun' {
            New-QEntry 'run' "$($d.Key)\$($d.Name)" @{ Key = $d.Key; Name = $d.Name; Value = $d.Value } | Out-Null
            Remove-ItemProperty -Path $d.Key -Name $d.Name
            if ($d.File -and (Test-Path -LiteralPath $d.File) -and (Test-UserWritable $d.File)) { Move-ToQuarantine $d.File | Out-Null }
            Write-Log "시작항목 제거: $($d.Key)\$($d.Name)"
            return $true
        }
        'SetRun' {
            New-QEntry 'run' "$($d.Key)\$($d.Name)" @{ Key = $d.Key; Name = $d.Name; Value = $d.Value } | Out-Null
            Set-ItemProperty -Path $d.Key -Name $d.Name -Value $d.NewValue
            Write-Log "시작항목 옵션 제거: $($d.Name) -> $($d.NewValue)"
            return $true
        }
        'FixShortcut' {
            New-QEntry 'shortcut' $d.Lnk @{ Lnk = $d.Lnk; Args = $d.Args } | Out-Null
            $sh = New-Object -ComObject WScript.Shell
            $l = $sh.CreateShortcut($d.Lnk); $l.Arguments = $d.NewArgs; $l.Save()
            Write-Log "바로가기 옵션 제거: $($d.Lnk)"
            return $true
        }
        'DisableTask' {
            New-QEntry 'task' ($d.TaskPath + $d.TaskName) @{ TaskPath = $d.TaskPath; TaskName = $d.TaskName } | Out-Null
            Disable-ScheduledTask -TaskPath $d.TaskPath -TaskName $d.TaskName | Out-Null
            Write-Log "예약작업 비활성화: $($d.TaskName)"
            return $true
        }
        'DisableService' {
            New-QEntry 'service' $d.Name @{ Name = $d.Name; StartMode = $d.StartMode } | Out-Null
            Stop-Service -Name $d.Name -Force
            Set-Service -Name $d.Name -StartupType Disabled
            Write-Log "서비스 비활성화: $($d.Name)"
            return $true
        }
        'ResetProxy' {
            New-QEntry 'proxy' 'Internet Settings' $d | Out-Null
            $is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
            Set-ItemProperty $is -Name ProxyEnable -Value 0
            Remove-ItemProperty $is -Name AutoConfigURL
            Write-Log '프록시 초기화'
            return $true
        }
        'CleanHosts' {
            $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
            $dir = New-QEntry 'hosts' $hosts @{}
            Copy-Item $hosts (Join-Path $dir 'hosts.bak')
            $new = foreach ($line in (Get-Content $hosts)) { if ($d.Lines -contains $line.Trim()) { '# [ZeroGuard 차단] ' + $line } else { $line } }
            Set-Content $hosts $new -Encoding ASCII
            ipconfig /flushdns | Out-Null
            Write-Log 'hosts 정리'
            return $true
        }
        'RemoveExclusion' {
            New-QEntry 'exclusion' $d.Value @{ Type = $d.Type; Value = $d.Value } | Out-Null
            switch ($d.Type) {
                'Path' { Remove-MpPreference -ExclusionPath $d.Value }
                'Process' { Remove-MpPreference -ExclusionProcess $d.Value }
                'Extension' { Remove-MpPreference -ExclusionExtension $d.Value }
            }
            Write-Log "Defender 예외 제거: $($d.Value)"
            return $true
        }
        default { return $false }
    }
}

function Restore-Entry($dir) {
    $m = Get-Content (Join-Path $dir 'meta.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $r = $m.Restore
    switch ($m.Type) {
        'file' {
            $src = Join-Path $dir 'payload'
            if (-not (Test-Path $src)) { $src = Join-Path $dir 'payload.quar' }
            if (Test-Path -LiteralPath $m.Original) { Say "  이미 같은 위치에 파일이 있어 복구하지 않았습니다: $($m.Original)" Yellow; return }
            Get-ChildItem $src -Recurse -File -Force -Filter *.quar | ForEach-Object { Rename-Item -LiteralPath $_.FullName -NewName ($_.Name -replace '\.quar$', '') }
            $src2 = $src -replace '\.quar$', ''
            if (Test-Path $src2) { $src = $src2 }
            $parent = Split-Path $m.Original -Parent
            if (-not (Test-Path $parent)) { New-Item -ItemType Directory $parent -Force | Out-Null }
            Move-Item -LiteralPath $src -Destination $m.Original -Force
        }
        'run' {
            if (-not (Test-Path $r.Key)) { New-Item $r.Key -Force | Out-Null }
            Set-ItemProperty -Path $r.Key -Name $r.Name -Value $r.Value
        }
        'shortcut' { $sh = New-Object -ComObject WScript.Shell; $l = $sh.CreateShortcut($r.Lnk); $l.Arguments = $r.Args; $l.Save() }
        'task' { Enable-ScheduledTask -TaskPath $r.TaskPath -TaskName $r.TaskName | Out-Null }
        'service' {
            $mode = 'Manual'
            if ($r.StartMode -eq 'Auto') { $mode = 'Automatic' } elseif ($r.StartMode -eq 'Disabled') { $mode = 'Disabled' }
            Set-Service -Name $r.Name -StartupType $mode
        }
        'proxy' {
            $is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
            Set-ItemProperty $is -Name ProxyEnable -Value ([int]$r.ProxyEnable)
            if ($r.ProxyServer) { Set-ItemProperty $is -Name ProxyServer -Value $r.ProxyServer }
            if ($r.AutoConfigURL) { Set-ItemProperty $is -Name AutoConfigURL -Value $r.AutoConfigURL }
        }
        'hosts' { Copy-Item (Join-Path $dir 'hosts.bak') $m.Original -Force }
        'regkey' { reg import (Join-Path $dir 'backup.reg') 2>$null | Out-Null }
        'process' { Say '  종료한 프로그램은 되살릴 수 없습니다. 필요하면 직접 다시 실행하세요.' Yellow; return }
        'wmi' { Say "  WMI 자동 실행은 자동 복구를 지원하지 않습니다. 기록: $($r.Command)" Yellow; return }
        'exclusion' {
            switch ($r.Type) {
                'Path' { Add-MpPreference -ExclusionPath $r.Value }
                'Process' { Add-MpPreference -ExclusionProcess $r.Value }
                'Extension' { Add-MpPreference -ExclusionExtension $r.Value }
            }
        }
    }
    Remove-Item $dir -Recurse -Force
    Write-Log "복구: $($m.Type) $($m.Original)"
    Say "  복구 완료: $($m.Original)" Green
    if ($m.Target) {
        $a = Read-Host '  다음 검사부터 이 항목을 예외로 둘까요? (Y/N)'
        if ($a -match '^[Yy]') { Add-ToWhitelist $m.Target; Say '  예외 목록에 추가했습니다.' Green }
    }
}

function Show-Whitelist {
    $w = Get-Whitelist
    $all = @($w.Targets)
    if (-not $all.Count) { Say '  예외로 등록된 항목이 없습니다.' Green; Say "  (검사 결과에서 W번호 를 입력하면 예외로 등록됩니다)" DarkGray; return }
    $i = 0
    foreach ($t in $all) { $i++; Say ("  [{0}] {1}" -f $i, $t) }
    $sel = Read-Host "`n  예외에서 뺄 번호 (쉼표로 여러 개, Enter=취소)"
    if (-not $sel) { return }
    $remove = @()
    foreach ($n in ($sel -split ',')) { $k = 0; if ([int]::TryParse($n.Trim(), [ref]$k) -and $k -ge 1 -and $k -le $all.Count) { $remove += $all[$k - 1] } }
    $w.Targets = @($all | Where-Object { $remove -notcontains $_ })
    Save-Whitelist $w
    Say "  $($remove.Count)개를 예외에서 뺐습니다." Green
}

function Show-Quarantine {
    $entries = @(Get-ChildItem $QuarantineDir -Directory | Sort-Object Name -Descending)
    if (-not $entries.Count) { Say '  격리된 항목이 없습니다.' Green; return }
    $i = 0
    $metas = foreach ($e in $entries) {
        $i++
        $m = Get-Content (Join-Path $e.FullName 'meta.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        Say ("  [{0}] {1}  {2,-9} {3}" -f $i, ($m.Date -replace 'T', ' '), $m.Type, $m.Original)
        $e.FullName
    }
    $sel = Read-Host "`n  복구할 번호 (쉼표로 여러 개, Enter=취소)"
    if (-not $sel) { return }
    foreach ($n in ($sel -split ',')) {
        $k = 0
        if ([int]::TryParse($n.Trim(), [ref]$k) -and $k -ge 1 -and $k -le $entries.Count) { Restore-Entry @($metas)[$k - 1] }
    }
}

# ───────────────────────── 업데이트 ─────────────────────────
function Update-Rules([bool]$verbose) {
    if (-not $script:Config.RulesUrl) {
        if ($verbose) { Say '  규칙 업데이트 주소(RulesUrl)가 설정되지 않아 로컬 규칙을 사용합니다. (README 참고)' DarkYellow }
        return
    }
    try {
        $tmp = Join-Path $env:TEMP ('zg_rules_' + [guid]::NewGuid().ToString() + '.json')
        Invoke-WebRequest -Uri $script:Config.RulesUrl -OutFile $tmp -UseBasicParsing -TimeoutSec 20
        $new = Get-Content $tmp -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $new.version -or -not $new.modPatterns -or -not $new.systemNames) { throw '규칙 파일 형식이 올바르지 않음' }
        $cur = $script:Rules.version
        if ([version]$new.version -gt [version]$cur) {
            Copy-Item $RulesPath "$RulesPath.bak" -Force
            Copy-Item $tmp $RulesPath -Force
            $script:Rules = Get-Rules
            Say "  탐지 규칙 업데이트: $cur -> $($new.version)" Green
            Write-Log "규칙 업데이트 $cur -> $($new.version)"
        }
        elseif ($verbose) { Say "  탐지 규칙이 최신입니다 ($cur)" Green }
        Remove-Item $tmp -Force
    }
    catch { Say "  규칙 업데이트 실패: $($_.Exception.Message) (기존 규칙 사용)" DarkYellow }
}

# ───────────────────────── 보고서 ─────────────────────────
function Write-Report([string]$modeName, [timespan]$elapsed) {
    $enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) -replace "`n", '<br>' }
    $rows = foreach ($f in ($script:Findings | Sort-Object @{e = { Get-SevRank $_.Severity }; Descending = $true })) {
        $cls = switch ($f.Severity) { '높음' { 'h' } '중간' { 'm' } default { 'l' } }
        "<tr><td class='$cls'>$($f.Severity)</td><td>$(& $enc $f.Category)</td><td><b>$(& $enc $f.Title)</b><div class='d'>$(& $enc $f.Detail)</div></td><td>$(& $enc $f.Status)</td></tr>"
    }
    if (-not $rows) { $rows = "<tr><td colspan='4' style='text-align:center;padding:24px'>발견된 위협이 없습니다.</td></tr>" }
    $st = Get-MpComputerStatus
    $html = @"
<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>ZeroGuard 검사 보고서</title>
<style>body{font-family:'Malgun Gothic',sans-serif;margin:32px;color:#222;max-width:1100px}h1{margin:0 0 4px}
.s{color:#666;margin-bottom:20px}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:10px;vertical-align:top;text-align:left}
th{background:#f4f4f4}.h{color:#fff;background:#c62828;font-weight:bold;text-align:center}.m{background:#f9a825;font-weight:bold;text-align:center}
.l{background:#e0e0e0;text-align:center}.d{color:#555;font-size:13px;margin-top:4px;word-break:break-all}</style></head><body>
<h1>ZeroGuard 검사 보고서</h1>
<div class="s">$(Get-Date -Format 'yyyy-MM-dd HH:mm') · $modeName · 소요 $([int]$elapsed.TotalMinutes)분 $($elapsed.Seconds)초 ·
ZeroGuard $ZG_Version · 규칙 $($script:Rules.version) · Defender 정의 $($st.AntivirusSignatureVersion)</div>
<table><tr><th style="width:60px">위험도</th><th style="width:110px">분류</th><th>내용</th><th style="width:120px">처리</th></tr>
$($rows -join "`n")</table></body></html>
"@
    $path = Join-Path $ReportDir ('ZeroGuard_{0:yyyyMMdd_HHmm}.html' -f (Get-Date))
    Set-Content $path $html -Encoding UTF8
    return $path
}

# ───────────────────────── 검사 실행 ─────────────────────────
function Invoke-Scan([bool]$deep, [scriptblock[]]$only = $null, [string]$why = '') {
    $script:Findings.Clear()
    $t0 = Get-Date
    $modeName = '빠른 검사'
    if ($deep) { $modeName = '정밀 검사' }
    if ($only) { $modeName = '실시간 감시' }
    Say "`n━━━ ZeroGuard $modeName 시작 ━━━" Cyan
    if (-not (Test-Admin)) { Say '  ※ 관리자 권한이 아니어서 일부 항목(서비스, Defender 예외 등)을 못 볼 수 있습니다.' DarkYellow }
    if ($script:Config.AutoUpdateRules -and -not $only) { Update-Rules $false }
    if ($script:Config.AbuseChAuthKey -and -not $only) { Update-ThreatIntel $false | Out-Null }
    Import-ThreatIntel
    $script:Whitelist = Get-Whitelist

    # 검사 항목 하나가 오류 나도 나머지는 계속 (자동 보호가 멈추면 안 됨)
    $steps = @(
        { Scan-Signatures }, { Scan-NetworkIOC }, { Scan-Startup }, { Scan-Steam $deep }, { Scan-Network }, { Scan-Browser },
        { Scan-Files $deep }, { Scan-DefenderHealth }, { Scan-WmiPersistence }, { Scan-Processes }, { if (-not $NoDefender) { Invoke-Defender $deep } }, { Invoke-MultiEngine }
    )
    if ($only) { $steps = @($only) + @({ Invoke-MultiEngine }); if ($why) { Write-Log "실시간 감시: 변경 감지 ($why)" } }
    foreach ($step in $steps) {
        try { & $step }
        catch { Write-Log "검사 단계 오류 ($($step.ToString().Trim())): $($_.Exception.Message)"; Say "    (이 단계에서 오류가 나서 건너뜀: $($_.Exception.Message))" DarkYellow }
    }

    $skipped = @($script:Findings | Where-Object { Test-Whitelisted $_ })
    $list = @($script:Findings | Where-Object { -not (Test-Whitelisted $_) } | Sort-Object @{e = { Get-SevRank $_.Severity }; Descending = $true })
    $script:Findings.Clear(); foreach ($f in $list) { $script:Findings.Add($f) }
    if ($skipped.Count) { Say "  (예외 목록에 있어 건너뛴 항목 $($skipped.Count)건)" DarkGray }
    Say "`n━━━ 결과 ━━━" Cyan
    if (-not $list.Count) { Say '  발견된 위협이 없습니다. 깨끗합니다!' Green }
    $i = 0
    foreach ($f in $list) {
        $i++
        $c = switch ($f.Severity) { '높음' { 'Red' } '중간' { 'Yellow' } default { 'Gray' } }
        Say ("  [{0}] [{1}] {2}" -f $i, $f.Severity, $f.Title) $c
        foreach ($ln in ($f.Detail -split "`n")) { Say "       $ln" DarkGray }
    }

    $fixable = @($list | Where-Object { $_.Fix -ne 'None' })
    if ($fixable.Count -and -not $ReportOnly) {
        # 1단계: 묻지 않고 자동 치료 = 높음 전부 + 중간 이상의 레지스트리/자동실행 위험 항목
        $regFixes = 'RemoveRun', 'SetRun', 'ResetProxy', 'DisableService', 'RemoveExclusion', 'DisableTask', 'RemoveRegKey', 'EnableRTP', 'RemoveWmi'
        $autoTargets = @($fixable | Where-Object { $_.Severity -eq '높음' -or ($_.Severity -eq '중간' -and $regFixes -contains $_.Fix) })
        if ($autoTargets.Count) {
            Say "`n  위험 항목 $($autoTargets.Count)건을 자동으로 치료합니다. (높음 등급 + 위험한 레지스트리/자동실행 항목)" White
            foreach ($f in $autoTargets) {
                $ok = Invoke-Fix $f
                if ($ok) { $f.Status = '자동 치료'; Say "  ✔ 치료: $($f.Title)" Green }
                else { $f.Status = '실패'; Say "  ✘ 실패: $($f.Title) (관리자 권한으로 다시 시도하세요)" Red }
            }
            Say '  잘못 치료된 항목은 메뉴 3번에서 되돌릴 수 있습니다.' DarkGray
        }

        # 2단계: 나머지(중간/낮음)는 물어보기
        $rest = @($fixable | Where-Object { -not $_.Status })
        if ($rest.Count -and -not $Auto) {
            Say "`n  나머지 항목도 치료할까요?" White
            $i = 0
            foreach ($f in $rest) { $i++; Say ("  ({0}) [{1}] {2}" -f $i, $f.Severity, $f.Title) }
            $ans = Read-Host '  번호(예: 1,3) / A=전부 / W번호=예외 등록(예: W2) / Enter=그대로 둠'
            $targets = @()
            if ($ans -match '^[Aa]$') { $targets = $rest }
            elseif ($ans) {
                foreach ($n in ($ans -split ',')) {
                    $n = $n.Trim(); $k = 0
                    if ($n -match '^[Ww](\d+)$') {
                        $k = [int]$matches[1]
                        if ($k -ge 1 -and $k -le $rest.Count) { Add-ToWhitelist $rest[$k - 1].Target; $rest[$k - 1].Status = '예외 등록'; Say "  ☆ 예외 등록: $($rest[$k - 1].Title)" Cyan }
                    }
                    elseif ([int]::TryParse($n, [ref]$k) -and $k -ge 1 -and $k -le $rest.Count) { $targets += $rest[$k - 1] }
                }
            }
            foreach ($f in $targets) {
                $ok = Invoke-Fix $f
                if ($ok) { $f.Status = '치료함'; Say "  ✔ 치료: $($f.Title)" Green }
                else { $f.Status = '실패'; Say "  ✘ 실패: $($f.Title)" Red }
            }
        }
    }
    foreach ($f in $list) { if (-not $f.Status) { if ($f.Fix -eq 'None') { $f.Status = '확인 필요' } else { $f.Status = '그대로 둠' } } }

    if ($only -and -not $list.Count) { return }   # 감시 중 변경은 있었지만 위협 아님
    $report = Write-Report $modeName ((Get-Date) - $t0)
    $high = @($list | Where-Object { $_.Severity -eq '높음' -and $_.Status -notin '치료함', '자동 치료', 'Defender가 치료함', '예외 등록' }).Count
    Write-Log "$modeName 완료: 발견 $($list.Count)건, 미치료 높음 $high 건, 보고서 $report"
    Say "`n  보고서: $report" Cyan

    # 탐지 기록 누적 저장 (Reports\탐지기록.csv, 엑셀로 열 수 있음)
    $histFile = Join-Path $ReportDir '탐지기록.csv'
    $now = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $hist = foreach ($f in $list) { [pscustomobject]@{ 시각 = $now; 검사 = $modeName; 등급 = $f.Severity; 분류 = $f.Category; 내용 = $f.Title; 대상 = [string]$f.Target; 처리 = $f.Status } }
    if (-not $hist) { $hist = [pscustomobject]@{ 시각 = $now; 검사 = $modeName; 등급 = '-'; 분류 = '-'; 내용 = '발견된 위협 없음'; 대상 = ''; 처리 = '' } }
    try { $hist | Export-Csv $histFile -Append -NoTypeInformation -Encoding UTF8; Say "  탐지 기록: $histFile" Cyan } catch { Write-Log "탐지 기록 저장 실패: $($_.Exception.Message)" }

    # 악성코드(높음/중간) 감지 시 창 배경을 빨갛게
    $threats = @($list | Where-Object { $_.Severity -in '높음', '중간' })
    if ($threats.Count -and $Mode -notin 'auto', 'watch') {
        try { $Host.UI.RawUI.BackgroundColor = 'DarkRed'; $Host.UI.RawUI.ForegroundColor = 'White'; Clear-Host } catch {}
        Say "`n  ██████████████████████████████████████████" White
        Say "    ⚠  위협 $($threats.Count)건 감지!  (치료함 $(@($threats | Where-Object { $_.Status -in '자동 치료', '치료함', 'Defender가 치료함' }).Count)건)" White
        Say "  ██████████████████████████████████████████" White
        foreach ($f in $threats) { Say ("   [{0}] {1}  →  {2}" -f $f.Severity, $f.Title, $f.Status) White }
        Say "`n  보고서: $report" White
        Say "  탐지 기록: $histFile" White
    }
    elseif ($Mode -notin 'auto', 'watch') { Say "`n  ✔ 악성코드가 발견되지 않았습니다." Green }
    if ($script:NeedReboot) { Say '  ※ 일부 악성 파일은 사용 중이라 재부팅할 때 지워지도록 예약했습니다. 컴퓨터를 다시 시작해 주세요.' Yellow; if ($Mode -in 'auto', 'watch') { Show-Toast 'ZeroGuard' '악성 파일을 완전히 지우려면 컴퓨터를 다시 시작해 주세요.' } }
    $fixedCount = @($list | Where-Object { $_.Status -in '자동 치료', '치료함', 'Defender가 치료함' }).Count
    $leftHigh = @($list | Where-Object { $_.Severity -eq '높음' -and $_.Status -notin '자동 치료', '치료함', 'Defender가 치료함', '예외 등록' }).Count
    if ($Mode -in 'auto', 'watch') {
        if ($leftHigh -gt 0) { Show-Toast 'ZeroGuard 경고' "위험한 항목 $leftHigh 건을 자동으로 치료하지 못했어요. 바탕화면의 'ZeroGuard 검사'를 실행하거나 보안 담당자에게 알려 주세요." }
        elseif ($fixedCount -gt 0) { Show-Toast 'ZeroGuard' "위협 $fixedCount 건을 찾아서 치료했어요. 이제 안전해요." }
    }
    elseif ($ReportOnly -and $high -gt 0) {
        Show-Toast 'ZeroGuard 경고' "위험(높음) 항목 $high 건이 발견되었습니다. ZeroGuard를 실행해 치료하세요."
    }
    elseif (-not $ReportOnly -and $Mode -eq 'menu') { Start-Process $report }
}

function Set-Schedule {
    if (Get-ScheduledTask -TaskName $AutoTaskName) {
        $a = Read-Host '  자동 보호가 켜져 있습니다. 끌까요? (Y/N)'
        if ($a -match '^[Yy]') { foreach ($n in $AutoTaskName, $WatchTaskName) { Stop-ScheduledTask -TaskName $n; Unregister-ScheduledTask -TaskName $n -Confirm:$false }; Say '  자동 보호와 실시간 감시를 껐습니다.' Green }
        return
    }
    if (Register-AutoTask (Join-Path $Root 'ZeroGuard.ps1')) { Say '  자동 보호를 켰습니다. (로그인할 때 + 매일 12:30 에 업데이트 → 검사 → 자동 치료)' Green }
    else { Say '  등록 실패 - 관리자 권한으로 실행하세요.' Red }
}

# ───────────────────────── 사내 자동 업데이트 (서명 확인) ─────────────────────────
$PubKeyPath = Join-Path $Root 'update_key.pub.xml'
$UpdateStatePath = Join-Path $Root 'update_state.txt'
# 업데이트로 바꿀 수 있는 파일은 이것뿐 (공개키, 설정, 예외 목록은 절대 안 바뀜)
$AllowedUpdatePaths = '^(ZeroGuard\.ps1|ZeroGuard\.bat|rules\.json|README\.md|LICENSE|Intel/(domains|ips|sha256|updated)\.txt)$'

function Read-SourceBytes([string]$src, [string]$rel) {
    if ($src -match '^https?://') {
        $u = $src.TrimEnd('/') + '/' + $rel
        return (New-Object Net.WebClient).DownloadData($u)
    }
    return [IO.File]::ReadAllBytes((Join-Path $src ($rel -replace '/', '\')))
}

function Test-ReleaseSignature([byte[]]$data, [string]$sigB64) {
    if (-not (Test-Path $PubKeyPath)) { return $false }
    try {
        $xml = Get-Content $PubKeyPath -Raw
        if ($xml -match '<D>') { return $false }   # 비밀키가 섞인 파일은 거부
        $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
        $rsa.PersistKeyInCsp = $false
        $rsa.FromXmlString($xml)
        if ($rsa.KeySize -lt 2048) { return $false }
        return $rsa.VerifyData($data, [Convert]::FromBase64String($sigB64.Trim()),
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    }
    catch { return $false }
}

# 반환: none(설정 없음) / latest / updated / restart(본체 바뀜) / badsig / offline / error
function Update-Self {
    $src = $script:Config.UpdateSource
    if (-not $src) { return 'none' }
    if ($src -notmatch '^https?://' -and -not (Test-Path (Join-Path $src 'manifest.json'))) { return 'offline' }  # 회사 밖이면 조용히 넘어감
    $tmp = Join-Path $env:TEMP ('zg_upd_' + [guid]::NewGuid().ToString().Substring(0, 8))
    New-Item -ItemType Directory $tmp | Out-Null
    try {
        $mBytes = Read-SourceBytes $src 'manifest.json'
        $sig = [Text.Encoding]::ASCII.GetString((Read-SourceBytes $src 'manifest.sig'))
        if (-not (Test-ReleaseSignature $mBytes $sig)) {
            Write-Log '업데이트 거부: 서명이 맞지 않음 (누군가 배포 파일을 바꿨을 수 있음)'
            return 'badsig'
        }
        $m = [Text.Encoding]::UTF8.GetString($mBytes).TrimStart([char]0xFEFF) | ConvertFrom-Json
        $pub = [datetime]::Parse($m.published, $null, [Globalization.DateTimeStyles]::RoundtripKind)
        if (Test-Path $UpdateStatePath) {
            $last = [datetime]::Parse((Get-Content $UpdateStatePath -TotalCount 1), $null, [Globalization.DateTimeStyles]::RoundtripKind)
            if ($pub -le $last) { return 'latest' }   # 옛날 배포본으로 되돌리기 공격 방지
        }
        $changed = @()
        foreach ($f in $m.files) {
            $rel = [string]$f.path
            if ($rel -notmatch $AllowedUpdatePaths) { Write-Log "업데이트: 허용되지 않은 파일 무시 $rel"; continue }
            $dest = Join-Path $Root ($rel -replace '/', '\')
            $want = ([string]$f.sha256).ToUpper()
            if ((Test-Path $dest) -and (Get-Sha256 $dest) -eq $want) { continue }
            $t = Join-Path $tmp ($rel -replace '/', '_')
            [IO.File]::WriteAllBytes($t, (Read-SourceBytes $src $rel))
            if ((Get-Sha256 $t) -ne $want) { throw "파일 검증 실패: $rel" }
            $changed += [pscustomobject]@{ Temp = $t; Dest = $dest; Rel = $rel }
        }
        # 전부 검증된 뒤에만 한꺼번에 교체
        $selfUpdated = $false
        foreach ($c in $changed) {
            $dir = Split-Path $c.Dest -Parent
            if (-not (Test-Path $dir)) { New-Item -ItemType Directory $dir -Force | Out-Null }
            Copy-Item $c.Temp $c.Dest -Force
            if ($c.Rel -eq 'ZeroGuard.ps1') { $selfUpdated = $true }
        }
        $m.published | Set-Content $UpdateStatePath
        if ($changed.Count) { Write-Log ("업데이트 적용 ({0}): {1}" -f $m.version, (($changed | ForEach-Object Rel) -join ', ')) }
        if ($selfUpdated) { return 'restart' }
        if ($changed.Count) { return 'updated' }
        return 'latest'
    }
    catch { Write-Log "업데이트 실패: $($_.Exception.Message)"; return 'error' }
    finally { Remove-Item $tmp -Recurse -Force }
}

# ───────────────────────── 알림 ─────────────────────────
function Show-Toast([string]$title, [string]$msg) {
    try {
        [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
        $x = New-Object Windows.Data.Xml.Dom.XmlDocument
        $e = [Security.SecurityElement]
        $x.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$($e::Escape($title))</text><text>$($e::Escape($msg))</text></binding></visual></toast>")
        $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))
    }
    catch {
        Add-Type -AssemblyName System.Windows.Forms
        [System.Windows.Forms.MessageBox]::Show($msg, $title) | Out-Null
    }
}

# ───────────────────────── 자동 보호 (예약 작업에서 실행) ─────────────────────────
$AutoTaskName = 'ZeroGuard 자동 보호'

function Register-AutoTask([string]$psPath) {
    foreach ($old in 'ZeroGuard 자동검사', $AutoTaskName) { Unregister-ScheduledTask -TaskName $old -Confirm:$false }
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$psPath`" -Mode auto"
    $t1 = New-ScheduledTaskTrigger -AtLogOn; $t1.Delay = 'PT3M'          # 로그인 3분 뒤
    $t2 = New-ScheduledTaskTrigger -Daily -At '12:30'                     # 매일 낮 (꺼져 있었으면 켜질 때)
    $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopIfGoingOnBatteries -AllowStartIfOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 3)
    $pr = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Highest   # 로그인한 사용자 누구나 (BUILTIN\Users)
    Register-ScheduledTask -TaskName $AutoTaskName -Action $act -Trigger @($t1, $t2) -Settings $set -Principal $pr -Force | Out-Null
    if (-not (Get-ScheduledTask -TaskName $WatchTaskName)) { Register-WatchTask $psPath | Out-Null }
    return [bool](Get-ScheduledTask -TaskName $AutoTaskName)
}

function Invoke-AutoProtect {
    $mtx = New-Object Threading.Mutex($false, 'Global\ZeroGuardAutoProtect')
    $got = $false
    try { $got = $mtx.WaitOne(0) } catch [Threading.AbandonedMutexException] { $got = $true }
    if (-not $got) { return }   # 이미 검사 중
    $restart = $false
    try {
        $u = Update-Self
        if ($u -eq 'restart') { $restart = $true; return }
        if ($u -eq 'badsig') { Show-Toast 'ZeroGuard 경고' '업데이트 파일의 서명이 맞지 않아 설치를 막았어요. 보안 담당자에게 알려 주세요.' }
        $script:Rules = Get-Rules
        if ($script:Config.RulesUrl) { Update-Rules $false }
        $wt = Get-ScheduledTask -TaskName $WatchTaskName
        if (-not $wt -or $wt.State -eq 'Disabled') { Register-WatchTask (Join-Path $Root 'ZeroGuard.ps1') | Out-Null; Write-Log '자기 보호: 실시간 감시 작업 등록' }
        if ((Get-ScheduledTask -TaskName $WatchTaskName).State -ne 'Running') { Start-ScheduledTask -TaskName $WatchTaskName }
        $script:Auto = $true
        Invoke-Scan $true   # 자동 보호는 항상 정밀 검사
    }
    finally {
        $mtx.ReleaseMutex()
        if ($restart) {
            # 새 버전으로 다시 시작 (원래 옵션 그대로 유지)
            $extra = ''
            if ($ReportOnly) { $extra += ' -ReportOnly' }
            if ($NoDefender) { $extra += ' -NoDefender' }
            Write-Log "새 버전으로 다시 시작$extra"
            Start-Process powershell.exe -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $Root 'ZeroGuard.ps1')`" -Mode auto$extra"
        }
    }
}

# ───────────────────────── 실시간 감시 + 자기 보호 ─────────────────────────
$WatchTaskName = 'ZeroGuard 실시간 감시'

function Register-WatchTask([string]$psPath) {
    Unregister-ScheduledTask -TaskName $WatchTaskName -Confirm:$false
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$psPath`" -Mode watch"
    $t1 = New-ScheduledTaskTrigger -AtLogOn; $t1.Delay = 'PT1M'
    $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopIfGoingOnBatteries -AllowStartIfOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -Priority 7
    $pr = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Highest
    Register-ScheduledTask -TaskName $WatchTaskName -Action $act -Trigger $t1 -Settings $set -Principal $pr -Force | Out-Null
    return [bool](Get-ScheduledTask -TaskName $WatchTaskName)
}

# 악성코드가 자주 건드리는 곳의 현재 상태 (바뀌면 바로 검사)
function Get-WatchSnapshot([bool]$heavy) {
    $s = New-Object Collections.Generic.List[string]
    foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon',
        'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon') {
        $i = Get-ItemProperty $k
        if ($i) { foreach ($pr in $i.PSObject.Properties) { if ($pr.Name -notlike 'PS*' -and ($k -notlike '*Winlogon' -or $pr.Name -in 'Shell', 'Userinit')) { $s.Add("run|$k|$($pr.Name)=$($pr.Value)") } } }
    }
    foreach ($d in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) { foreach ($f in @(Get-ChildItem $d -File -Force)) { $s.Add("startup|$($f.FullName)") } }
    $mp = Get-MpPreference
    if ($mp) { $s.Add("mp|rtp=$($mp.DisableRealtimeMonitoring)|$(@($mp.ExclusionPath) -join ';')|$(@($mp.ExclusionProcess) -join ';')|$(@($mp.ExclusionExtension) -join ';')") }
    foreach ($k in @(Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) { $dbg = (Get-ItemProperty $k.PSPath).Debugger; if ($dbg) { $s.Add("ifeo|$($k.PSChildName)=$dbg") } }
    if ($heavy) {
        foreach ($tk in @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) { $s.Add("task|$($tk.TaskPath)$($tk.TaskName)|$($tk.State)") }
        foreach ($sv in @(Get-CimInstance Win32_Service -Property Name, PathName, StartMode)) { $s.Add("svc|$($sv.Name)|$($sv.StartMode)|$($sv.PathName)") }
        foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer)) { $s.Add("wmi|$($c.CimClass.CimClassName)|$($c.Name)") }
    }
    return $s
}

function Test-SelfIntact {
    # 자동 보호 작업이 지워지거나 꺼졌으면 되살림
    $tk = Get-ScheduledTask -TaskName $AutoTaskName
    if (-not $tk -or $tk.State -eq 'Disabled') {
        Register-AutoTask (Join-Path $Root 'ZeroGuard.ps1') | Out-Null
        Write-Log '자기 보호: 자동 보호 작업이 지워지거나 꺼져 있어 다시 등록'
        Show-Toast 'ZeroGuard 경고' '누군가 ZeroGuard 자동 보호를 끄려고 했어요. 다시 켰어요. 악성코드일 수 있으니 검사를 돌려 주세요.'
        return $false
    }
    $wt = Get-ScheduledTask -TaskName $WatchTaskName
    if ($wt -and $wt.State -eq 'Disabled') { Enable-ScheduledTask -TaskName $WatchTaskName | Out-Null; Write-Log '자기 보호: 실시간 감시 작업이 꺼져 있어 다시 켬' }
    return $true
}

function Invoke-Watch {
    $mtx = New-Object Threading.Mutex($false, 'Global\ZeroGuardWatch')
    $got = $false
    try { $got = $mtx.WaitOne(0) } catch [Threading.AbandonedMutexException] { $got = $true }
    if (-not $got) { return }
    $script:Auto = $true
    Write-Log '실시간 감시 시작'
    $prev = Get-WatchSnapshot $true
    $heavyPrev = $prev
    $lastFiles = Get-Date
    $lastUpdate = Get-Date
    $tick = 0
    $watchDirs = @((Join-Path $env:USERPROFILE 'Downloads'), [Environment]::GetFolderPath('Desktop'))
    try {
        while ($true) {
            Start-Sleep -Seconds 20
            $tick++
            $heavy = ($tick % 3 -eq 0)          # 예약 작업/서비스/WMI 는 1분마다
            $now = Get-WatchSnapshot $heavy
            $cmpOld = if ($heavy) { $heavyPrev } else { @($prev | Where-Object { $_ -notmatch '^(task|svc|wmi)\|' }) }
            $changed = @(Compare-Object @($cmpOld) @($now) | Where-Object { $_.SideIndicator -eq '=>' } | ForEach-Object { $_.InputObject })

            # 새로 받은 실행 파일 (다운로드/바탕화면)
            $newFiles = @()
            foreach ($d in $watchDirs) {
                $newFiles += @(Get-ChildItem $d -File -Recurse -Depth 1 -Force | Where-Object { $_.LastWriteTime -gt $lastFiles -and $_.LastWriteTime -lt (Get-Date).AddSeconds(-5) -and $_.Extension -match '^\.(exe|dll|scr|com|msi|bat|cmd|ps1|vbs|js|hta|lnk)$' })
            }
            if ($newFiles.Count) { $lastFiles = ($newFiles | Measure-Object LastWriteTime -Maximum).Maximum }

            $busy = $false
            try { $m2 = [Threading.Mutex]::OpenExisting('Global\ZeroGuardAutoProtect'); $busy = -not $m2.WaitOne(0); if (-not $busy) { $m2.ReleaseMutex() } } catch {}
            if (($changed.Count -or $newFiles.Count) -and -not $busy) {
                $why = @($changed | ForEach-Object { ($_ -split '\|')[0..1] -join ':' } | Select-Object -First 3) + @($newFiles | ForEach-Object { "새 파일:$($_.Name)" } | Select-Object -First 3)
                $nf = $newFiles
                Invoke-Scan $false @(
                    { Scan-Signatures }, { Scan-Startup }, { Scan-DefenderHealth }, { Scan-WmiPersistence }, { Scan-Processes },
                    { foreach ($f in $nf) { if (-not (Get-Sig $f.FullName).Valid) { Add-Finding '낮음' '새 파일' "새로 받은 서명 없는 파일: $($f.Name)" $f.FullName $f.FullName 'Quarantine' $null } } }
                ) ($why -join ', ') 6>$null | Out-Null
                $now = Get-WatchSnapshot $true   # 치료로 바뀐 상태까지 반영
                $heavyPrev = $now
            }
            elseif ($heavy) { $heavyPrev = $now }
            $prev = $now

            if ($tick % 15 -eq 0) { Test-SelfIntact | Out-Null }       # 5분마다 자기 점검
            if (((Get-Date) - $lastUpdate).TotalHours -ge 1) {         # 1시간마다 서명된 최신본과 대조 (변조된 파일도 이걸로 복구)
                $lastUpdate = Get-Date
                $u = Update-Self
                if ($u -eq 'restart') { Write-Log '실시간 감시: 새 버전으로 다시 시작'; Start-Process powershell.exe -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $Root 'ZeroGuard.ps1')`" -Mode watch"; return }
                if ($u -eq 'updated') { $script:Rules = Get-Rules; Import-ThreatIntel }
            }
        }
    }
    finally { $mtx.ReleaseMutex() }
}
# ───────────────────────── 설치 / 제거 ─────────────────────────
$InstallDir = Join-Path $env:ProgramFiles 'ZeroGuard'

function Install-ZeroGuard {
    if (-not (Test-Admin)) { Say '  관리자 권한이 필요합니다. 설치.bat 으로 실행하세요.' Red; return }
    Say "`n  ZeroGuard 를 설치합니다..." Cyan
    New-Item -ItemType Directory $InstallDir -Force | Out-Null
    foreach ($f in 'ZeroGuard.ps1', 'ZeroGuard.bat', 'rules.json', 'README.md', 'LICENSE', 'update_key.pub.xml') {
        $s = Join-Path $Root $f
        if (Test-Path $s) { Copy-Item $s $InstallDir -Force }
    }
    if (Test-Path (Join-Path $Root 'Intel')) {
        New-Item -ItemType Directory (Join-Path $InstallDir 'Intel') -Force | Out-Null
        Copy-Item (Join-Path $Root 'Intel\*.txt') (Join-Path $InstallDir 'Intel') -Force
    }
    if (-not (Test-Path (Join-Path $InstallDir 'update_key.pub.xml'))) { Say '  ※ 서명 공개키(update_key.pub.xml)가 없어 자동 업데이트가 꺼진 상태로 설치됩니다.' DarkYellow }

    # 설정: 설치 패키지의 업데이트 주소(GitHub)를 가져옴. 기존 설정은 유지
    $cfgPath = Join-Path $InstallDir 'config.json'
    $cfg = [ordered]@{}
    if (Test-Path $cfgPath) { (Get-Content $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $cfg[$_.Name] = $_.Value } }
    if ($script:Config.UpdateSource) { $cfg['UpdateSource'] = $script:Config.UpdateSource }
    $cfg['AbuseChAuthKey'] = ''    # 직원 PC에는 키를 두지 않음
    $cfg | ConvertTo-Json | Set-Content $cfgPath -Encoding UTF8
    if (Test-Path (Join-Path $Root 'manifest.json')) {
        (Get-Content (Join-Path $Root 'manifest.json') -Raw | ConvertFrom-Json).published | Set-Content (Join-Path $InstallDir 'update_state.txt')
    }

    $ok = Register-AutoTask (Join-Path $InstallDir 'ZeroGuard.ps1')
    $sh = New-Object -ComObject WScript.Shell
    $lnk = $sh.CreateShortcut((Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'ZeroGuard 검사.lnk'))
    $lnk.TargetPath = Join-Path $InstallDir 'ZeroGuard.bat'; $lnk.WorkingDirectory = $InstallDir
    $lnk.IconLocation = "$env:SystemRoot\System32\shell32.dll,77"; $lnk.Save()
    Write-Log "설치 완료 (업데이트 위치: $($cfg['UpdateSource']))"
    if ($ok) {
        Say '  ✔ 설치 완료! 이제 컴퓨터를 켤 때와 매일 한 번 자동으로 업데이트, 검사, 치료합니다.' Green
        Say '  ✔ 바탕화면의 "ZeroGuard 검사" 로 직접 검사할 수도 있습니다.' Green
        Start-ScheduledTask -TaskName $AutoTaskName
        Start-ScheduledTask -TaskName $WatchTaskName
        Say '  ✔ 실시간 감시도 켰습니다. (시작프로그램/Defender 설정/새 다운로드 파일이 바뀌면 바로 검사)' Green
        Say '  지금 첫 검사를 백그라운드에서 시작했습니다. 끝나면 알림이 뜹니다.' Gray
    }
    else { Say '  ✘ 자동 보호 등록에 실패했습니다.' Red }
}

function Uninstall-ZeroGuard {
    if (-not (Test-Admin)) { Say '  관리자 권한이 필요합니다.' Red; return }
    foreach ($n in $AutoTaskName, $WatchTaskName) { Stop-ScheduledTask -TaskName $n; Unregister-ScheduledTask -TaskName $n -Confirm:$false }
    Remove-Item (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'ZeroGuard 검사.lnk') -Force
    $q = Join-Path $InstallDir 'Quarantine'
    $hasQ = (Test-Path $q) -and @(Get-ChildItem $q -Directory).Count
    Get-ChildItem $InstallDir -Force | Where-Object { -not ($hasQ -and $_.Name -eq 'Quarantine') } | Remove-Item -Recurse -Force
    if ($hasQ) { Say "  격리된 항목이 있어 $q 는 남겨 두었습니다." DarkYellow }
    else { Remove-Item $InstallDir -Recurse -Force }
    Say '  ZeroGuard 를 제거했습니다.' Green
}

# ───────────────────────── 시작 ─────────────────────────
$script:Config = Get-Config
$script:Rules = Get-Rules

if ($Mode -eq 'lib') { return }   # 테스트용: 함수만 불러오기
switch ($Mode) {
    'auto' { Invoke-AutoProtect; return }
    'watch' { Invoke-Watch; return }
    'install' { Install-ZeroGuard; return }
    'uninstall' { Uninstall-ZeroGuard; return }
    'quick' { Invoke-Scan $false; return }
    'full' { Invoke-Scan $true; return }
    'update' { Update-Rules $true; if ($script:Config.AbuseChAuthKey) { Update-ThreatIntel $true | Out-Null }; Update-MpSignature; Say '  Defender 엔진 업데이트 완료' Green; return }
    'restore' { Show-Quarantine; return }
}

$first = $true   # 처음 열면 정밀 검사부터 자동 시작
while ($true) {
    try { $Host.UI.RawUI.BackgroundColor = 'Black'; $Host.UI.RawUI.ForegroundColor = 'Gray' } catch {}
    Clear-Host
    $st = Get-MpComputerStatus
    Say "╔══════════════════════════════════════╗" Cyan
    Say "║        ZeroGuard  v$ZG_Version  통합 검사기      ║" Cyan
    Say "╚══════════════════════════════════════╝" Cyan
    Say ("  탐지 규칙 {0}   Defender 정의 {1}" -f $script:Rules.version, $st.AntivirusSignatureVersion) DarkGray
    $stamp = Join-Path $IntelDir 'updated.txt'
    if (Test-Path $stamp) { Say ("  위협 정보 업데이트: {0}" -f ([datetime]::Parse((Get-Content $stamp -TotalCount 1))).ToString('yyyy-MM-dd HH:mm')) DarkGray }
    if (-not (Test-Admin)) { Say '  ※ 관리자 권한 아님 - ZeroGuard.bat 으로 실행하는 걸 권장' DarkYellow }
    Say ''
    Say '  1. 빠른 검사   (약 3~10분)'
    Say '  2. 정밀 검사   (Defender 전체 검사 포함, 오래 걸림)'
    Say '  3. 격리 목록 / 복구'
    Say '  4. 탐지 규칙 + 백신 엔진 업데이트'
    Say '  5. 자동 보호 켜기/끄기 (자동 업데이트 + 검사 + 치료)'
    Say '  6. 예외 목록 보기 / 빼기'
    Say '  0. 종료'
    if ($first) { $first = $false; $c = '2'; Say "`n  정밀 검사를 자동으로 시작합니다..." Cyan }
    else { $c = Read-Host "`n  선택" }
    switch ($c) {
        '1' { Invoke-Scan $false; Read-Host "`n  Enter를 누르면 메뉴로" | Out-Null }
        '2' { Invoke-Scan $true; Read-Host "`n  Enter를 누르면 메뉴로" | Out-Null }
        '3' { Show-Quarantine; Read-Host "`n  Enter를 누르면 메뉴로" | Out-Null }
        '4' {
            Update-Rules $true
            if ($script:Config.AbuseChAuthKey) { Update-ThreatIntel $true | Out-Null } else { Update-Self | Out-Null }
            Update-MpSignature; Say '  Defender 엔진 업데이트 완료' Green; Read-Host "`n  Enter" | Out-Null
        }
        '5' { Set-Schedule; Read-Host "`n  Enter" | Out-Null }
        '6' { Show-Whitelist; Read-Host "`n  Enter" | Out-Null }
        '0' { return }
    }
}
