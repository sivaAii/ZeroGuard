# ZeroGuard 배포본 만들기 + 서명
#  GitHub Actions 에서 6시간마다 자동 실행 (직접 실행도 가능)
#   1) abuse.ch 최신 위협 정보 받기 (ABUSECH_KEY 가 있을 때)
#   2) release 폴더에 배포 파일 복사
#   3) manifest.json (파일 목록 + SHA256) 만들고 비밀키로 서명 -> manifest.sig
#   4) 직원용 설치 파일 ZeroGuard_설치파일.zip 만들기
param(
    [string]$OutDir,
    [string]$KeyFile,                 # 로컬에서 실행할 때 비밀키 파일 경로 (CI 에서는 ZG_SIGNING_KEY 환경변수)
    [string]$UpdateSource = $env:ZG_UPDATE_SOURCE   # 예: https://raw.githubusercontent.com/<계정>/<저장소>/main/release
)
$ErrorActionPreference = 'Stop'
$RepoDir = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $RepoDir 'release' }
$enc = New-Object Text.UTF8Encoding $false

# ── 서명 비밀키 확인 ──
$keyXml = $env:ZG_SIGNING_KEY
if (-not $keyXml -and $KeyFile) { $keyXml = [IO.File]::ReadAllText($KeyFile) }
if (-not $keyXml -or $keyXml -notmatch '<D>') { throw '서명 비밀키가 없습니다. (ZG_SIGNING_KEY 또는 -KeyFile)' }
$rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
$rsa.PersistKeyInCsp = $false
$rsa.FromXmlString($keyXml.Trim())
$pubRepo = [IO.File]::ReadAllText((Join-Path $RepoDir 'update_key.pub.xml')).Trim()
if ($rsa.ToXmlString($false).Trim() -ne $pubRepo) { throw '비밀키와 저장소의 공개키(update_key.pub.xml)가 짝이 맞지 않습니다.' }

New-Item -ItemType Directory (Join-Path $OutDir 'Intel') -Force | Out-Null

# ── 1) 위협 정보 ──
if ($env:ABUSECH_KEY) {
    $zgMain = Join-Path $RepoDir 'ZeroGuard.ps1'
    . $zgMain -Mode lib
    $ErrorActionPreference = 'Continue'
    $IntelDir = Join-Path $OutDir 'Intel'
    $script:Config.AbuseChAuthKey = $env:ABUSECH_KEY
    if (-not (Update-ThreatIntel $true)) { Write-Host '::warning title=위협 정보::받기 실패 - 이전 위협 정보를 그대로 씁니다.' }
    else {
        $cnt = foreach ($n in 'domains', 'ips', 'sha256') { "$n " + @([IO.File]::ReadAllLines((Join-Path $IntelDir "$n.txt"))).Count }
        Write-Host "::notice title=위협 정보::$($cnt -join ' / ')"
    }
}
else { Write-Host '::warning title=위협 정보::ABUSECH_KEY 가 없어 위협 정보는 업데이트하지 않습니다.' }

# ── 2) 배포 파일 복사 ──
foreach ($f in 'ZeroGuard.ps1', 'ZeroGuard.bat', 'rules.json', 'README.md', 'LICENSE') {
    Copy-Item (Join-Path $RepoDir $f) $OutDir -Force
}

# ── 3) manifest + 서명 ──
$files = @()
foreach ($f in (Get-ChildItem $OutDir -Recurse -File)) {
    $rel = $f.FullName.Substring($OutDir.Length).TrimStart('\', '/') -replace '\\', '/'
    if ($rel -notmatch '^(ZeroGuard\.ps1|ZeroGuard\.bat|rules\.json|README\.md|LICENSE|Intel/(domains|ips|sha256|updated)\.txt)$') { continue }
    $files += [ordered]@{ path = $rel; sha256 = (Get-FileHash $f.FullName -Algorithm SHA256).Hash }
}
$zgVer = ([regex]::Match([IO.File]::ReadAllText((Join-Path $RepoDir 'ZeroGuard.ps1')), "\`$ZG_Version = '([^']+)'")).Groups[1].Value
$rulesVer = ([IO.File]::ReadAllText((Join-Path $RepoDir 'rules.json')) | ConvertFrom-Json).version
$manifest = [ordered]@{
    version   = "$zgVer / 규칙 $rulesVer"
    published = (Get-Date).ToUniversalTime().ToString('o')
    files     = $files
}
$mBytes = $enc.GetBytes(($manifest | ConvertTo-Json -Depth 5))
[IO.File]::WriteAllBytes((Join-Path $OutDir 'manifest.json'), $mBytes)
$sig = $rsa.SignData($mBytes, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
[IO.File]::WriteAllText((Join-Path $OutDir 'manifest.sig'), [Convert]::ToBase64String($sig), $enc)

# ── 4) 직원용 설치 파일 ──
$pkg = Join-Path $env:TEMP ('zg_pkg_' + [guid]::NewGuid().ToString().Substring(0, 8))
New-Item -ItemType Directory "$pkg\ZeroGuard\Intel" -Force | Out-Null
foreach ($f in 'ZeroGuard.ps1', 'ZeroGuard.bat', 'rules.json', 'README.md', 'LICENSE', 'manifest.json') { Copy-Item (Join-Path $OutDir $f) "$pkg\ZeroGuard" }
Copy-Item (Join-Path $OutDir 'Intel\*.txt') "$pkg\ZeroGuard\Intel"
foreach ($f in 'update_key.pub.xml', '설치.bat', '제거.bat') { Copy-Item (Join-Path $RepoDir $f) "$pkg\ZeroGuard" }
[ordered]@{ UpdateSource = $UpdateSource } | ConvertTo-Json | Set-Content "$pkg\ZeroGuard\config.json" -Encoding UTF8
$zip = Join-Path $OutDir 'ZeroGuard_설치파일.zip'
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive "$pkg\ZeroGuard" $zip
Remove-Item $pkg -Recurse -Force

Write-Host "배포본 완성: $OutDir" -ForegroundColor Green
Write-Host "  $($manifest.version) / 게시 $($manifest.published) / 파일 $($files.Count)개 / 업데이트 주소 $UpdateSource"
