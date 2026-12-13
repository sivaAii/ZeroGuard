# ZeroGuard 업데이트 서명키 만들기 (처음 한 번만)
#  - 비밀키: 저장소 밖에 저장 -> GitHub Secret(ZG_SIGNING_KEY)에 넣고, 원본은 안전한 곳에 보관
#  - 공개키: 저장소의 update_key.pub.xml -> 모든 PC에 같이 설치되어 업데이트 서명을 확인
param(
    [string]$PrivateKeyPath = (Join-Path $env:USERPROFILE 'ZeroGuard_서명비밀키.xml'),
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$pubPath = Join-Path $repo 'update_key.pub.xml'

if ((Test-Path $PrivateKeyPath) -and -not $Force) {
    Write-Host "이미 비밀키가 있습니다: $PrivateKeyPath" -ForegroundColor Yellow
    Write-Host '새로 만들면 이미 설치된 PC들이 업데이트를 못 받게 됩니다. 정말 바꾸려면 -Force 를 붙이세요.' -ForegroundColor Yellow
    return
}

$rsa = New-Object Security.Cryptography.RSACryptoServiceProvider 3072
$rsa.PersistKeyInCsp = $false
$enc = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText($PrivateKeyPath, $rsa.ToXmlString($true), $enc)
[IO.File]::WriteAllText($pubPath, $rsa.ToXmlString($false), $enc)

# 비밀키 파일은 본인만 읽을 수 있게
icacls $PrivateKeyPath /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null

Write-Host "`n서명키를 만들었습니다." -ForegroundColor Green
Write-Host "  공개키 (저장소에 올림)  : $pubPath"
Write-Host "  비밀키 (절대 공유 금지) : $PrivateKeyPath" -ForegroundColor Red
Write-Host "`n다음 단계: 비밀키 파일 내용을 통째로 복사해서 GitHub 저장소 > Settings > Secrets and variables > Actions 에"
Write-Host "          이름 ZG_SIGNING_KEY 로 등록하세요. 등록한 뒤에도 원본 파일은 USB 등 안전한 곳에 백업해 두세요."
