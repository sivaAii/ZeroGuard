# ZeroGuard 통합 검사기

> **Copyright (c) 2026 sivaAii. All rights reserved.**
> 이 소프트웨어는 오픈소스가 아닙니다. 저장소가 공개된 것은 사내 PC 자동 업데이트를 위한 것뿐입니다.
> 허락 없는 복제, 수정, 재배포, 상업적 이용은 금지됩니다. 자세한 내용은 [LICENSE](LICENSE)를 보세요.

Windows Defender 엔진, 자체 탐지 규칙, 전 세계 공개 위협 정보(abuse.ch)를 합친 무료 악성코드 검사 도구입니다.
2026년 12월 스팀 계정 탈취 악성코드(Core Keeper 가짜 모드 → SteamAlert/DeskMate) 감염을 계기로 만들었습니다.

## 실행 방법
`ZeroGuard.bat` 을 더블클릭하세요. 관리자 권한 창이 뜨면 "예"를 누르면 됩니다.

| 메뉴 | 하는 일 |
|---|---|
| 1. 빠른 검사 | 전체 검사 항목 + Defender 빠른 검사 (3~10분) |
| 2. 정밀 검사 | 더 깊고 넓게 + Defender 전체 검사 (오래 걸림) |
| 3. 격리 목록 / 복구 | 치료한 항목을 원래대로 되돌리기 (되돌리면서 예외 등록 가능) |
| 4. 업데이트 | 탐지 규칙 + 위협 정보 + Defender 엔진을 지금 바로 최신화 |
| 5. 자동 검사 예약 | 매일 정해진 시간에 검사, 위험 발견 시 알림 창 |
| 6. 예외 목록 | 예외로 등록한 항목 보기 / 빼기 |

## 치료 방식
검사가 끝나면 이렇게 처리합니다.
- **묻지 않고 자동 치료**: 높음 등급 전부 + 중간 등급 중 레지스트리/자동실행 항목(시작프로그램, 프록시, 서비스, 예약 작업, Defender 예외)
- **물어봄**: 나머지 중간/낮음 항목. 번호를 입력하면 치료하고, `W번호`(예: `W2`)를 입력하면 예외로 등록해 다음부터 검사하지 않습니다.
- 치료는 지우는 게 아니라 **격리**입니다. 파일은 `Quarantine` 폴더로 옮기고 실행할 수 없게 막습니다. 레지스트리는 원래 값을 저장해 둡니다. 메뉴 3번에서 언제든 되돌릴 수 있습니다.
- 매일 자동 검사(메뉴 5)는 검사만 하고, 위험이 발견되면 알림을 띄웁니다.

## 검사 항목 (분류별)
| 분류 | 내용 |
|---|---|
| 탐지 규칙 | `rules.json` 의 규칙: 파일 / 폴더 / 레지스트리 / 서비스 / 예약 작업 / 조합(여러 조건이 동시에 있을 때만 탐지) |
| 위협 정보 | abuse.ch ThreatFox, URLhaus 의 최신 악성 도메인, IP, 파일 해시와 대조 |
| 네트워크 | DNS 기록, 현재 연결 중인 서버, 프록시 설정, hosts 파일 바꿔치기 |
| 시작프로그램 | 레지스트리 Run, 시작 폴더, 예약 작업, 서비스, IFEO 실행 가로채기, 바로가기에 숨은 옵션 |
| 스팀 | 원격 조종 통로, 스팀 폴더에 숨은 DLL, 업데이트 차단, 변조된 화면 파일, 창작마당 모드 코드 분석 |
| 위장 파일 | 사용자 폴더에 있는 윈도우 시스템 파일 이름의 파일, 최근 생긴 서명 없는 실행파일 |
| Defender | 엔진 자동 업데이트 후 검사, 실시간 보호 꺼짐, 수상한 검사 예외 |

## 최신 위협 정보 켜기 (강력 추천, 무료)
abuse.ch는 전 세계 보안 연구자들이 찾은 악성 서버와 악성 파일 목록을 매일 공개하는 비영리 프로젝트입니다.
2026년 10월부터는 무료 인증키가 있어야 받을 수 있습니다.

1. https://auth.abuse.ch 에 접속해 가입하고 로그인합니다. 구글이나 깃허브 계정으로도 됩니다.
2. **Auth-Key** 를 만들어 복사합니다.
3. `config.json` 을 메모장으로 열어 `"AbuseChAuthKey": ""` 의 따옴표 안에 붙여 넣고 저장합니다.
4. 이제 검사할 때마다 **6시간에 한 번씩** 최신 목록을 자동으로 받아 대조합니다. (`IntelUpdateHours` 로 조절)
   의심 파일은 MalwareBazaar 에도 조회합니다. 파일 자체는 보내지 않고 해시값만 보냅니다.

※ GitHub, Discord 같은 공용 사이트는 일부 악성 파일이 올라와 있어도 사이트 전체를 악성으로 판정하지 않습니다(`sharedHostingDomains`).

## 탐지 규칙 직접 추가하기
`rules.json` 의 `signatures` 에 한 줄씩 추가합니다.
```json
{ "id": "MY-001", "name": "이름", "level": "threat", "type": "file", "path": "%APPDATA%\\Evil\\evil.exe", "desc": "설명" }
{ "id": "MY-002", "name": "이름", "level": "threat", "type": "registry", "key": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "value": "*", "data": "evil\\.exe" }
{ "id": "MY-003", "name": "이름", "level": "check", "type": "combo", "all": [ { "type": "file", "path": "%STEAM%\\a.dll" }, { "type": "file", "path": "%STEAM%\\b.cfg" } ] }
```
- `level`: `threat` = 높음(자동 치료), `check` = 중간
- `type`: `file`, `directory`, `registry`, `service`, `task`, `combo`
- 경로에는 `%LOCALAPPDATA%` 같은 환경변수, `%STEAM%`(스팀 폴더), `*` 와일드카드를 쓸 수 있습니다.
- 레지스트리 규칙에는 가능하면 `value` 를 지정하세요. 없으면 키 전체가 지워집니다. 백업은 남습니다.
- 수정한 뒤 `version` 을 올리세요. (예: `2026.12.20.1`)

## 탐지 규칙도 자동 업데이트하기 (선택)
`rules.json` 을 GitHub 같은 곳에 올리고, `config.json` 의 `RulesUrl` 에 raw 주소를 넣으면 검사할 때마다 새 버전을 받아 옵니다.
예: `https://raw.githubusercontent.com/<계정>/<저장소>/main/rules.json`
예외 목록(`whitelist.json`)은 따로 저장되기 때문에 규칙이 업데이트돼도 지워지지 않습니다.

## 명령줄 옵션
```
ZeroGuard.bat -Mode quick              빠른 검사
ZeroGuard.bat -Mode full               정밀 검사
ZeroGuard.bat -Mode quick -Auto        묻지 않고 자동 치료 대상만 처리
ZeroGuard.bat -Mode quick -ReportOnly  검사와 보고서만 (치료 안 함)
ZeroGuard.bat -Mode quick -NoDefender  Defender 검사 생략 (자체 검사만, 빠름)
ZeroGuard.bat -Mode update             규칙 + 위협 정보 + 엔진 업데이트
ZeroGuard.bat -Mode restore            격리 복구
```

## 파일 구성
- `ZeroGuard.ps1`: 본체
- `ZeroGuard.bat`: 실행기 (관리자 권한으로 자동 실행)
- `rules.json`: 탐지 규칙
- `config.json`: 설정 (인증키, 업데이트 주소)
- `whitelist.json`: 예외 목록 (처음 등록할 때 생성)
- `Intel\`: 받아 온 위협 정보
- `Quarantine\`: 격리 보관함
- `Reports\`: HTML 검사 보고서
- `zeroguard.log`: 작업 기록

## 한계
- 실시간 감시는 Defender가 맡습니다. ZeroGuard는 검사 시점에 점검하는 도구입니다.
- "낮음" 등급은 정상 프로그램일 수도 있습니다. 직접 설치한 게 맞으면 `W번호` 로 예외 등록하세요.
- 탐지 규칙 구조는 국내 무료 도구들의 분류 방식을 참고했지만, 규칙과 코드는 전부 직접 작성했습니다. 다른 도구의 데이터는 들어 있지 않습니다.
