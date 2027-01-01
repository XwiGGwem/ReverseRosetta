# Reverse Rosetta

인텔 맥에서 arm64 macOS 앱과 바이너리를 실행하는 툴킷

[English][en] | [한국어][ko] | [다운로드][releases]

> 아직 충분한 테스트를 거치지 않아 불안정합니다.

## 모드 비교

| 항목 | 실시간 번역 | 네이티브 번역 |
| --- | --- | --- |
| 변환 시점 | 실행 중 | 설치 중 |
| 설치 속도 | 빠름 | 느림 |
| 실행 속도 | 느림 | 빠름 |
| 실행 파일 | arm64 원본 유지 | x86_64 네이티브로 변환 |
| 번역 주체 | rebar 엔진 | nativeizer와 clang |
| 실행 중 번역 비용 | 있음 | 없음 |
| 서명 | ad-hoc | ad-hoc |

## 작동 원리

인텔 맥은 arm64 명령어를 직접 실행하지 못합니다. Reverse Rosetta는 앱을 설치할 때 두 방식 중 하나로 arm64 코드를 실행 가능한 형태로 바꿉니다.

### 실시간 번역

1. arm64 실행 파일을 그대로 보관합니다.
2. x86_64 로더를 합쳐 Universal 실행 파일을 만듭니다.
3. 실행 시 x86_64 로더가 rebar 엔진을 불러옵니다.
4. rebar가 arm64 명령어를 실행 중에 번역합니다.
5. arm64 시스템 라이브러리 호출은 rebar가 중계합니다.

### 네이티브 번역

1. Mach-O 이미지와 아키텍처를 분석합니다.
2. 심볼, Objective-C와 Swift 메타데이터, 함수 경계를 읽습니다.
3. AArch64 명령어를 C 코드로 변환합니다.
4. Swift 런타임 호출과 Swift 및 Objective-C 브리지를 시그니처 DB와 ABI 브리지로 연결합니다.
5. clang으로 x86_64 코드를 컴파일하고 링크합니다.
6. 번들에 네이티브 실행 파일을 넣고 서명합니다.

함수 시작 정보가 없는 스트립드 바이너리는 예외 정보, 메서드 목록, 재배치와 메타데이터 참조, 호출 대상으로 함수 경계를 복원합니다.

### 설치 흐름

1. 앱을 설치 화면에 끌어다 놓거나 클릭해 선택합니다.
2. 실행 파일 구조와 아키텍처를 확인합니다.
3. 실시간 번역은 rebar 래핑과 서명을 수행합니다.
4. 네이티브 번역은 함수 번역과 C 컴파일, 링크를 수행합니다.
5. 완료된 앱을 /Applications에 복사합니다.
6. LaunchServices와 Spotlight에 등록하고 실행합니다.

설치 중에는 진행률, 예상 시간, 단계별 로그를 표시합니다.

## 제한 사항

- ad-hoc 서명: 두 모드 모두 결과 앱을 ad-hoc 서명하므로 Developer ID 서명, Team ID, 하드닝 런타임이 필요한 기능은 제한됩니다.
- 실시간 번역: 실행 중 번역 비용과 arm64 시스템 라이브러리 중계가 필요합니다.
- 네이티브 번역: 설치 중 분석과 컴파일에 시간이 걸리고 시그니처 캐시가 비어 있으면 수 분이 걸릴 수 있습니다.

## 테스트 성능

| 항목 | 결과 |
| --- | --- |
| 명령어 파리티 | 실제 바이너리 명령어 16,746개와 마이크로 명령어 5,432개 exact 일치 |
| 함수 시그니처 파리티 | 124/124 함수 일치 |
| 네이티브 번역 생성물 파리티 | 여러 arm64 바이너리와 라이브러리에서 생성 C 코드, 보고서 로그, 번역 결과 크기와 실행 출력이 기준 구현과 일치 |
| 대형 바이너리 호스트 갱신 | 9,412개 오브젝트 링크 결과가 기준 구현과 같은 크기로 생성됨 |
| 번역·컴파일·링크 시간 | 약 38만 명령어 규모 바이너리에서 시그니처 캐시가 준비된 상태 기준 약 30초대. 캐시가 빈 첫 실행은 수 분 소요 |
| 설치 UI 검증 | 실시간 번역과 네이티브 번역 모두에서 진행률과 예상 시간 갱신, 완료 후 실행 동작 확인 |

## 빌드

```bash
./build-dmg.sh
```

## 요구 사항

- Intel Mac
- macOS 13 이상
- Xcode Command Line Tools
- Rust (clang/libclang are provided by the Command Line Tools)

## 코드 참고

- [rebar][rebar]
- [Recask][recask]

## 라이선스

MIT

[en]: README_en.md
[ko]: README.md
[releases]: https://github.com/XwiGGwem/ReverseRosetta/releases
[rebar]: https://github.com/OverlordDev/rebar
[recask]: https://github.com/ChrisPachulski/recask
