# Reverse Rosetta

인텔 맥에서 arm64 macOS 앱과 바이너리를 실행하는 툴킷

[English][en] | [한국어][ko]

> 아직 충분한 테스트를 거치지 않아 불안정합니다.

## 빌드

```bash
./build-dmg.sh
```

## 요구 사항

- Intel Mac
- macOS 13 이상
- Xcode Command Line Tools
- Rust, CMake, capstone 5.0.7, libclang

## 코드 참고

- [rebar][rebar]
- [Recask][recask]

## 라이선스

MIT

[en]: README_en.md
[ko]: README.md
[rebar]: https://github.com/OverlordDev/rebar
[recask]: https://github.com/ChrisPachulski/recask
