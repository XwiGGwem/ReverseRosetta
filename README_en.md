# Reverse Rosetta

Toolkit for running arm64 macOS apps and binaries on Intel Macs

[English][en] | [한국어][ko] | [Download][releases]

> This project is unstable because it has not been sufficiently tested yet.

## Mode comparison

| Item | Live translation | Native translation |
| --- | --- | --- |
| Conversion time | At runtime | At install time |
| Install speed | Fast | Slow |
| Runtime speed | Slow | Fast |
| Executable | Keeps arm64 original | Converts to native x86_64 |
| Translator | rebar engine | nativeizer and clang |
| Runtime translation cost | Yes | No |
| Signing | Ad hoc | Ad hoc |

## How it works

Intel Macs cannot execute arm64 instructions directly. When installing an app, Reverse Rosetta bypasses this limitation with live translation or native translation.

### Live translation

1. Keeps the arm64 executable.
2. Adds an x86_64 loader to create a universal executable.
3. At launch the x86_64 loader loads the rebar engine.
4. rebar translates arm64 instructions while the app runs.
5. rebar bridges arm64 system library calls.

### Native translation

1. Analyzes Mach-O images and architecture.
2. Reads symbols, Objective-C and Swift metadata, and function boundaries.
3. Translates AArch64 instructions into C code.
4. Connects Swift runtime calls and Swift and Objective-C bridges through a signature database and ABI bridges.
5. Compiles and links the generated C code with clang.
6. Replaces the executable in the bundle and signs it.

For stripped binaries without function starts, restores function boundaries from unwind data, method lists, relocation and metadata references, and call targets.

### Install flow

1. Drag an app onto the install screen or click to choose it.
2. Checks the executable structure and architecture.
3. Live mode performs rebar wrapping and signing.
4. Native mode performs function translation, C compilation, and linking.
5. Copies the finished app to /Applications.
6. Registers it with LaunchServices and Spotlight and launches it.

The installer shows progress, an estimated time, and stage logs during installation.

## Limitations

- Ad hoc signing: Both modes sign the result ad hoc, so features that require a Developer ID signature, Team ID, or hardened runtime remain limited.
- Live translation: Adds runtime translation cost and requires rebar bridging for arm64 system libraries.
- Native translation: Takes time for analysis and compilation, and an empty signature cache can add several minutes on the first run.

## Test performance

| Item | Result |
| --- | --- |
| Instruction parity | 16,746 real binary instructions and 5,432 micro instructions matched the reference implementation exactly |
| Function signature parity | 124/124 functions matched |
| Native translation output parity | Generated C code, report logs, translated output size, and execution output matched the reference implementation across multiple arm64 binaries and libraries |
| Large binary host refresh | Linking 9,412 objects produced the same size as the reference implementation |
| Translation, compilation, and linking time | About 30 seconds for a binary with about 380,000 instructions with a warm signature cache. First runs with an empty cache can take several minutes |
| Installer UI verification | Progress and estimated time updates and post-install launch behavior were verified in both live and native modes |

## Build

```bash
./build-dmg.sh
```

## Requirements

- Intel Mac
- macOS 13 or later
- Xcode Command Line Tools
- Rust (clang/libclang are provided by the Command Line Tools)

## Code references

- [rebar][rebar]
- [Recask][recask]

## License

MIT

[en]: README_en.md
[ko]: README.md
[releases]: https://github.com/XwiGGwem/ReverseRosetta/releases
[rebar]: https://github.com/OverlordDev/rebar
[recask]: https://github.com/ChrisPachulski/recask
