import AppKit

// Reverse Rosetta Manager: installs Rebar.app + Reverse Rosetta.app, stages the rebar engine,
// creates CLI links, registers with LaunchServices/Spotlight/Dock, checks GitHub for updates, and runs a self-test.

final class SetupCore {
    typealias Logger = (String) -> Void
    enum CoreError: LocalizedError {
        case message(String)
        var errorDescription: String? { switch self { case .message(let m): return m } }
    }

    private let fm = FileManager.default
    private let resources: URL
    private var supportDir: URL { fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/rebar", isDirectory: true) }
    private var engineDir: URL { supportDir.appendingPathComponent("engine", isDirectory: true) }
    private var localBin: URL { fm.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin", isDirectory: true) }

    private struct BundleIdentity: Equatable {
        let id: String
        let shortVersion: String
        let buildVersion: String
        let executable: String
    }

    init() {
        resources = Bundle.main.resourceURL ?? URL(fileURLWithPath: "/")
    }

    @discardableResult
    private func run(_ executable: String, _ arguments: [String]) throws -> (status: Int32, output: String, error: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = arguments
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:" + (env["PATH"] ?? "")
        p.environment = env
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        do { try p.run() } catch { throw CoreError.message("\(URL(fileURLWithPath: executable).lastPathComponent) 실행 실패: \(error.localizedDescription)") }
        let od = out.fileHandleForReading.readDataToEndOfFile()
        let ed = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: od, as: UTF8.self), String(decoding: ed, as: UTF8.self))
    }

    private func bundleIdentity(_ app: URL) -> BundleIdentity? {
        let plist = app.appendingPathComponent("Contents/Info.plist")
        guard let info = NSDictionary(contentsOf: plist) else { return nil }
        let id = (info["CFBundleIdentifier"] as? String) ?? ""
        let shortVersion = (info["CFBundleShortVersionString"] as? String) ?? ""
        let buildVersion = (info["CFBundleVersion"] as? String) ?? ""
        let executable = (info["CFBundleExecutable"] as? String) ?? ""
        guard !id.isEmpty, !shortVersion.isEmpty, !buildVersion.isEmpty, !executable.isEmpty else { return nil }
        return BundleIdentity(id: id, shortVersion: shortVersion, buildVersion: buildVersion, executable: executable)
    }

    private func terminateRunningApp(bundleID: String, name: String, logger: Logger, excludingPID: Int32? = nil) throws {
        let alive = {
            NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).filter {
                !$0.isTerminated && $0.processIdentifier != excludingPID
            }
        }
        if alive().isEmpty { return }
        logger("✓ 실행 중인 \(name) 종료 중")
        for app in alive() { _ = app.terminate() }
        let gracefulDeadline = Date().addingTimeInterval(3)
        while Date() < gracefulDeadline && !alive().isEmpty { Thread.sleep(forTimeInterval: 0.1) }
        if !alive().isEmpty {
            for app in alive() { _ = app.forceTerminate() }
            let forceDeadline = Date().addingTimeInterval(2)
            while Date() < forceDeadline && !alive().isEmpty { Thread.sleep(forTimeInterval: 0.1) }
        }
        guard alive().isEmpty else {
            throw CoreError.message("\(name)이(가) 실행 중이라 교체할 수 없습니다. 앱을 종료한 뒤 다시 시도하세요.")
        }
    }

    private func verifyInstalledCopy(src: URL, dst: URL, identity: BundleIdentity, expected: String) throws {
        guard let got = bundleIdentity(dst), got == identity else {
            throw CoreError.message("\(expected) 설치 검증 실패: Info.plist 버전이 페이로드와 다릅니다.")
        }
        let rels = [
            "Contents/MacOS/\(identity.executable)",
            "Contents/Resources/nativeizer/nativeizer",
        ]
        for rel in rels {
            let source = src.appendingPathComponent(rel)
            let installed = dst.appendingPathComponent(rel)
            guard fm.fileExists(atPath: source.path) else { continue }
            let cmp = try run("/usr/bin/cmp", ["-s", source.path, installed.path])
            guard cmp.status == 0 else {
                throw CoreError.message("\(expected) 설치 검증 실패: \(rel) 파일이 페이로드와 다릅니다.")
            }
        }
    }

    private struct ReleaseInfo {
        let tag: String
        let version: String
        let dmgURL: URL
        let shaURL: URL?
    }

    private func versionParts(_ raw: String) -> [Int] {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasPrefix("v") || s.hasPrefix("V") { s.removeFirst() }
        let core = s.split(separator: "-").first.map(String.init) ?? s
        var out = core.split(separator: ".").map { part -> Int in
            Int(part.prefix(while: { $0.isNumber })) ?? 0
        }
        while out.count < 3 { out.append(0) }
        return out
    }

    private func compareVersions(_ a: String, _ b: String) -> Int {
        let x = versionParts(a), y = versionParts(b)
        for i in 0..<max(x.count, y.count) {
            let xv = i < x.count ? x[i] : 0
            let yv = i < y.count ? y[i] : 0
            if xv != yv { return xv < yv ? -1 : 1 }
        }
        return 0
    }

    private func fetchLatestRelease() throws -> ReleaseInfo {
        let api = "https://api.github.com/repos/XwiGGwem/ReverseRosetta/releases?per_page=30"
        let r = try run("/usr/bin/curl", [
            "-fsSL", "--connect-timeout", "5", "--max-time", "15",
            "-H", "Accept: application/vnd.github+json",
            "-H", "User-Agent: ReverseRosettaManager",
            api,
        ])
        guard r.status == 0 else {
            throw CoreError.message("GitHub API 요청 실패: \(r.error.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        guard let data = r.output.data(using: .utf8),
              let releases = try JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            throw CoreError.message("GitHub 릴리스 응답을 해석할 수 없습니다.")
        }
        var best: ReleaseInfo?
        for rel in releases {
            if (rel["draft"] as? Bool) == true { continue }
            guard let tag = rel["tag_name"] as? String else { continue }
            let version = tag.hasPrefix("v") || tag.hasPrefix("V") ? String(tag.dropFirst()) : tag
            let assets = rel["assets"] as? [[String: Any]] ?? []
            func assetURL(_ name: String) -> URL? {
                for a in assets {
                    if (a["name"] as? String) == name,
                       let s = a["browser_download_url"] as? String,
                       let u = URL(string: s) { return u }
                }
                return nil
            }
            guard let dmg = assetURL("ReverseRosetta.dmg") else { continue }
            let info = ReleaseInfo(tag: tag, version: version, dmgURL: dmg, shaURL: assetURL("ReverseRosetta.dmg.sha256"))
            if let cur = best {
                if compareVersions(info.version, cur.version) > 0 { best = info }
            } else {
                best = info
            }
        }
        guard let best else {
            throw CoreError.message("GitHub 릴리스에서 ReverseRosetta.dmg를 찾을 수 없습니다.")
        }
        return best
    }

    private func downloadUpdate(_ rel: ReleaseInfo, into tmp: URL) throws -> URL {
        guard let shaURL = rel.shaURL else {
            throw CoreError.message("업데이트 체크섬 파일이 없습니다.")
        }
        let dmg = tmp.appendingPathComponent("ReverseRosetta.dmg")
        let dl = try run("/usr/bin/curl", [
            "-fsSL", "--connect-timeout", "15", "--max-time", "600",
            "-o", dmg.path, rel.dmgURL.absoluteString,
        ])
        guard dl.status == 0 else {
            throw CoreError.message("업데이트 다운로드 실패: \(dl.error.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        let sr = try run("/usr/bin/curl", ["-fsSL", "--connect-timeout", "10", "--max-time", "30", shaURL.absoluteString])
        guard sr.status == 0 else {
            throw CoreError.message("업데이트 체크섬 다운로드 실패: \(sr.error.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        let expected = sr.output.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" }).first.map(String.init) ?? ""
        let hr = try run("/usr/bin/shasum", ["-a", "256", dmg.path])
        let actual = hr.output.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" }).first.map(String.init) ?? ""
        guard expected.count >= 64, actual.count >= 64,
              actual.prefix(64).lowercased() == expected.prefix(64).lowercased() else {
            throw CoreError.message("업데이트 체크섬이 일치하지 않습니다.")
        }
        return dmg
    }

    private func installManagerUpdate(_ rel: ReleaseInfo, dmg: URL, logger: Logger) throws {
        let mnt = fm.temporaryDirectory.appendingPathComponent("rr-update-mnt-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: mnt, withIntermediateDirectories: true)
        defer { _ = try? run("/usr/bin/hdiutil", ["detach", "-force", mnt.path]) }
        let att = try run("/usr/bin/hdiutil", ["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", mnt.path, dmg.path])
        guard att.status == 0 else {
            throw CoreError.message("업데이트 DMG 마운트 실패: \(att.error.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        let candidateNames = ["Reverse Rosetta Manager.app", "Reverse Rosetta Installer.app"]
        var sourceApp: URL?
        for name in candidateNames {
            let p = mnt.appendingPathComponent(name, isDirectory: true)
            if fm.fileExists(atPath: p.path) { sourceApp = p; break }
        }
        guard let srcApp = sourceApp, let identity = bundleIdentity(srcApp) else {
            throw CoreError.message("업데이트 DMG에서 Reverse Rosetta Manager.app을 찾을 수 없습니다.")
        }
        guard compareVersions(identity.shortVersion, rel.version) == 0 else {
            throw CoreError.message("업데이트 앱 버전(\(identity.shortVersion))이 릴리스(\(rel.version))와 다릅니다.")
        }

        let appsDir = applicationsDirectory()
        let staged = appsDir.appendingPathComponent(".Reverse Rosetta Manager.app.staged-\(UUID().uuidString)", isDirectory: true)
        defer { if fm.fileExists(atPath: staged.path) { try? fm.removeItem(at: staged) } }
        let c = try run("/usr/bin/ditto", [srcApp.path, staged.path])
        guard c.status == 0 else {
            throw CoreError.message("업데이트 앱 복사 실패: \(c.error.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        _ = try? run("/usr/bin/xattr", ["-dr", "com.apple.quarantine", staged.path])
        try verifyInstalledCopy(src: srcApp, dst: staged, identity: identity, expected: "Reverse Rosetta Manager.app")

        try terminateRunningApp(bundleID: identity.id, name: "Reverse Rosetta Manager.app", logger: logger,
                                excludingPID: ProcessInfo.processInfo.processIdentifier)
        let dest = appsDir.appendingPathComponent("Reverse Rosetta Manager.app", isDirectory: true)
        let current = Bundle.main.bundleURL.standardizedFileURL.resolvingSymlinksInPath()
        let target = dest.standardizedFileURL.resolvingSymlinksInPath()
        if fm.fileExists(atPath: dest.path) {
            if current == target {
                let backup = appsDir.appendingPathComponent(".Reverse Rosetta Manager.app.old-\(UUID().uuidString)", isDirectory: true)
                do { try fm.moveItem(at: dest, to: backup) } catch {
                    throw CoreError.message("실행 중인 Manager 교체 실패: \(error.localizedDescription)")
                }
                do { try fm.moveItem(at: staged, to: dest) } catch {
                    try? fm.moveItem(at: backup, to: dest)
                    throw CoreError.message("업데이트 앱 설치 실패: \(error.localizedDescription)")
                }
                try? fm.removeItem(at: backup)
            } else {
                do { try fm.removeItem(at: dest) } catch {
                    throw CoreError.message("기존 Manager 교체 실패: \(error.localizedDescription)")
                }
                try fm.moveItem(at: staged, to: dest)
            }
        } else {
            try fm.moveItem(at: staged, to: dest)
        }
        try verifyInstalledCopy(src: srcApp, dst: dest, identity: identity, expected: "Reverse Rosetta Manager.app")
        let opened = try run("/usr/bin/open", ["-n", "-a", dest.path])
        guard opened.status == 0 else {
            throw CoreError.message("새 버전 실행 실패: \(opened.error.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        logger("✓ 업데이트 설치 완료: v\(identity.shortVersion)")
    }

    func checkAndInstallUpdate(logger: Logger, updateStatus: @escaping (String, Bool) -> Void) -> Bool {
        updateStatus("업데이트 확인 중…", false)
        let current = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.0.0"
        do {
            let rel = try fetchLatestRelease()
            if compareVersions(rel.version, current) <= 0 {
                updateStatus("최신 버전 (v\(current))", false)
                logger("✓ 최신 버전: v\(current)")
                return false
            }
            updateStatus("새 버전 v\(rel.version) 발견 — 설치 중…", false)
            logger("업데이트 발견: v\(current) → v\(rel.version)")
            let tmp = fm.temporaryDirectory.appendingPathComponent("rr-update-\(UUID().uuidString)", isDirectory: true)
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: tmp) }
            let dmg = try downloadUpdate(rel, into: tmp)
            try installManagerUpdate(rel, dmg: dmg, logger: logger)
            updateStatus("업데이트 설치 완료 (v\(rel.version))", false)
            return true
        } catch {
            updateStatus("업데이트 확인/설치 실패", true)
            logger("✗ 업데이트 실패: \(error.localizedDescription)")
            return false
        }
    }

    private func removeLegacyInstaller(in appsDir: URL, logger: Logger) {
        let legacy = appsDir.appendingPathComponent("Reverse Rosetta Installer.app", isDirectory: true)
        guard fm.fileExists(atPath: legacy.path) else { return }
        let current = Bundle.main.bundleURL.standardizedFileURL.resolvingSymlinksInPath()
        if legacy.standardizedFileURL.resolvingSymlinksInPath() == current { return }
        if (try? terminateRunningApp(bundleID: "dev.reverserosetta.oneclick", name: "Reverse Rosetta Installer.app", logger: logger)) != nil {
            if (try? fm.removeItem(at: legacy)) != nil { logger("✓ 기존 Reverse Rosetta Installer 정리") }
        }
    }

    private func removeLegacyInstallerApp(named name: String, in appsDir: URL, logger: Logger) {
        let legacy = appsDir.appendingPathComponent(name, isDirectory: true)
        guard fm.fileExists(atPath: legacy.path) else { return }
        let current = Bundle.main.bundleURL.standardizedFileURL.resolvingSymlinksInPath()
        if legacy.standardizedFileURL.resolvingSymlinksInPath() == current { return }
        if (try? fm.removeItem(at: legacy)) != nil { logger("✓ 기존 \(name) 정리") }
    }

    private func applicationsDirectory() -> URL {
        if fm.isWritableFile(atPath: "/Applications") { return URL(fileURLWithPath: "/Applications", isDirectory: true) }
        let u = fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications", isDirectory: true)
        try? fm.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }

    func install(logger: Logger) throws {
        let payload = resources.appendingPathComponent("payload", isDirectory: true)
        let rebarZip = payload.appendingPathComponent("Rebar.zip")
        let installerZip = payload.appendingPathComponent("ReverseRosetta.zip")
        let engineSrc = payload.appendingPathComponent("engine", isDirectory: true)
        for need in [rebarZip, installerZip] where !fm.fileExists(atPath: need.path) {
            throw CoreError.message("설치 페이로드 누락: \(need.lastPathComponent)")
        }

        let tmp = fm.temporaryDirectory.appendingPathComponent("rr-setup-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }

        let appsDir = applicationsDirectory()
        removeLegacyInstaller(in: appsDir, logger: logger)
        let rebarDest = try unpackAndInstall(zip: rebarZip, expected: "Rebar.app", into: appsDir, tmp: tmp, logger: logger)
        let installerDest = try unpackAndInstall(zip: installerZip, expected: "Reverse Rosetta.app", into: appsDir, tmp: tmp, logger: logger)
        removeLegacyInstallerApp(named: "Apple Silicon Installer.app", in: appsDir, logger: logger)

        // Engine in a stable Application Support directory (wrapped apps and CLI links depend on it).
        let rels = ["rebar", "rebar-ios", "librebar_exec.dylib", "librebar_sec.dylib",
                    "tools/rebar-wrap", "tools/rebar_wrap_shim", "tools/rebrew.py", "tools/ipa.py", "tools/rebar-wrapped-run"]
        try fm.createDirectory(at: engineDir.appendingPathComponent("tools", isDirectory: true), withIntermediateDirectories: true)
        for rel in rels {
            let s = engineSrc.appendingPathComponent(rel), d = engineDir.appendingPathComponent(rel)
            guard fm.fileExists(atPath: s.path) else { throw CoreError.message("설치 페이로드 누락: engine/\(rel)") }
            if fm.fileExists(atPath: d.path) { try? fm.removeItem(at: d) }
            try fm.copyItem(at: s, to: d)
            if !rel.hasSuffix(".dylib") { try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: d.path) }
        }
        logger("✓ 실행 엔진: ~/Library/Application Support/rebar/engine")

        // Refresh already-wrapped apps' shims (picks up GPU flags / env fixes on upgrade).
        let wrapTool = engineDir.appendingPathComponent("tools/rebar-wrap")
        if fm.fileExists(atPath: wrapTool.path) {
            let envArgs = ["REBAR_BIN=\(engineDir.appendingPathComponent("rebar").path)",
                           "REBAR_WRAP_SHIM=\(engineDir.appendingPathComponent("tools/rebar_wrap_shim").path)"]
            for folder in ["/Applications", fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path] where fm.fileExists(atPath: folder) {
                let ur = try? run("/usr/bin/env", envArgs + ["python3", "-I", wrapTool.path, "update", folder])
                if let out = ur?.output, out.contains("updated") {
                    logger("✓ 기존 래핑 앱 shim 갱신: \(folder)")
                }
            }
        }

        // CLI links (best effort; ~/.local/bin is on PATH on most developer Macs).
        try fm.createDirectory(at: localBin, withIntermediateDirectories: true)
        for (name, target) in [("rebar", "rebar"), ("rebar-ios", "rebar-ios"), ("rebar-wrap", "tools/rebar-wrap"), ("rebrew", "tools/rebrew.py")] {
            let link = localBin.appendingPathComponent(name)
            if fm.fileExists(atPath: link.path) || (try? fm.destinationOfSymbolicLink(atPath: link.path)) != nil { try? fm.removeItem(at: link) }
            try fm.createSymbolicLink(at: link, withDestinationURL: engineDir.appendingPathComponent(target))
        }
        logger("✓ CLI 링크: ~/.local/bin/{rebar, rebar-ios, rebar-wrap, rebrew}")

        // Bundled native-build presets (an arm64-only input with this bundle id is replaced by the native build).
        let nativeSrc = payload.appendingPathComponent("native-builds", isDirectory: true)
        let nativeDst = supportDir.appendingPathComponent("native-builds", isDirectory: true)
        if let items = try? fm.contentsOfDirectory(atPath: nativeSrc.path) {
            let valid = items.filter { ["dmg", "zip"].contains(($0 as NSString).pathExtension.lowercased()) }.sorted()
            if !valid.isEmpty {
                try fm.createDirectory(at: nativeDst, withIntermediateDirectories: true)
                for name in valid {
                    let s = nativeSrc.appendingPathComponent(name), d = nativeDst.appendingPathComponent(name)
                    if fm.fileExists(atPath: d.path) { try? fm.removeItem(at: d) }
                    try fm.copyItem(at: s, to: d)
                }
                logger("✓ 네이티브 빌드 프리셋: \(valid.joined(separator: ", "))")
            }
        }

        // Register with LaunchServices + Spotlight and refresh Dock/app list.
        let lsregister = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister"
        for app in [rebarDest, installerDest] {
            _ = try? run(lsregister, ["-f", app.path])
            _ = try? run("/usr/bin/mdimport", ["-i", app.path])
        }
        _ = try? run("/usr/bin/killall", ["Dock"])
        logger("✓ Spotlight·앱 목록 등록, Dock 새로고침")

        // Verify the engine's ABI converter before deploying it. A stale or broken engine
        // must never reach ~/Library/Application Support/rebar/engine.
        let abi = try run(engineDir.appendingPathComponent("rebar").path, ["--selftest-abi"])
        guard abi.status == 0, abi.output.contains("rebar abi selftest OK") else {
            throw CoreError.message("rebar ABI 자가 테스트 실패: \(abi.output.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        logger("✓ ABI 자가 테스트 통과: Swift extra-inhabitant 변환 OK")

        // Self-test: execute the bundled arm64 binary through rebar.
        let testBinary = resources.appendingPathComponent("selftest/hello_arm64")
        guard fm.isExecutableFile(atPath: testBinary.path) else { throw CoreError.message("자가 테스트 바이너리 누락") }
        let r = try run(engineDir.appendingPathComponent("rebar").path, [testBinary.path, "setup"])
        let output = r.output + r.error
        guard r.status == 0, r.output.contains("hello from arm64") else {
            throw CoreError.message("rebar 자가 테스트 실패: \(output.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        logger("✓ 자가 테스트 통과: arm64 바이너리 실행 OK")
        logger("✓ 설치 완료")
    }

    private func unpackAndInstall(zip: URL, expected: String, into appsDir: URL, tmp: URL, logger: Logger) throws -> URL {
        let unpack = tmp.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: unpack, withIntermediateDirectories: true)
        let r = try run("/usr/bin/ditto", ["-x", "-k", zip.path, unpack.path])
        guard r.status == 0 else { throw CoreError.message("\(zip.lastPathComponent) 압축 해제 실패: \(r.error.trimmingCharacters(in: .whitespacesAndNewlines))") }
        let src = unpack.appendingPathComponent(expected, isDirectory: true)
        guard fm.fileExists(atPath: src.path) else { throw CoreError.message("\(zip.lastPathComponent) 안에 \(expected)가 없습니다.") }
        guard let identity = bundleIdentity(src) else {
            throw CoreError.message("\(expected)의 Info.plist 버전 정보를 읽을 수 없습니다.")
        }

        // Prepare the replacement in place before touching the existing app. If staging or
        // termination fails, the user's current installation remains untouched.
        let staged = appsDir.appendingPathComponent(".\(expected).staged-\(UUID().uuidString)", isDirectory: true)
        defer { if fm.fileExists(atPath: staged.path) { try? fm.removeItem(at: staged) } }
        let c = try run("/usr/bin/ditto", [src.path, staged.path])
        guard c.status == 0 else { throw CoreError.message("\(expected) 복사 실패: \(c.error.trimmingCharacters(in: .whitespacesAndNewlines))") }
        _ = try? run("/usr/bin/xattr", ["-dr", "com.apple.quarantine", staged.path])
        try verifyInstalledCopy(src: src, dst: staged, identity: identity, expected: expected)

        try terminateRunningApp(bundleID: identity.id, name: expected, logger: logger)
        let dest = appsDir.appendingPathComponent(expected, isDirectory: true)
        if fm.fileExists(atPath: dest.path) {
            do { try fm.removeItem(at: dest) } catch {
                throw CoreError.message("\(expected)을(를) 교체할 수 없습니다. 실행 중이면 종료 후 다시 시도하세요. (\(error.localizedDescription))")
            }
        }
        do { try fm.moveItem(at: staged, to: dest) } catch {
            throw CoreError.message("\(expected)을(를) 설치 위치로 이동할 수 없습니다: \(error.localizedDescription)")
        }
        try verifyInstalledCopy(src: src, dst: dest, identity: identity, expected: expected)
        logger("✓ 설치: \(dest.path) (v\(identity.shortVersion) build \(identity.buildVersion))")
        return dest
    }

    func openInstallerApp(logger: Logger) {
        let appsDir = applicationsDirectory()
        let app = appsDir.appendingPathComponent("Reverse Rosetta.app", isDirectory: true)
        guard fm.fileExists(atPath: app.path) else { return }
        if let id = bundleIdentity(app)?.id {
            let running = NSRunningApplication.runningApplications(withBundleIdentifier: id).filter { !$0.isTerminated }
            if let existing = running.first(where: { $0.bundleURL?.resolvingSymlinksInPath().standardizedFileURL == app.resolvingSymlinksInPath().standardizedFileURL }) {
                existing.activate(options: [.activateAllWindows])
                logger("Reverse Rosetta를 활성화했습니다.")
                return
            }
        }
        _ = try? run("/usr/bin/open", ["-n", "-a", app.path])
        logger("Reverse Rosetta를 열었습니다.")
    }
}

final class SetupDelegate: NSObject, NSApplicationDelegate {
    private let core = SetupCore()
    private var window: NSWindow!
    private var button: NSButton!
    private var statusLabel: NSTextField!
    private var updateLabel: NSTextField!
    private var logView: NSTextView!
    private var spinner: NSProgressIndicator!
    private var busy = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMenu()
        buildWindow()
        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.async { [weak self] in self?.startInstall() }
    }

    private func buildMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem(); main.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(NSMenuItem(title: "Reverse Rosetta Manager 종료", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        appItem.submenu = appMenu
        NSApp.mainMenu = main
    }

    private func label(_ text: String, size: CGFloat, weight: NSFont.Weight = .regular, color: NSColor = .labelColor, align: NSTextAlignment = .center) -> NSTextField {
        let l = NSTextField(labelWithString: text)
        l.font = NSFont.systemFont(ofSize: size, weight: weight)
        l.textColor = color
        l.alignment = align
        l.maximumNumberOfLines = 0
        l.lineBreakMode = .byWordWrapping
        return l
    }

    private func buildWindow() {
        let W: CGFloat = 520, H: CGFloat = 400
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: W, height: H), styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Reverse Rosetta Manager"
        window.isReleasedWhenClosed = false
        window.center()
        let content = NSView(frame: NSRect(x: 0, y: 0, width: W, height: H))
        window.contentView = content

        let icon = NSImageView()
        icon.image = NSApp.applicationIconImage
        icon.translatesAutoresizingMaskIntoConstraints = false
        icon.widthAnchor.constraint(equalToConstant: 64).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 64).isActive = true

        let title = label("Reverse Rosetta Manager", size: 21, weight: .bold)
        updateLabel = label("", size: 12, weight: .medium, color: .secondaryLabelColor)

        spinner = NSProgressIndicator()
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isIndeterminate = true
        spinner.isHidden = true
        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.widthAnchor.constraint(equalToConstant: 16).isActive = true
        spinner.heightAnchor.constraint(equalToConstant: 16).isActive = true

        statusLabel = label("", size: 12, weight: .medium)
        let statusRow = NSStackView(views: [spinner, statusLabel])
        statusRow.orientation = .horizontal
        statusRow.alignment = .centerY
        statusRow.spacing = 8

        logView = NSTextView(frame: NSRect(x: 0, y: 0, width: 460, height: 190))
        logView.isEditable = false
        logView.drawsBackground = true
        logView.backgroundColor = .textBackgroundColor
        logView.textColor = .labelColor
        logView.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        logView.textContainerInset = NSSize(width: 8, height: 8)
        logView.isVerticallyResizable = true
        logView.textContainer?.widthTracksTextView = true
        let scroll = NSScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.documentView = logView
        scroll.widthAnchor.constraint(equalToConstant: 480).isActive = true
        scroll.heightAnchor.constraint(equalToConstant: 190).isActive = true

        button = NSButton(title: "다시 시도", target: self, action: #selector(startInstall))
        button.bezelStyle = .rounded
        button.controlSize = .regular
        button.isHidden = true

        let stack = NSStackView(views: [icon, title, updateLabel, statusRow, scroll, button])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: content.centerXAnchor),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 18),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -14),
        ])
        logView.frame = NSRect(x: 0, y: 0, width: 465, height: 185)
        window.makeKeyAndOrderFront(nil)
    }

    private func appendLog(_ line: String) {
        if let storage = logView.textStorage {
            storage.append(NSAttributedString(string: line + "\n", attributes: [
                .font: NSFont.monospacedSystemFont(ofSize: 12, weight: .regular),
                .foregroundColor: NSColor.labelColor,
            ]))
        }
        logView.scrollToEndOfDocument(nil)
    }

    @objc private func startInstall() {
        guard !busy else { return }
        busy = true
        button.isHidden = true
        button.isEnabled = false
        updateLabel.stringValue = ""
        updateLabel.textColor = .secondaryLabelColor
        statusLabel.stringValue = "설치 준비 중…"
        statusLabel.textColor = .labelColor
        spinner.isHidden = false
        spinner.startAnimation(nil)
        appendLog("── 시작")
        let core = self.core
        DispatchQueue.global(qos: .userInitiated).async {
            let updated = core.checkAndInstallUpdate(
                logger: { line in DispatchQueue.main.async { self.appendLog(line) } },
                updateStatus: { text, isError in
                    DispatchQueue.main.async {
                        self.updateLabel.stringValue = text
                        self.updateLabel.textColor = isError ? .systemRed : .secondaryLabelColor
                    }
                }
            )
            if updated {
                DispatchQueue.main.async {
                    self.busy = false
                    self.spinner.stopAnimation(nil)
                    self.spinner.isHidden = true
                    self.statusLabel.stringValue = "업데이트 완료"
                    self.statusLabel.textColor = .systemGreen
                    NSApp.terminate(nil)
                }
                return
            }
            DispatchQueue.main.async {
                self.statusLabel.stringValue = "설치 중…"
            }
            var failure: String?
            do {
                try core.install { line in DispatchQueue.main.async { self.appendLog(line) } }
            } catch {
                failure = error.localizedDescription
            }
            DispatchQueue.main.async {
                self.busy = false
                self.spinner.stopAnimation(nil)
                self.spinner.isHidden = true
                if let failure {
                    self.button.title = "다시 시도"
                    self.button.isHidden = false
                    self.button.isEnabled = true
                    self.statusLabel.stringValue = "설치 실패"
                    self.statusLabel.textColor = .systemRed
                    self.appendLog("✗ 오류: \(failure)")
                } else {
                    self.statusLabel.stringValue = "설치 완료"
                    self.statusLabel.textColor = .systemGreen
                    core.openInstallerApp { line in DispatchQueue.main.async { self.appendLog(line) } }
                }
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

// Headless mode for verification: ReverseRosettaManager --install [--open]
let args = CommandLine.arguments
if args.contains("--install") {
    let core = SetupCore()
    do {
        try core.install { line in print(line); fflush(stdout) }
        if args.contains("--open") { core.openInstallerApp { line in print(line); fflush(stdout) } }
        exit(0)
    } catch {
        fputs("ERROR: \(error.localizedDescription)\n", stderr)
        exit(1)
    }
}

let app = NSApplication.shared
let delegate = SetupDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
