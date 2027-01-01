import Foundation

enum TranslationMode: String {
    case live
    case native
}

struct InstallOutcome {
    let installedApp: URL
    let wrapped: Bool
    let architecture: String
}

/// Installs an arm64-only macOS app from a dragged .app / .dmg / .zip:
/// copy to /Applications, wrap with rebar, register with LaunchServices + Spotlight, then launch.
final class InstallerCore {
    typealias Logger = (String) -> Void

    enum Failure: LocalizedError {
        case message(String)
        var errorDescription: String? {
            switch self {
            case .message(let m): return m
            }
        }
    }

    private let fm = FileManager.default
    let appsDirectory: URL

    init() {
        if fm.isWritableFile(atPath: "/Applications") {
            appsDirectory = URL(fileURLWithPath: "/Applications", isDirectory: true)
        } else {
            let u = fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications", isDirectory: true)
            try? fm.createDirectory(at: u, withIntermediateDirectories: true)
            appsDirectory = u
        }
    }

    var supportDirectory: URL {
        fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/rebar", isDirectory: true)
    }
    var engineDirectory: URL { supportDirectory.appendingPathComponent("engine", isDirectory: true) }
    var nativeBuildsDirectory: URL { supportDirectory.appendingPathComponent("native-builds", isDirectory: true) }
    var nativeizerDirectory: URL { supportDirectory.appendingPathComponent("nativeizer", isDirectory: true) }

    @discardableResult
    private func run(_ executable: String, _ arguments: [String], environment extra: [String: String] = [:]) throws -> (status: Int32, output: String, error: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = arguments
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:" + (env["PATH"] ?? "")
        for (k, v) in extra { env[k] = v }
        p.environment = env
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        do {
            try p.run()
        } catch {
            throw Failure.message("\(URL(fileURLWithPath: executable).lastPathComponent) 실행 실패: \(error.localizedDescription)")
        }
        let od = out.fileHandleForReading.readDataToEndOfFile()
        let ed = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: od, as: UTF8.self), String(decoding: ed, as: UTF8.self))
    }

    private func parseProgressLine(_ line: String) -> (Double, String)? {
        let prefix = "[progress] "
        guard line.hasPrefix(prefix) else { return nil }
        let rest = line.dropFirst(prefix.count)
        guard let bar = rest.firstIndex(of: "|"), let pct = Double(rest[..<bar]) else { return nil }
        return (pct / 100.0, String(rest[rest.index(after: bar)...]))
    }

    private func runStreaming(_ executable: String, _ arguments: [String], environment extra: [String: String] = [:], onProgress: @escaping (Double, String) -> Void) throws -> (status: Int32, output: String, error: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = arguments
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:" + (env["PATH"] ?? "")
        for (k, v) in extra { env[k] = v }
        p.environment = env
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        do {
            try p.run()
        } catch {
            throw Failure.message("\(URL(fileURLWithPath: executable).lastPathComponent) 실행 실패: \(error.localizedDescription)")
        }
        let lock = NSLock()
        var outLines: [String] = []
        var errLines: [String] = []
        let group = DispatchGroup()
        func drain(_ fh: FileHandle, isErr: Bool) {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                var buffer = Data()
                while true {
                    let data = fh.availableData
                    if data.isEmpty { break }
                    buffer.append(data)
                    while let nl = buffer.firstIndex(of: 0x0A) {
                        var lineData = buffer.subdata(in: 0..<nl)
                        if lineData.last == 0x0D { lineData.removeLast() }
                        buffer.removeSubrange(0...nl)
                        let line = String(decoding: lineData, as: UTF8.self)
                        if isErr, let prog = self.parseProgressLine(line) {
                            onProgress(prog.0, prog.1)
                        } else {
                            lock.lock()
                            if isErr { errLines.append(line) } else { outLines.append(line) }
                            lock.unlock()
                        }
                    }
                }
                if !buffer.isEmpty {
                    let line = String(decoding: buffer, as: UTF8.self)
                    lock.lock()
                    if isErr { errLines.append(line) } else { outLines.append(line) }
                    lock.unlock()
                }
                group.leave()
            }
        }
        drain(out.fileHandleForReading, isErr: false)
        drain(err.fileHandleForReading, isErr: true)
        p.waitUntilExit()
        group.wait()
        lock.lock()
        let o = outLines.joined(separator: "\n")
        let e = errLines.joined(separator: "\n")
        lock.unlock()
        return (p.terminationStatus, o, e)
    }

    private func mainExecutable(of app: URL) throws -> URL {
        let info = app.appendingPathComponent("Contents/Info.plist")
        guard let data = try? Data(contentsOf: info),
              let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
              let exe = plist["CFBundleExecutable"] as? String, !exe.isEmpty else {
            throw Failure.message("\(app.lastPathComponent): 올바른 macOS 앱 번들이 아닙니다.")
        }
        let u = app.appendingPathComponent("Contents/MacOS/\(exe)")
        guard fm.isExecutableFile(atPath: u.path) else {
            throw Failure.message("\(app.lastPathComponent): 실행 파일을 찾을 수 없습니다.")
        }
        return u
    }

    private func architectures(of executable: URL) -> [String] {
        guard let r = try? run("/usr/bin/lipo", ["-archs", executable.path]), r.status == 0 else { return [] }
        return r.output.split(whereSeparator: { $0 == " " || $0 == "\n" || $0 == "\t" }).map(String.init)
    }

    private func isWrapped(_ executable: URL) -> Bool {
        guard let fh = try? FileHandle(forReadingFrom: executable) else { return false }
        defer { try? fh.close() }
        let data = (try? fh.read(upToCount: 1 << 20)) ?? Data()
        return data.range(of: Data("REBAR-WRAPPED-1".utf8)) != nil
    }

    private func thinArm64Template(_ app: URL, executableName: String, workRoot: URL) throws -> URL {
        let copy = workRoot.appendingPathComponent("template-\(app.lastPathComponent)", isDirectory: true)
        let c = try run("/usr/bin/ditto", [app.path, copy.path])
        guard c.status == 0 else {
            throw Failure.message("번역 템플릿 복사 실패: \(c.error.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        let dstExe = copy.appendingPathComponent("Contents/MacOS/\(executableName)")
        let tmpExe = workRoot.appendingPathComponent("thin-\(UUID().uuidString)")
        let l = try run("/usr/bin/lipo", ["-thin", "arm64", dstExe.path, "-output", tmpExe.path])
        guard l.status == 0 else {
            throw Failure.message("arm64 슬라이스 추출 실패: \((l.output + l.error).trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        if fm.fileExists(atPath: dstExe.path) { try? fm.removeItem(at: dstExe) }
        try fm.moveItem(at: tmpExe, to: dstExe)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dstExe.path)
        return copy
    }

    private func prepareNativeizerRuntime(logger: Logger) throws -> (binary: URL, environment: [String: String]) {
        guard let res = Bundle.main.resourceURL else { throw Failure.message("설치기 리소스를 찾을 수 없습니다.") }
        let root = res.appendingPathComponent("nativeizer", isDirectory: true)
        let binary = root.appendingPathComponent("nativeizer")
        let bundledSbt = root.appendingPathComponent("sbt", isDirectory: true)
        let guestrt = root.appendingPathComponent("guestrt/lib", isDirectory: true)
        let capstone = root.appendingPathComponent("lib/libcapstone.dylib")
        let libclang = root.appendingPathComponent("lib/libclang.dylib")
        guard fm.isExecutableFile(atPath: binary.path) else {
            throw Failure.message("설치기에 네이티브 번역기가 없습니다")
        }
        for (label, url) in [("sbt", bundledSbt), ("guestrt", guestrt), ("libcapstone", capstone), ("libclang", libclang)] {
            guard fm.fileExists(atPath: url.path) else {
                throw Failure.message("네이티브 번역기 리소스 누락: \(label)")
            }
        }
        let dstSbt = nativeizerDirectory.appendingPathComponent("sbt", isDirectory: true)
        try fm.createDirectory(at: nativeizerDirectory, withIntermediateDirectories: true)
        let cp = try run("/usr/bin/ditto", [bundledSbt.path, dstSbt.path])
        guard cp.status == 0 else {
            throw Failure.message("네이티브 번역기 리소스 복사 실패: \(cp.error.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        let env = [
            "GDYLD_SBT_DIR": dstSbt.path,
            "GDYLD_GUESTRT": guestrt.path,
            "GDYLD_LIBCAPSTONE": capstone.path,
            "GDYLD_LIBCLANG": libclang.path,
        ]
        logger("네이티브 번역기 준비 완료")
        return (binary, env)
    }

    private func translateToNative(_ sourceApp: URL, progress: ((Double) -> Void)?, logger: @escaping Logger) throws -> (appURL: URL, cleanup: () -> Void) {
        let workRoot = fm.temporaryDirectory.appendingPathComponent("rr-nativeizer-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: workRoot, withIntermediateDirectories: true)
        let cleanup: () -> Void = { try? self.fm.removeItem(at: workRoot) }
        do {
            let exeURL = try mainExecutable(of: sourceApp)
            let exeName = exeURL.lastPathComponent
            let archs = architectures(of: exeURL)
            var template = sourceApp
            if isWrapped(exeURL) || (archs.contains("x86_64") && archs.contains { $0 == "arm64" || $0 == "arm64e" }) {
                template = try thinArm64Template(sourceApp, executableName: exeName, workRoot: workRoot)
            }
            let templateExe = template.appendingPathComponent("Contents/MacOS/\(exeName)")
            let runtime = try prepareNativeizerRuntime(logger: logger)
            let nzWork = workRoot.appendingPathComponent("work", isDirectory: true)
            try fm.createDirectory(at: nzWork, withIntermediateDirectories: true)
            logger("네이티브 번역 시작: \(sourceApp.lastPathComponent)")
            let started = Date()
            var env = runtime.environment
            env["NATIVEIZER_PROGRESS"] = "1"
            let r = try runStreaming(runtime.binary.path,
                                     ["translate", templateExe.path, nzWork.path, "--ui-guard-off", "--scan-bundle"],
                                     environment: env,
                                     onProgress: { fraction, message in
                                         logger(message)
                                         progress?(fraction)
                                     })
            let outText = r.output.trimmingCharacters(in: .whitespacesAndNewlines)
            if r.status != 0 {
                let detail = [r.error, outText].filter { !$0.isEmpty }.joined(separator: "\n")
                throw Failure.message("네이티브 번역 실패: \(String(detail.suffix(1200)))")
            }
            if let last = outText.split(separator: "\n").last {
                logger(String(last))
            }
            let translated = nzWork.appendingPathComponent("translated")
            guard fm.isExecutableFile(atPath: translated.path) else {
                throw Failure.message("네이티브 번역 결과가 없습니다")
            }
            let images = ((try? fm.contentsOfDirectory(atPath: nzWork.path)) ?? [])
                .filter { $0.hasPrefix("image") && $0.hasSuffix(".bin") }
            guard !images.isEmpty else { throw Failure.message("네이티브 번역 이미지가 없습니다") }

            let outDir = workRoot.appendingPathComponent("out", isDirectory: true)
            try fm.createDirectory(at: outDir, withIntermediateDirectories: true)
            let outApp = outDir.appendingPathComponent(sourceApp.lastPathComponent, isDirectory: true)
            let cp = try run("/usr/bin/ditto", [template.path, outApp.path])
            guard cp.status == 0 else {
                throw Failure.message("번역 앱 복사 실패: \(cp.error.trimmingCharacters(in: .whitespacesAndNewlines))")
            }
            let dstExe = outApp.appendingPathComponent("Contents/MacOS/\(exeName)")
            if fm.fileExists(atPath: dstExe.path) { try? fm.removeItem(at: dstExe) }
            try fm.copyItem(at: translated, to: dstExe)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dstExe.path)
            let recask = outApp.appendingPathComponent("Contents/Resources/recask", isDirectory: true)
            if fm.fileExists(atPath: recask.path) { try? fm.removeItem(at: recask) }
            try fm.createDirectory(at: recask, withIntermediateDirectories: true)
            for img in images {
                let s = nzWork.appendingPathComponent(img), d = recask.appendingPathComponent(img)
                if fm.fileExists(atPath: d.path) { try? fm.removeItem(at: d) }
                try fm.copyItem(at: s, to: d)
            }
            let sign = try run("/usr/bin/codesign", ["--force", "--deep", "--sign", "-", outApp.path])
            guard sign.status == 0 else {
                throw Failure.message("번역 앱 서명 실패: \((sign.output + sign.error).trimmingCharacters(in: .whitespacesAndNewlines))")
            }
            let verify = try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", outApp.path])
            guard verify.status == 0 else {
                throw Failure.message("번역 앱 서명 검증 실패: \((verify.output + verify.error).trimmingCharacters(in: .whitespacesAndNewlines))")
            }
            let elapsed = String(format: "%.1f", Date().timeIntervalSince(started))
            progress?(1.0)
            logger("네이티브 번역 완료: \(outApp.lastPathComponent) \(elapsed)s")
            return (outApp, cleanup)
        } catch {
            cleanup()
            throw error
        }
    }

    private func bundleInfo(of app: URL) -> (id: String, version: String, name: String) {
        let info = app.appendingPathComponent("Contents/Info.plist")
        guard let data = try? Data(contentsOf: info),
              let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any] else { return ("", "", app.deletingPathExtension().lastPathComponent) }
        let name = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String) ?? app.deletingPathExtension().lastPathComponent
        return ((plist["CFBundleIdentifier"] as? String) ?? "", (plist["CFBundleShortVersionString"] as? String) ?? "", name)
    }

    private func versionAtLeast(_ a: String, _ b: String) -> Bool {
        let pa = a.split(whereSeparator: { $0 == "." || $0 == "-" }).map { Int($0.prefix(while: { $0.isNumber })) ?? 0 }
        let pb = b.split(whereSeparator: { $0 == "." || $0 == "-" }).map { Int($0.prefix(while: { $0.isNumber })) ?? 0 }
        for i in 0..<max(pa.count, pb.count) {
            let x = i < pa.count ? pa[i] : 0, y = i < pb.count ? pb[i] : 0
            if x != y { return x > y }
        }
        return true
    }

    /// A native x86_64/Universal build placed at ~/Library/Application Support/rebar/native-builds/<bundle-id>.{dmg,zip,app}
    /// takes priority over wrapping an arm64-only app (for apps whose services/signature need a native build).
    private func nativeOverride(for bundleID: String) -> URL? {
        guard !bundleID.isEmpty, bundleID.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else { return nil }
        // User support folder first, then the preset built into Apple Silicon Installer.app itself
        // (so deleting Application Support/rebar/native-builds cannot re-break TailRemote-style apps).
        var dirs: [URL] = [nativeBuildsDirectory]
        if let res = Bundle.main.resourceURL { dirs.append(res.appendingPathComponent("native-builds", isDirectory: true)) }
        for dir in dirs {
            for ext in ["dmg", "zip", "app"] {
                let u = dir.appendingPathComponent("\(bundleID).\(ext)")
                if fm.fileExists(atPath: u.path) { return u }
            }
        }
        return nil
    }

    private struct RiskReport { var warnings: [String] = [] }

    private func entitlements(of app: URL) -> String {
        guard let r = try? run("/usr/bin/codesign", ["-d", "--entitlements", ":-", app.path]) else { return "" }
        return r.output + r.error
    }

    private func analyze(app: URL) -> RiskReport {
        var risk = RiskReport()
        let componentDirs: [(String, String)] = [
            ("Contents/Library/LaunchDaemons", "LaunchDaemons"),
            ("Contents/Library/LaunchAgents", "LaunchAgents"),
            ("Contents/Library/LaunchServices", "SMJobBless LaunchServices"),
            ("Contents/Library/PrivilegedHelperTools", "PrivilegedHelperTools"),
            ("Contents/Library/LoginItems", "LoginItems"),
            ("Contents/Library/SystemExtensions", "SystemExtensions"),
            ("Contents/XPCServices", "XPCServices"),
            ("Contents/Extensions", "Extensions"),
        ]
        var components: [String] = []
        for (rel, label) in componentDirs {
            let p = app.appendingPathComponent(rel)
            if let items = try? fm.contentsOfDirectory(atPath: p.path), items.contains(where: { !$0.hasPrefix(".") }) {
                components.append(label)
            }
        }
        if !components.isEmpty {
            risk.warnings.append("내장 구성요소: \(components.joined(separator: ", ")) — 래핑은 진행하지만 launchd/SMAppService/확장/헬퍼는 공식 서명과 네이티브 실행이 필요해 동작하지 않을 수 있습니다. 앱 본체는 실행됩니다.")
        }
        let info = app.appendingPathComponent("Contents/Info.plist")
        if let data = try? Data(contentsOf: info),
           let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
           let priv = plist["SMPrivilegedExecutables"] as? [String: Any], !priv.isEmpty {
            risk.warnings.append("SMPrivilegedExecutables 포함 — 권한 도우미는 ad-hoc 래핑 후 동작하지 않을 수 있습니다.")
        }
        let ent = entitlements(of: app)
        let hardEnt = ["com.apple.developer.system-extension.install", "com.apple.developer.networking.networkextension", "com.apple.developer.endpoint-security.client", "com.apple.developer.driverkit", "com.apple.developer.hypervisor"]
        let foundHard = hardEnt.filter { ent.contains($0) }
        if !foundHard.isEmpty {
            risk.warnings.append("내장 권한: \(foundHard.joined(separator: ", ")) — ad-hoc 래핑 후 해당 기능은 동작하지 않을 수 있습니다.")
        }

        if let sig = try? run("/usr/bin/codesign", ["-dvv", app.path]) {
            let text = sig.output + sig.error
            let authorities = text.split(separator: "\n").filter { $0.hasPrefix("Authority=") }.map { String($0.dropFirst("Authority=".count)) }
            if let a = authorities.first {
                risk.warnings.append("공식 서명 \(a)이 ad-hoc 서명으로 바뀝니다. 자동 업데이트·키체인/iCloud/App Group·TCC 권한이 깨지거나 다시 허용해야 할 수 있습니다.")
            }
        }
        let softEnt = ["com.apple.security.app-sandbox", "com.apple.security.application-groups", "keychain-access-groups", "com.apple.developer.icloud", "com.apple.developer.ubiquity", "aps-environment", "com.apple.developer.associated-domains"]
        let foundEnt = softEnt.filter { ent.contains($0) }
        if !foundEnt.isEmpty { risk.warnings.append("서명에 묶인 권한: \(foundEnt.joined(separator: ", ")) — ad-hoc 래핑 후 해당 기능이 제한될 수 있습니다.") }
        for fw in ["Sparkle.framework", "Squirrel.framework"] {
            if fm.fileExists(atPath: app.appendingPathComponent("Contents/Frameworks/\(fw)").path) {
                risk.warnings.append("자동 업데이트 구성요소: \(fw) — ad-hoc 래핑 후 서명 검증 때문에 업데이트가 거부될 수 있습니다.")
            }
        }
        if fm.fileExists(atPath: app.appendingPathComponent("Contents/Library/HelperTools").path) {
            risk.warnings.append("HelperTools 포함 — rebar를 거치지 않고 실행되는 보조 도구는 실패할 수 있습니다. 가능하면 x86_64/Universal 빌드를 쓰세요.")
        }
        return risk
    }

    private func findApps(in dir: URL, depth: Int) -> [URL] {
        guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey], options: [.skipsHiddenFiles]) else { return [] }
        var found: [URL] = []
        var subdirs: [URL] = []
        for item in items {
            if item.pathExtension.lowercased() == "app" {
                var isDir: ObjCBool = false
                if fm.fileExists(atPath: item.path, isDirectory: &isDir), isDir.boolValue { found.append(item) }
            } else if depth > 0 {
                let v = try? item.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                if v?.isDirectory == true, v?.isSymbolicLink != true { subdirs.append(item) }
            }
        }
        for d in subdirs.sorted(by: { $0.path < $1.path }) { found += findApps(in: d, depth: depth - 1) }
        return found
    }

    private struct Staged {
        let appURL: URL
        let cleanup: () -> Void
    }

    private func stageInput(_ url: URL, logger: Logger) throws -> Staged {
        let ext = url.pathExtension.lowercased()
        if ext == "app" {
            return Staged(appURL: url, cleanup: {})
        }
        if ext == "dmg" {
            logger("DMG 여는 중: \(url.lastPathComponent)")
            let r = try run("/usr/bin/hdiutil", ["attach", "-nobrowse", "-readonly", "-plist", url.path])
            guard r.status == 0,
                  let data = r.output.data(using: .utf8),
                  let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
                  let entities = plist["system-entities"] as? [[String: Any]],
                  let mount = entities.compactMap({ $0["mount-point"] as? String }).first else {
                let detail = r.error.trimmingCharacters(in: .whitespacesAndNewlines)
                throw Failure.message("DMG를 열 수 없습니다. \(detail)")
            }
            let murl = URL(fileURLWithPath: mount, isDirectory: true)
            let apps = findApps(in: murl, depth: 0)
            guard let app = apps.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }).first else {
                _ = try? run("/usr/bin/hdiutil", ["detach", mount, "-quiet"])
                throw Failure.message("\(url.lastPathComponent): DMG 안에 .app 앱이 없습니다.")
            }
            return Staged(appURL: app, cleanup: { _ = try? self.run("/usr/bin/hdiutil", ["detach", mount, "-quiet"]) })
        }
        if ext == "zip" {
            logger("ZIP 푸는 중: \(url.lastPathComponent)")
            let tmp = fm.temporaryDirectory.appendingPathComponent("rr-installer-\(UUID().uuidString)", isDirectory: true)
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
            let r = try run("/usr/bin/ditto", ["-x", "-k", url.path, tmp.path])
            guard r.status == 0 else {
                try? fm.removeItem(at: tmp)
                throw Failure.message("ZIP을 풀 수 없습니다. \(r.error.trimmingCharacters(in: .whitespacesAndNewlines))")
            }
            guard let app = findApps(in: tmp, depth: 2).first else {
                try? fm.removeItem(at: tmp)
                throw Failure.message("\(url.lastPathComponent): ZIP 안에 .app 앱이 없습니다.")
            }
            return Staged(appURL: app, cleanup: { try? self.fm.removeItem(at: tmp) })
        }
        throw Failure.message("\(url.lastPathComponent): .app, .dmg, .zip만 설치할 수 있습니다.")
    }

    /// Copies the rebar engine to a stable Application Support folder so wrapped apps keep working even if the installer is deleted.
    private func stageEngine(logger: Logger) throws {
        guard let res = Bundle.main.resourceURL else { throw Failure.message("설치기 리소스를 찾을 수 없습니다.") }
        let src = res.appendingPathComponent("engine", isDirectory: true)
        let rels = ["rebar", "rebar-ios", "librebar_exec.dylib", "librebar_sec.dylib", "tools/rebar-wrap", "tools/rebar_wrap_shim"]
        for rel in rels where !fm.fileExists(atPath: src.appendingPathComponent(rel).path) {
            throw Failure.message("설치기 엔진 파일 누락: \(rel)")
        }
        try fm.createDirectory(at: engineDirectory.appendingPathComponent("tools", isDirectory: true), withIntermediateDirectories: true)
        for rel in rels {
            let s = src.appendingPathComponent(rel), d = engineDirectory.appendingPathComponent(rel)
            if fm.fileExists(atPath: d.path) { try? fm.removeItem(at: d) }
            try fm.copyItem(at: s, to: d)
            if !rel.hasSuffix(".dylib") { try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: d.path) }
        }
        let abi = try run(engineDirectory.appendingPathComponent("rebar").path, ["--selftest-abi"])
        guard abi.status == 0, abi.output.contains("rebar abi selftest OK") else {
            throw Failure.message("설치 엔진 ABI 자가 테스트 실패: \(abi.output.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        logger("실행 엔진 준비: ~/Library/Application Support/rebar/engine (ABI 검증 완료)")
    }

    func install(_ source: URL, logger: @escaping Logger, forceWrap: Bool = false, mode: TranslationMode = .live, progress: ((Double) -> Void)? = nil) throws -> InstallOutcome {
        var lastProgress = 0.0
        func report(_ fraction: Double) {
            let v = max(lastProgress, min(max(fraction, 0.0), 1.0))
            lastProgress = v
            progress?(v)
        }
        report(0.02)
        guard fm.fileExists(atPath: source.path) else { throw Failure.message("파일을 찾을 수 없습니다: \(source.path)") }
        let staged = try stageInput(source, logger: logger)
        report(0.10)
        var cleanups: [() -> Void] = [staged.cleanup]
        defer { for c in cleanups.reversed() { c() } }

        var app = staged.appURL.standardizedFileURL.resolvingSymlinksInPath()
        var info = bundleInfo(of: app)
        let inputExe = try mainExecutable(of: app)
        let inputWrapped = isWrapped(inputExe)
        var archs = architectures(of: inputExe)
        var hasArm = archs.contains { $0 == "arm64" || $0 == "arm64e" }
        var hasIntel = archs.contains("x86_64")
        var needsWrap = hasArm && !hasIntel
        logger("번역 방식: " + (mode == .native ? "네이티브 번역" : "실시간 번역"))
        var translatedNative = false

        if mode == .native && (needsWrap || inputWrapped) {
            var handled = false
            if let override = nativeOverride(for: info.id) {
                logger("네이티브 빌드 확인: \(info.id) · \(override.lastPathComponent)")
                do {
                    let alt = try stageInput(override, logger: logger)
                    let altApp = alt.appURL.standardizedFileURL.resolvingSymlinksInPath()
                    let altArchs = architectures(of: try mainExecutable(of: altApp))
                    let altInfo = bundleInfo(of: altApp)
                    let altIntel = altArchs.contains("x86_64")
                    if altIntel && versionAtLeast(altInfo.version, info.version) {
                        cleanups.append(alt.cleanup)
                        app = altApp; info = altInfo; archs = altArchs
                        hasArm = altArchs.contains { $0 == "arm64" || $0 == "arm64e" }
                        hasIntel = altIntel
                        needsWrap = false
                        handled = true
                        logger("네이티브 x86_64 빌드 사용: \(altApp.lastPathComponent) \(altInfo.version)")
                    } else {
                        alt.cleanup()
                        logger("경고: 네이티브 빌드를 사용하지 않음: \(altApp.lastPathComponent) \(altInfo.version)")
                    }
                } catch {
                    logger("경고: 네이티브 빌드를 열지 못했습니다. \(error.localizedDescription)")
                }
            }
            if !handled {
                let translated = try translateToNative(app, progress: { f in report(0.12 + f * 0.60) }, logger: logger)
                translatedNative = true
                report(0.72)
                cleanups.append(translated.cleanup)
                app = translated.appURL.standardizedFileURL.resolvingSymlinksInPath()
                info = bundleInfo(of: app)
                archs = architectures(of: try mainExecutable(of: app))
                hasArm = archs.contains { $0 == "arm64" || $0 == "arm64e" }
                hasIntel = archs.contains("x86_64")
                needsWrap = false
                logger("네이티브 번역 앱 사용: \(app.lastPathComponent)")
            }
        }

        let label = archs.isEmpty ? "알 수 없음" : archs.joined(separator: " ")
        logger("아키텍처: \(label) — " + (needsWrap ? "Apple Silicon 전용, rebar 필요" : (hasArm ? "Universal, 인텔 네이티브 실행" : "Intel 네이티브 실행")))

        if needsWrap {
            for w in analyze(app: app).warnings { logger("경고: " + w) }
        }

        let dest = appsDirectory.appendingPathComponent(app.lastPathComponent, isDirectory: true)
        let same = app.path == dest.resolvingSymlinksInPath().path
        if !same {
            if fm.fileExists(atPath: dest.path) {
                logger("기존 앱 교체: \(app.lastPathComponent)")
                do { try fm.removeItem(at: dest) } catch {
                    throw Failure.message("기존 앱을 교체할 수 없습니다. 실행 중이면 종료 후 다시 시도하세요. (\(error.localizedDescription))")
                }
            }
            let r = try run("/usr/bin/ditto", [app.path, dest.path])
            guard r.status == 0 else {
                throw Failure.message("앱 복사 실패: \(r.error.trimmingCharacters(in: .whitespacesAndNewlines))")
            }
            logger("설치: \(dest.path)")
        } else {
            logger("이미 설치 위치에 있음: \(dest.path)")
        }
        report(translatedNative ? 0.82 : 0.55)

        // The user explicitly dragged the app into this installer: clear quarantine on the installed copy so it opens.
        _ = try? run("/usr/bin/xattr", ["-dr", "com.apple.quarantine", dest.path])

        var wrapped = false
        if needsWrap {
            try stageEngine(logger: logger)
            report(0.68)
            let wrapTool = engineDirectory.appendingPathComponent("tools/rebar-wrap")
            let engineRebar = engineDirectory.appendingPathComponent("rebar")
            let shim = engineDirectory.appendingPathComponent("tools/rebar_wrap_shim")
            var env = ["REBAR_BIN": engineRebar.path, "REBAR_WRAP_SHIM": shim.path]
            if forceWrap { env["REBAR_FORCE_WRAP"] = "1" }
            let r = try run("/usr/bin/env", ["python3", "-I", wrapTool.path, "enable", dest.path], environment: env)
            guard r.status == 0 else {
                let detail = (r.error + r.output).trimmingCharacters(in: .whitespacesAndNewlines)
                throw Failure.message("arm64 래핑 실패: \(detail)")
            }
            report(0.84)
            let sealed = try run("/usr/bin/env", ["python3", "-I", wrapTool.path, "seal", dest.path], environment: env)
            if sealed.status != 0 {
                logger("경고: 번들 서명을 갱신하지 못했습니다. \((sealed.error + sealed.output).trimmingCharacters(in: .whitespacesAndNewlines))")
            }
            report(0.92)
            wrapped = true
            logger("더블클릭 실행 준비 완료: arm64 래핑, 번들 서명")
        }

        let lsregister = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister"
        _ = try? run(lsregister, ["-f", dest.path])
        _ = try? run("/usr/bin/mdimport", ["-i", dest.path])
        _ = try? run("/usr/bin/killall", ["Dock"])
        report(0.97)
        logger("Spotlight·앱 목록 등록 완료")
        let iso = ISO8601DateFormatter()
        InstallRegistry.shared.record(ManagedApp(bundleID: info.id, name: info.name, path: dest.path,
                                                 version: info.version, architecture: label, wrapped: wrapped,
                                                 source: source.lastPathComponent, installedAt: iso.string(from: Date())))
        logger("설치 기록 저장")
        report(1.0)
        return InstallOutcome(installedApp: dest, wrapped: wrapped, architecture: label)
    }

    func launch(_ app: URL, logger: Logger) throws {
        let r = try run("/usr/bin/open", ["-a", app.path])
        guard r.status == 0 else {
            throw Failure.message("자동 실행 실패: \(r.error.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        logger("실행: \(app.lastPathComponent)")
    }
}
