import Foundation
import AppKit

// MARK: - Install registry

struct ManagedApp: Codable, Equatable {
    var bundleID: String
    var name: String
    var path: String
    var version: String
    var architecture: String
    var wrapped: Bool
    var source: String
    var installedAt: String
}

final class InstallRegistry {
    static let shared = InstallRegistry()
    private let fm = FileManager.default
    private var fileURL: URL {
        fm.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/rebar", isDirectory: true)
            .appendingPathComponent("registry.json")
    }

    private func loadUnlocked() -> [ManagedApp] {
        guard let data = try? Data(contentsOf: fileURL) else { return [] }
        return (try? JSONDecoder().decode([ManagedApp].self, from: data)) ?? []
    }

    private func saveUnlocked(_ apps: [ManagedApp]) {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? enc.encode(apps) else { return }
        try? fm.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? data.write(to: fileURL, options: .atomic)
    }

    func all() -> [ManagedApp] { loadUnlocked().sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending } }

    func record(_ entry: ManagedApp) {
        var apps = loadUnlocked()
        let key = URL(fileURLWithPath: entry.path).standardizedFileURL.path
        apps.removeAll { URL(fileURLWithPath: $0.path).standardizedFileURL.path == key || (!entry.bundleID.isEmpty && $0.bundleID == entry.bundleID) }
        apps.append(entry)
        saveUnlocked(apps)
    }

    func remove(path: String?, bundleID: String? = nil) {
        var apps = loadUnlocked()
        let key = path.map { URL(fileURLWithPath: $0).standardizedFileURL.path }
        apps.removeAll { entry in
            if let key, URL(fileURLWithPath: entry.path).standardizedFileURL.path == key { return true }
            if let bundleID, !bundleID.isEmpty, entry.bundleID == bundleID { return true }
            return false
        }
        saveUnlocked(apps)
    }
}

// MARK: - Models

struct ScannedApp {
    let url: URL
    let bundleID: String
    let name: String
    let version: String
    let executableName: String
    let architecture: String
    let wrapped: Bool
    let size: Int64
}

struct LeftoverItem {
    let url: URL
    let kind: String
    let size: Int64
    let requiresAdmin: Bool
}

struct ManagedAppRow {
    var record: ManagedApp?
    var app: ScannedApp?
    var name: String
    var path: String
    var version: String
    var architecture: String
    var wrapped: Bool
    var installedAt: String
    var source: String
    var missing: Bool
}

struct UninstallResult {
    var removed: [String] = []
    var trashed: [String] = []
    var failed: [String] = []
}

// MARK: - Manager core (scan, leftovers, uninstall)

final class ManagerCore {
    typealias Logger = (String) -> Void

    private let fm = FileManager.default
    var home: URL { fm.homeDirectoryForCurrentUser }
    var supportDirectory: URL { home.appendingPathComponent("Library/Application Support/rebar", isDirectory: true) }
    var engineDirectory: URL { supportDirectory.appendingPathComponent("engine", isDirectory: true) }

    private func run(_ executable: String, _ args: [String], environment extra: [String: String] = [:]) -> (status: Int32, out: String, err: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = args
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:" + (env["PATH"] ?? "")
        for (k, v) in extra { env[k] = v }
        p.environment = env
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        do { try p.run() } catch { return (-1, "", error.localizedDescription) }
        let od = out.fileHandleForReading.readDataToEndOfFile()
        let ed = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: od, as: UTF8.self), String(decoding: ed, as: UTF8.self))
    }

    // MARK: App inspection

    func scanApp(at url: URL) -> ScannedApp? {
        let appURL = url.standardizedFileURL
        let infoURL = appURL.appendingPathComponent("Contents/Info.plist")
        guard let data = try? Data(contentsOf: infoURL),
              let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any] else { return nil }
        let bid = (plist["CFBundleIdentifier"] as? String) ?? ""
        let exe = (plist["CFBundleExecutable"] as? String) ?? ""
        guard !exe.isEmpty else { return nil }
        let exeURL = appURL.appendingPathComponent("Contents/MacOS/\(exe)")
        let display = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String) ?? appURL.deletingPathExtension().lastPathComponent
        let version = (plist["CFBundleShortVersionString"] as? String) ?? ""
        var archs = ""
        let r = run("/usr/bin/lipo", ["-archs", exeURL.path])
        if r.status == 0 { archs = r.out.trimmingCharacters(in: .whitespacesAndNewlines) }
        var wrapped = false
        if let fh = try? FileHandle(forReadingFrom: exeURL) {
            let head = (try? fh.read(upToCount: 1 << 20)) ?? nil
            if let head, head.range(of: Data("REBAR-WRAPPED-1".utf8)) != nil { wrapped = true }
        }
        return ScannedApp(url: appURL, bundleID: bid, name: display, version: version,
                          executableName: exe, architecture: archs.isEmpty ? "알 수 없음" : archs,
                          wrapped: wrapped, size: 0)
    }

    /// Apps installed in /Applications and ~/Applications (the manager itself is excluded).
    func discoverApps() -> [ScannedApp] {
        let dirs = [URL(fileURLWithPath: "/Applications", isDirectory: true),
                    home.appendingPathComponent("Applications", isDirectory: true)]
        let selfPath = Bundle.main.bundleURL.standardizedFileURL.path
        var out: [ScannedApp] = []
        var seen = Set<String>()
        for dir in dirs {
            guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.isDirectoryKey], options: [.skipsHiddenFiles]) else { continue }
            for item in items where item.pathExtension.lowercased() == "app" {
                let p = item.standardizedFileURL.path
                if p == selfPath || seen.contains(p) { continue }
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: p, isDirectory: &isDir), isDir.boolValue else { continue }
                if let app = scanApp(at: item) {
                    seen.insert(p)
                    out.append(app)
                }
            }
        }
        return out.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Apps tracked by the installer registry plus wrapped apps found on disk.
    func managedRows() -> [ManagedAppRow] {
        let records = InstallRegistry.shared.all()
        var scanned = discoverApps()
        var byPath: [String: ScannedApp] = [:]
        for a in scanned { byPath[a.url.standardizedFileURL.path] = a }
        let selfPath = Bundle.main.bundleURL.standardizedFileURL.path
        if selfPath == "/Applications/Reverse Rosetta.app" || selfPath == "/Applications/Apple Silicon Installer.app" || selfPath == "/Applications/Rebar.app" {
            scanned.removeAll { $0.url.standardizedFileURL.path == selfPath }
        }
        var rows: [ManagedAppRow] = []
        var usedPaths = Set<String>()
        for rec in records {
            let key = URL(fileURLWithPath: rec.path).standardizedFileURL.path
            usedPaths.insert(key)
            if let app = byPath[key] {
                rows.append(ManagedAppRow(record: rec, app: app, name: rec.name.isEmpty ? app.name : rec.name, path: key,
                                          version: app.version.isEmpty ? rec.version : app.version, architecture: app.architecture,
                                          wrapped: app.wrapped, installedAt: rec.installedAt, source: rec.source, missing: false))
            } else {
                rows.append(ManagedAppRow(record: rec, app: nil, name: rec.name, path: key, version: rec.version,
                                          architecture: rec.architecture, wrapped: rec.wrapped, installedAt: rec.installedAt,
                                          source: rec.source, missing: true))
            }
        }
        for app in scanned where app.wrapped && !usedPaths.contains(app.url.standardizedFileURL.path) {
            rows.append(ManagedAppRow(record: nil, app: app, name: app.name, path: app.url.standardizedFileURL.path,
                                      version: app.version, architecture: app.architecture, wrapped: true,
                                      installedAt: "", source: "rebar 래핑 감지", missing: false))
        }
        return rows.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    // MARK: Sizes

    func sizeOf(_ url: URL) -> Int64 {
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { return 0 }
        if !isDir.boolValue {
            if let v = try? url.resourceValues(forKeys: [.fileSizeKey, .totalFileAllocatedSizeKey]) {
                return Int64(v.totalFileAllocatedSize ?? v.fileSize ?? 0)
            }
            return 0
        }
        guard let en = fm.enumerator(at: url, includingPropertiesForKeys: [.isRegularFileKey, .totalFileAllocatedSizeKey, .fileSizeKey], options: []) else { return 0 }
        var total: Int64 = 0
        for case let u as URL in en {
            if let v = try? u.resourceValues(forKeys: [.isRegularFileKey, .totalFileAllocatedSizeKey, .fileSizeKey]), v.isRegularFile == true {
                total += Int64(v.totalFileAllocatedSize ?? v.fileSize ?? 0)
            }
        }
        return total
    }

    // MARK: Leftover scan (Pearcleaner-style)

    private struct Tokens {
        let bundleID: String
        let appName: String
        let exeName: String
        let vendor: String
        let lastComponent: String
        let appGroups: [String]
    }

    private static let vendorStoplist: Set<String> = [
        "google", "apple", "microsoft", "adobe", "mozilla", "jetbrains", "parallels", "vmware", "oracle",
        "tencent", "alibaba", "baidu", "bytedance", "docker", "slack", "discord", "zoom", "dropbox", "valve", "electron"
    ]

    private func normalized(_ s: String) -> String {
        var t = s.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        if t.hasPrefix("@") { t.removeFirst() }
        return t
    }

    private func makesTokens(for app: ScannedApp) -> Tokens {
        let bid = app.bundleID.lowercased()
        let parts = bid.split(separator: ".").map(String.init)
        var vendor = ""
        let genericTLD: Set<String> = ["com", "org", "net", "io", "co", "me", "dev", "app", "kr", "jp", "de", "uk"]
        if parts.count >= 3 && genericTLD.contains(parts[0]) { vendor = parts[1] }
        else if parts.count >= 2 && !genericTLD.contains(parts[0]) && parts[0].count >= 4 { vendor = parts[0] }
        if vendor.count < 4 || Self.vendorStoplist.contains(vendor) { vendor = "" }
        let last = parts.last ?? ""
        return Tokens(bundleID: bid, appName: normalized(app.name), exeName: normalized(app.executableName),
                      vendor: vendor, lastComponent: last.count >= 3 ? last : "",
                      appGroups: appGroupIDs(of: app.url).map { $0.lowercased() })
    }

    private func appGroupIDs(of app: URL) -> [String] {
        let r = run("/usr/bin/codesign", ["-d", "--entitlements", ":-", app.path])
        let text = r.out + r.err
        guard let start = text.range(of: "<?xml"), let end = text.range(of: "</plist>") else { return [] }
        let xml = String(text[start.lowerBound..<end.upperBound])
        guard let data = xml.data(using: .utf8),
              let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any] else { return [] }
        return (plist["com.apple.security.application-groups"] as? [String]) ?? []
    }

    private func matchesToken(_ name: String, token: String) -> Bool {
        guard token.count >= 3 else { return false }
        if name == token { return true }
        if name.hasPrefix(token + ".") || name.hasPrefix(token + "-") || name.hasPrefix(token + "_") || name.hasPrefix(token + " ") { return true }
        if name.hasSuffix("." + token) || name.hasSuffix("-" + token) { return true }
        return false
    }

    private func matches(_ rawName: String, tokens: Tokens, allowVendor: Bool) -> Bool {
        let full = normalized(rawName)
        var stem = full
        for ext in [".plist", ".savedstate", ".binarycookies", ".log", ".db", ".sqlite", ".sqlite3", ".json", ".ips", ".crash"] {
            if stem.hasSuffix(ext) { stem = String(stem.dropLast(ext.count)) }
        }
        if !tokens.bundleID.isEmpty && (full.contains(tokens.bundleID) || stem.contains(tokens.bundleID)) { return true }
        for g in tokens.appGroups where !g.isEmpty {
            if full == g || full.hasPrefix(g + ".") || full.contains(g) { return true }
        }
        if matchesToken(full, token: tokens.appName) || matchesToken(stem, token: tokens.appName) { return true }
        if matchesToken(full, token: tokens.exeName) || matchesToken(stem, token: tokens.exeName) { return true }
        if allowVendor, !tokens.vendor.isEmpty {
            if matchesToken(full, token: tokens.vendor) || matchesToken(stem, token: tokens.vendor) { return true }
            if rawName.hasPrefix("@"), full.hasPrefix(tokens.vendor + "-") || full == tokens.vendor { return true }
        }
        return false
    }

    private func isProtected(_ url: URL) -> Bool {
        let p = url.standardizedFileURL.path
        let sup = supportDirectory.standardizedFileURL.path
        if p == sup { return true }
        // Everything inside Application Support/rebar is shared engine/management state.
        if p.hasPrefix(sup + "/") { return true }
        return false
    }

    private func scanDirectory(_ dir: URL, kind: String, depth: Int, allowVendor: Bool, tokens: Tokens, into found: inout [LeftoverItem], seen: inout Set<String>) {
        guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey], options: [.skipsHiddenFiles]) else { return }
        let admin = !fm.isWritableFile(atPath: dir.path)
        for item in items {
            let std = item.standardizedFileURL
            if isProtected(std) { continue }
            // Never propose our own management/engine hooks from the shared rebar folder.
            if dir.standardizedFileURL.path == supportDirectory.standardizedFileURL.path && item.lastPathComponent == "rebar" { continue }
            let name = item.lastPathComponent
            let isDir = (try? item.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
            let isLink = (try? item.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) ?? false
            if matches(name, tokens: tokens, allowVendor: allowVendor) {
                if seen.insert(std.path).inserted {
                    found.append(LeftoverItem(url: std, kind: kind, size: sizeOf(std), requiresAdmin: admin))
                }
            } else if depth > 0 && isDir && !isLink {
                scanDirectory(std, kind: kind, depth: depth - 1, allowVendor: allowVendor, tokens: tokens, into: &found, seen: &seen)
            }
        }
    }

    func scanLeftovers(for app: ScannedApp) -> [LeftoverItem] {
        let tokens = makesTokens(for: app)
        var found: [LeftoverItem] = []
        var seen = Set<String>()
        let lib = home.appendingPathComponent("Library", isDirectory: true)

        let userDirs: [(String, String, Int, Bool)] = [
            ("Application Support", "앱 지원 데이터", 2, true),
            ("Caches", "캐시", 2, true),
            ("Logs", "로그", 2, true),
            ("Preferences", "환경설정", 1, false),
            ("Saved Application State", "저장된 상태", 1, false),
            ("HTTPStorages", "HTTP 저장소", 1, false),
            ("WebKit", "WebKit 데이터", 1, false),
            ("Cookies", "쿠키", 1, false),
            ("Containers", "샌드박스 컨테이너", 1, false),
            ("Group Containers", "그룹 컨테이너", 1, false),
            ("Application Scripts", "앱 스크립트", 1, false),
            ("LaunchAgents", "로그인 항목(LaunchAgent)", 1, false),
            ("SyncedPreferences", "동기화 환경설정", 1, false),
            ("PreferencePanes", "환경설정 패널", 1, false),
            ("QuickLook", "QuickLook 플러그인", 1, false),
            ("Spotlight", "Spotlight 플러그인", 1, false),
            ("Services", "서비스", 1, false),
            ("Input Methods", "입력기", 1, false),
            ("Screen Savers", "화면 보호기", 1, false),
            ("Internet Plug-Ins", "인터넷 플러그인", 1, false),
        ]
        for (sub, kind, depth, allowVendor) in userDirs {
            scanDirectory(lib.appendingPathComponent(sub, isDirectory: true), kind: kind, depth: depth, allowVendor: allowVendor, tokens: tokens, into: &found, seen: &seen)
        }
        // LaunchAgents / LaunchDaemons are also matched by their plist Label.
        for (dir, prefix) in [(lib.appendingPathComponent("LaunchAgents"), "~/Library/LaunchAgents/"),
                              (URL(fileURLWithPath: "/Library/LaunchAgents"), "/Library/LaunchAgents/"),
                              (URL(fileURLWithPath: "/Library/LaunchDaemons"), "/Library/LaunchDaemons/")] {
            guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) else { continue }
            let admin = !fm.isWritableFile(atPath: dir.path)
            for item in items where item.pathExtension.lowercased() == "plist" {
                let std = item.standardizedFileURL
                guard !seen.contains(std.path) else { continue }
                guard let data = try? Data(contentsOf: item),
                      let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
                      let label = (plist["Label"] as? String)?.lowercased() else { continue }
                if !tokens.bundleID.isEmpty && label.contains(tokens.bundleID) && !seen.contains(std.path) {
                    seen.insert(std.path)
                    found.append(LeftoverItem(url: std, kind: prefix + " (Label)", size: sizeOf(std), requiresAdmin: admin))
                }
            }
        }
        // ByHost preferences
        let byHost = lib.appendingPathComponent("Preferences/ByHost", isDirectory: true)
        if !tokens.bundleID.isEmpty, let items = try? fm.contentsOfDirectory(at: byHost, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) {
            for item in items where item.lastPathComponent.lowercased().hasPrefix(tokens.bundleID) {
                let std = item.standardizedFileURL
                if seen.insert(std.path).inserted {
                    found.append(LeftoverItem(url: std, kind: "환경설정(ByHost)", size: sizeOf(std), requiresAdmin: false))
                }
            }
        }
        // Hidden files/dirs in HOME (e.g. ~/.dsh) and ~/.config entries
        if !tokens.lastComponent.isEmpty {
            let hiddenName = "." + tokens.lastComponent
            let candidates = [home.appendingPathComponent(hiddenName), home.appendingPathComponent(".config").appendingPathComponent(tokens.lastComponent)]
            for c in candidates where fm.fileExists(atPath: c.path) {
                let std = c.standardizedFileURL
                if !isProtected(std), seen.insert(std.path).inserted {
                    found.append(LeftoverItem(url: std, kind: "홈 숨김 데이터", size: sizeOf(std), requiresAdmin: false))
                }
            }
        }
        let configDir = home.appendingPathComponent(".config", isDirectory: true)
        scanDirectory(configDir, kind: "~/.config 데이터", depth: 1, allowVendor: true, tokens: tokens, into: &found, seen: &seen)

        // System-wide /Library leftovers
        let sysDirs: [(String, String, Int, Bool)] = [
            ("Application Support", "시스템 앱 지원 데이터", 2, true),
            ("Caches", "시스템 캐시", 2, true),
            ("Logs", "시스템 로그", 1, true),
            ("Preferences", "시스템 환경설정", 1, false),
            ("LaunchAgents", "시스템 LaunchAgent", 1, false),
            ("LaunchDaemons", "시스템 LaunchDaemon", 1, false),
            ("PrivilegedHelperTools", "권한 도우미", 1, false),
            ("Application Scripts", "시스템 앱 스크립트", 1, false),
        ]
        for (sub, kind, depth, allowVendor) in sysDirs {
            scanDirectory(URL(fileURLWithPath: "/Library", isDirectory: true).appendingPathComponent(sub, isDirectory: true),
                          kind: kind, depth: depth, allowVendor: allowVendor, tokens: tokens, into: &found, seen: &seen)
        }

        // rebar wrapping store + per-app environment
        addRebarLeftovers(for: app, tokens: tokens, into: &found, seen: &seen)

        return found.sorted { a, b in
            if a.kind != b.kind { return a.kind < b.kind }
            return a.url.path.localizedCaseInsensitiveCompare(b.url.path) == .orderedAscending
        }
    }

    private func addRebarLeftovers(for app: ScannedApp, tokens: Tokens, into found: inout [LeftoverItem], seen: inout Set<String>) {
        let wrappedRoot = supportDirectory.appendingPathComponent("wrapped", isDirectory: true)
        let exePath = app.url.appendingPathComponent("Contents/MacOS/\(app.executableName)").standardizedFileURL.path
        if let items = try? fm.contentsOfDirectory(at: wrappedRoot, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) {
            for item in items {
                let pathFile = item.appendingPathComponent("path")
                guard let content = try? String(contentsOf: pathFile, encoding: .utf8) else { continue }
                let saved = content.trimmingCharacters(in: .whitespacesAndNewlines)
                if saved == exePath || saved == app.url.appendingPathComponent("Contents/MacOS/\(app.executableName)").path {
                    let std = item.standardizedFileURL
                    if !isProtected(std) || std.path.hasPrefix(wrappedRoot.standardizedFileURL.path + "/") {
                        if seen.insert(std.path).inserted {
                            found.append(LeftoverItem(url: std, kind: "rebar 래핑 보관본", size: sizeOf(std), requiresAdmin: false))
                        }
                    }
                }
            }
        }
        let envFile = supportDirectory.appendingPathComponent("env", isDirectory: true).appendingPathComponent(app.executableName)
        if fm.fileExists(atPath: envFile.path), seen.insert(envFile.standardizedFileURL.path).inserted {
            found.append(LeftoverItem(url: envFile, kind: "rebar 앱 환경 설정", size: sizeOf(envFile), requiresAdmin: false))
        }
    }

    // MARK: Uninstall

    private func quitRunningApps(bundleID: String, path: String, logger: Logger) {
        let target = URL(fileURLWithPath: path).standardizedFileURL
        let running = NSWorkspace.shared.runningApplications.filter { app in
            if let u = app.bundleURL?.standardizedFileURL, u.path == target.path { return true }
            if !bundleID.isEmpty && app.bundleIdentifier == bundleID { return true }
            return false
        }
        if running.isEmpty { return }
        logger("실행 중인 앱 종료: \(running.count)개 프로세스")
        for app in running { _ = app.terminate() }
        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline && running.contains(where: { !$0.isTerminated }) { usleep(100_000) }
        for app in running where !app.isTerminated { _ = app.forceTerminate() }
        usleep(200_000)
    }

    static func shellQuoted(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func adminDelete(_ paths: [String], logger: Logger) -> [String] {
        guard !paths.isEmpty else { return [] }
        let cmd = "/bin/rm -rf -- " + paths.map { Self.shellQuoted($0) }.joined(separator: " ")
        let escaped = cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escaped)\" with administrator privileges"
        let r = run("/usr/bin/osascript", ["-e", script])
        if r.status == 0 { return [] }
        logger("경고: 관리자 권한 삭제 실패. \(r.err.trimmingCharacters(in: .whitespacesAndNewlines))")
        return paths
    }

    private func removeItem(_ url: URL, moveToTrash: Bool, logger: Logger, result: inout UninstallResult, adminCandidates: inout [String]) {
        let path = url.standardizedFileURL.path
        guard fm.fileExists(atPath: path) || (try? fm.destinationOfSymbolicLink(atPath: path)) != nil else { return }
        if moveToTrash {
            do {
                try fm.trashItem(at: url, resultingItemURL: nil)
                result.trashed.append(path)
                logger("휴지통으로 이동: \(abbreviate(path))")
                return
            } catch {
                // Never turn a requested Trash move into a permanent delete of a user-writable item.
                if fm.isWritableFile(atPath: url.deletingLastPathComponent().path) {
                    result.failed.append(path)
                    logger("휴지통 이동 실패: \(abbreviate(path)) · \(error.localizedDescription)")
                    return
                }
                // Admin-owned locations (/Library, ...) fall through to the privileged delete below.
            }
        }
        do {
            try fm.removeItem(at: url)
            result.removed.append(path)
            logger("삭제: \(abbreviate(path))")
        } catch {
            adminCandidates.append(path)
        }
    }

    private func abbreviate(_ path: String) -> String {
        let h = home.path
        return path.hasPrefix(h + "/") ? "~" + path.dropFirst(h.count) : path
    }

    func uninstall(app: ScannedApp, leftovers: [LeftoverItem], moveToTrash: Bool, logger: Logger) -> UninstallResult {
        var result = UninstallResult()
        logger("제거 시작: \(app.name)")

        quitRunningApps(bundleID: app.bundleID, path: app.url.path, logger: logger)

        // Restore the original arm64 app before trashing it (best effort) so the trash copy stays usable on Apple Silicon.
        if app.wrapped {
            let wrapTool = engineDirectory.appendingPathComponent("tools/rebar-wrap")
            let rebar = engineDirectory.appendingPathComponent("rebar")
            if fm.fileExists(atPath: wrapTool.path) {
                let r = run("/usr/bin/env", ["python3", "-I", wrapTool.path, "disable", app.url.path],
                            environment: ["REBAR_BIN": rebar.path])
                let msg = (r.out + r.err).trimmingCharacters(in: .whitespacesAndNewlines)
                if !msg.isEmpty { logger("래핑 해제: \(msg)") }
            }
        }

        // Unregister from LaunchServices before deleting.
        let lsregister = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister"
        _ = run(lsregister, ["-u", app.url.path])

        var adminCandidates: [String] = []
        for item in leftovers {
            if item.url.standardizedFileURL.path == app.url.standardizedFileURL.path { continue }
            removeItem(item.url, moveToTrash: moveToTrash, logger: logger, result: &result, adminCandidates: &adminCandidates)
        }
        removeItem(app.url, moveToTrash: moveToTrash, logger: logger, result: &result, adminCandidates: &adminCandidates)

        // Also remove rebar wrapping store entries even if they were not selected as leftovers.
        let wrappedRoot = supportDirectory.appendingPathComponent("wrapped", isDirectory: true)
        let exePath = app.url.appendingPathComponent("Contents/MacOS/\(app.executableName)").standardizedFileURL.path
        if let items = try? fm.contentsOfDirectory(at: wrappedRoot, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) {
            for item in items {
                if let content = try? String(contentsOf: item.appendingPathComponent("path"), encoding: .utf8),
                   content.trimmingCharacters(in: .whitespacesAndNewlines) == exePath {
                    removeItem(item, moveToTrash: moveToTrash, logger: logger, result: &result, adminCandidates: &adminCandidates)
                }
            }
        }

        if !adminCandidates.isEmpty {
            logger("관리자 권한으로 \(adminCandidates.count)개 항목을 삭제합니다")
            let remaining = adminDelete(adminCandidates, logger: logger)
            for p in adminCandidates where !remaining.contains(p) {
                result.removed.append(p)
                logger("관리자 삭제: \(abbreviate(p))")
            }
            for p in remaining { result.failed.append(p) }
        }

        InstallRegistry.shared.remove(path: app.url.standardizedFileURL.path, bundleID: app.bundleID)
        _ = run("/usr/bin/killall", ["Dock"])
        logger("완료: 삭제·휴지통 \(result.trashed.count + result.removed.count)개, 실패 \(result.failed.count)개")
        return result
    }
}
