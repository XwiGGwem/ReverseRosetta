import AppKit

let arguments = CommandLine.arguments

func usage() -> Never {
    fputs("""
    usage:
      Arm64Installer --install <app|dmg|zip> [...] [--launch] [--force-wrap] [--mode live|native]
      Arm64Installer --list [--json]
      Arm64Installer --scan <App.app>
      Arm64Installer --uninstall <App.app> [--permanent]

    Without arguments the manager window opens: 설치 · 설치한 앱 · 앱 삭제.

    """, stderr)
    exit(2)
}

// Headless mode for scripted checks: Arm64Installer --install <path> [more paths...] [--launch]
if let idx = arguments.firstIndex(of: "--install") {
    var launch = false
    var forceWrap = false
    var mode: TranslationMode = .live
    var paths: [String] = []
    var i = idx + 1
    while i < arguments.count {
        let a = arguments[i]
        switch a {
        case "--launch":
            launch = true
        case "--force-wrap":
            forceWrap = true
        case "--live":
            mode = .live
        case "--native":
            mode = .native
        case "--mode":
            guard i + 1 < arguments.count, let m = TranslationMode(rawValue: arguments[i + 1]) else {
                fputs("ERROR: --mode requires live or native\n", stderr)
                exit(2)
            }
            mode = m
            i += 1
        default:
            if a.hasPrefix("--") {
                fputs("ERROR: unknown option: \(a)\n", stderr)
                exit(2)
            }
            paths.append(a)
        }
        i += 1
    }
    guard !paths.isEmpty else { usage() }
    let core = InstallerCore()
    var failed = false
    for path in paths {
        let url = URL(fileURLWithPath: path)
        print("== \(url.lastPathComponent) [\(mode.rawValue)]")
        do {
            let outcome = try core.install(url, logger: { line in print(line); fflush(stdout) }, forceWrap: forceWrap, mode: mode)
            print("installed: \(outcome.installedApp.path) wrapped=\(outcome.wrapped) arch=\(outcome.architecture)")
            fflush(stdout)
            if launch {
                try core.launch(outcome.installedApp) { line in print(line); fflush(stdout) }
            }
        } catch {
            fputs("ERROR: \(error.localizedDescription)\n", stderr)
            failed = true
        }
    }
    exit(failed ? 1 : 0)
}

if arguments.contains("--list") {
    let rows = ManagerCore().managedRows()
    if arguments.contains("--json") {
        let arr: [[String: Any]] = rows.map { r in
            ["name": r.name, "path": r.path, "version": r.version, "architecture": r.architecture,
             "wrapped": r.wrapped, "installedAt": r.installedAt, "source": r.source, "missing": r.missing,
             "bundleID": r.record?.bundleID ?? r.app?.bundleID ?? "", "tracked": r.record != nil]
        }
        let data = (try? JSONSerialization.data(withJSONObject: arr, options: [.prettyPrinted, .sortedKeys])) ?? Data("[]".utf8)
        print(String(decoding: data, as: UTF8.self))
    } else {
        for r in rows {
            let mode = r.wrapped ? "wrapped" : "native"
            let track = r.record != nil ? "tracked" : "detected"
            let state = r.missing ? "missing" : "ok"
            print("\(r.name)\t\(r.version)\t\(r.architecture)\t\(mode)\t\(track)\t\(state)\t\(r.source)\t\(r.path)")
        }
    }
    exit(0)
}

if let idx = arguments.firstIndex(of: "--scan"), idx + 1 < arguments.count {
    let path = arguments[idx + 1]
    let manager = ManagerCore()
    guard let app = manager.scanApp(at: URL(fileURLWithPath: path)) else {
        fputs("ERROR: not an app bundle: \(path)\n", stderr)
        exit(1)
    }
    let items = manager.scanLeftovers(for: app)
    for i in items {
        print("\(i.size)\t\(i.requiresAdmin ? "admin" : "user")\t\(i.kind)\t\(i.url.path)")
    }
    exit(0)
}

if let idx = arguments.firstIndex(of: "--uninstall"), idx + 1 < arguments.count {
    let path = arguments[idx + 1]
    let permanent = arguments.contains("--permanent")
    let manager = ManagerCore()
    guard let app = manager.scanApp(at: URL(fileURLWithPath: path)) else {
        fputs("ERROR: not an app bundle: \(path)\n", stderr)
        exit(1)
    }
    let items = manager.scanLeftovers(for: app)
    print("== uninstall \(app.name) (\(app.url.path)) wrapped=\(app.wrapped) bundleID=\(app.bundleID)")
    for i in items { print("  leftover: \(i.kind) — \(i.url.path) (\(i.size) bytes)") }
    let result = manager.uninstall(app: app, leftovers: items, moveToTrash: !permanent, logger: { line in print(line); fflush(stdout) })
    print("removed=\(result.removed.count + result.trashed.count) failed=\(result.failed.count)")
    for f in result.failed { fputs("FAILED: \(f)\n", stderr) }
    exit(result.failed.isEmpty ? 0 : 1)
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
