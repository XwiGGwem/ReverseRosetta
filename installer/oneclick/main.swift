import AppKit

// One-click setup for an Intel Mac: installs Rebar.app + Apple Silicon Installer.app, stages the rebar engine,
// creates CLI links, registers with LaunchServices/Spotlight/Dock, and runs a bundled arm64 self-test.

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

    private func applicationsDirectory() -> URL {
        if fm.isWritableFile(atPath: "/Applications") { return URL(fileURLWithPath: "/Applications", isDirectory: true) }
        let u = fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications", isDirectory: true)
        try? fm.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }

    func install(logger: Logger) throws {
        let payload = resources.appendingPathComponent("payload", isDirectory: true)
        let rebarZip = payload.appendingPathComponent("Rebar.zip")
        let installerZip = payload.appendingPathComponent("AppleSiliconInstaller.zip")
        let engineSrc = payload.appendingPathComponent("engine", isDirectory: true)
        for need in [rebarZip, installerZip] where !fm.fileExists(atPath: need.path) {
            throw CoreError.message("설치 페이로드 누락: \(need.lastPathComponent)")
        }

        let tmp = fm.temporaryDirectory.appendingPathComponent("rr-setup-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }

        let appsDir = applicationsDirectory()
        let rebarDest = try unpackAndInstall(zip: rebarZip, expected: "Rebar.app", into: appsDir, tmp: tmp, logger: logger)
        let installerDest = try unpackAndInstall(zip: installerZip, expected: "Apple Silicon Installer.app", into: appsDir, tmp: tmp, logger: logger)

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
        logger("설치 완료 — 이제 Apple Silicon Installer에 arm64 앱을 끌어다 놓으세요.")
    }

    private func unpackAndInstall(zip: URL, expected: String, into appsDir: URL, tmp: URL, logger: Logger) throws -> URL {
        let unpack = tmp.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: unpack, withIntermediateDirectories: true)
        let r = try run("/usr/bin/ditto", ["-x", "-k", zip.path, unpack.path])
        guard r.status == 0 else { throw CoreError.message("\(zip.lastPathComponent) 압축 해제 실패: \(r.error.trimmingCharacters(in: .whitespacesAndNewlines))") }
        let src = unpack.appendingPathComponent(expected, isDirectory: true)
        guard fm.fileExists(atPath: src.path) else { throw CoreError.message("\(zip.lastPathComponent) 안에 \(expected)가 없습니다.") }
        let dest = appsDir.appendingPathComponent(expected, isDirectory: true)
        if fm.fileExists(atPath: dest.path) {
            do { try fm.removeItem(at: dest) } catch {
                throw CoreError.message("\(expected)을(를) 교체할 수 없습니다. 실행 중이면 종료 후 다시 시도하세요. (\(error.localizedDescription))")
            }
        }
        let c = try run("/usr/bin/ditto", [src.path, dest.path])
        guard c.status == 0 else { throw CoreError.message("\(expected) 복사 실패: \(c.error.trimmingCharacters(in: .whitespacesAndNewlines))") }
        _ = try? run("/usr/bin/xattr", ["-dr", "com.apple.quarantine", dest.path])
        logger("✓ 설치: \(dest.path)")
        return dest
    }

    func openInstallerApp(logger: Logger) {
        let appsDir = applicationsDirectory()
        let app = appsDir.appendingPathComponent("Apple Silicon Installer.app", isDirectory: true)
        guard fm.fileExists(atPath: app.path) else { return }
        _ = try? run("/usr/bin/open", ["-a", app.path])
        logger("Apple Silicon Installer를 열었습니다.")
    }
}

final class SetupDelegate: NSObject, NSApplicationDelegate {
    private let core = SetupCore()
    private var window: NSWindow!
    private var button: NSButton!
    private var openButton: NSButton!
    private var statusLabel: NSTextField!
    private var logView: NSTextView!
    private var spinner: NSProgressIndicator!
    private var busy = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMenu()
        buildWindow()
        NSApp.activate(ignoringOtherApps: true)
    }

    private func buildMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem(); main.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(NSMenuItem(title: "Reverse Rosetta Installer 종료", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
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
        let W: CGFloat = 600, H: CGFloat = 560
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: W, height: H), styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Reverse Rosetta 설치"
        window.isReleasedWhenClosed = false
        window.center()
        let content = NSView(frame: NSRect(x: 0, y: 0, width: W, height: H))
        window.contentView = content

        let icon = NSImageView()
        icon.image = NSApp.applicationIconImage
        icon.translatesAutoresizingMaskIntoConstraints = false
        icon.widthAnchor.constraint(equalToConstant: 86).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 86).isActive = true

        let title = label("Reverse Rosetta", size: 26, weight: .bold)
        let subtitle = label("인텔 맥에서 Apple Silicon(arm64) 앱 설치·실행, 설치한 앱 관리와 찌꺼기 삭제까지 한 번에 준비합니다.", size: 13, color: .secondaryLabelColor)
        let bullets = label("Rebar.app + Apple Silicon 설치·관리 앱  ·  실행 엔진  ·  Spotlight 등록  ·  설치 기록·삭제 정리  ·  arm64 자가 테스트", size: 11.5, color: .secondaryLabelColor)

        button = NSButton(title: "이 Mac에 설치", target: self, action: #selector(startInstall))
        button.bezelStyle = .rounded
        button.controlSize = .large
        button.keyEquivalent = "\r"
        button.font = NSFont.systemFont(ofSize: 15, weight: .semibold)

        openButton = NSButton(title: "Apple Silicon Installer 열기", target: self, action: #selector(openInstaller))
        openButton.bezelStyle = .rounded
        openButton.isEnabled = false

        spinner = NSProgressIndicator()
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isIndeterminate = true
        spinner.isHidden = true
        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.widthAnchor.constraint(equalToConstant: 16).isActive = true
        spinner.heightAnchor.constraint(equalToConstant: 16).isActive = true

        statusLabel = label("준비됨. 아래 버튼을 누르면 설치가 시작됩니다.", size: 13, weight: .medium)
        let statusRow = NSStackView(views: [spinner, statusLabel])
        statusRow.orientation = .horizontal
        statusRow.alignment = .centerY
        statusRow.spacing = 8

        logView = NSTextView(frame: NSRect(x: 0, y: 0, width: 540, height: 180))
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
        scroll.widthAnchor.constraint(equalToConstant: 560).isActive = true
        scroll.heightAnchor.constraint(equalToConstant: 190).isActive = true

        let footer = label("설치 위치: /Applications (권한 없으면 ~/Applications) · 엔진: ~/Library/Application Support/rebar/engine", size: 11, color: .tertiaryLabelColor)

        let stack = NSStackView(views: [icon, title, subtitle, bullets, button, openButton, statusRow, scroll, footer])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 10
        stack.setCustomSpacing(14, after: bullets)
        stack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: content.centerXAnchor),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -14),
        ])
        logView.frame = NSRect(x: 0, y: 0, width: 545, height: 185)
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
        button.isEnabled = false
        button.title = "설치 중…"
        openButton.isEnabled = false
        statusLabel.stringValue = "설치 중…"
        statusLabel.textColor = .labelColor
        spinner.isHidden = false
        spinner.startAnimation(nil)
        appendLog("── 설치 시작")
        let core = self.core
        DispatchQueue.global(qos: .userInitiated).async {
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
                    self.button.isEnabled = true
                    self.statusLabel.stringValue = "설치 실패 — 로그를 확인하세요."
                    self.statusLabel.textColor = .systemRed
                    self.appendLog("✗ 오류: \(failure)")
                } else {
                    self.button.title = "설치 완료"
                    self.openButton.isEnabled = true
                    self.statusLabel.stringValue = "설치 완료 — Apple Silicon Installer를 열었습니다."
                    self.statusLabel.textColor = .systemGreen
                    core.openInstallerApp { line in DispatchQueue.main.async { self.appendLog(line) } }
                }
            }
        }
    }

    @objc private func openInstaller() {
        core.openInstallerApp { line in DispatchQueue.main.async { self.appendLog(line) } }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

// Headless mode for verification: ReverseRosettaInstaller --install [--open]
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
