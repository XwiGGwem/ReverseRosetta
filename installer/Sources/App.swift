import AppKit
import UniformTypeIdentifiers

// MARK: - Palette

private func hexColor(_ hex: UInt32, alpha: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255,
            blue: CGFloat(hex & 0xff) / 255, alpha: alpha)
}

/// Cool graphite ramp with one accent (the system accent). Depth comes from surface steps and hairlines.
enum Palette {
    private static func dynamic(_ name: String, light: NSColor, dark: NSColor) -> NSColor {
        NSColor(name: NSColor.Name(name)) { appearance in
            appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
        }
    }
    static let base = dynamic("base", light: hexColor(0xf5f7fa), dark: hexColor(0x0b0d14))
    static let card = dynamic("card", light: hexColor(0xffffff), dark: hexColor(0x11141c))
    static let raised = dynamic("raised", light: hexColor(0xeceff4), dark: hexColor(0x1a1e28))
    static let hairline = dynamic("hairline", light: hexColor(0x111827, alpha: 0.10), dark: hexColor(0xeef0f5, alpha: 0.10))
    static let textPrimary = dynamic("textPrimary", light: hexColor(0x111827), dark: hexColor(0xeef0f5))
    static let textSecondary = dynamic("textSecondary", light: hexColor(0x4b5565), dark: hexColor(0xa3a9b8))
    static let textMuted = dynamic("textMuted", light: hexColor(0x6b7487), dark: hexColor(0x7a8296))
    static let good = dynamic("good", light: hexColor(0x15803d), dark: hexColor(0x4cc38a))
    static let warn = dynamic("warn", light: hexColor(0xb45309), dark: hexColor(0xe0a458))
    static let bad = dynamic("bad", light: hexColor(0xdc2626), dark: hexColor(0xe5484d))
    static let accent = dynamic("accent", light: hexColor(0x1d4ed8), dark: hexColor(0x6ea8ff))
    static let track = dynamic("track", light: hexColor(0xe8ebf0), dark: hexColor(0x1b1e24))
    static let segment = dynamic("segment", light: hexColor(0xffffff), dark: hexColor(0x3a3d44))
    static let danger = dynamic("danger", light: hexColor(0xb91c1c), dark: hexColor(0xc92a2f))
}

// MARK: - Shared helpers

func uiLabel(_ text: String, size: CGFloat, weight: NSFont.Weight = .regular, color: NSColor = Palette.textPrimary,
             alignment: NSTextAlignment = .left, wraps: Bool = false, lines: Int = 1, monoDigits: Bool = false) -> NSTextField {
    let l = NSTextField(labelWithString: text)
    l.font = monoDigits ? NSFont.monospacedDigitSystemFont(ofSize: size, weight: weight) : NSFont.systemFont(ofSize: size, weight: weight)
    l.textColor = color
    l.alignment = alignment
    l.lineBreakMode = wraps ? .byWordWrapping : .byTruncatingMiddle
    l.maximumNumberOfLines = wraps ? lines : 1
    l.translatesAutoresizingMaskIntoConstraints = false
    return l
}

func formatBytes(_ n: Int64) -> String {
    if n <= 0 { return "0 B" }
    return ByteCountFormatter.string(fromByteCount: n, countStyle: .file)
}

func abbreviateHome(_ path: String) -> String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    return path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
}

func formatInstallDate(_ iso: String) -> String {
    guard !iso.isEmpty else { return "" }
    let f = ISO8601DateFormatter()
    guard let d = f.date(from: iso) else { return iso }
    let df = DateFormatter()
    df.locale = Locale(identifier: "ko_KR")
    df.dateFormat = "yyyy. M. d. HH:mm"
    return df.string(from: d)
}

/// Rounded card surface with a quiet hairline that follows light/dark appearance.
class CardView: NSView {
    var radius: CGFloat = 12
    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        translatesAutoresizingMaskIntoConstraints = false
    }
    required init?(coder: NSCoder) { fatalError() }
    override var wantsUpdateLayer: Bool { true }
    override func updateLayer() {
        layer?.backgroundColor = Palette.card.cgColor
        layer?.borderColor = Palette.hairline.cgColor
        layer?.borderWidth = 1
        layer?.cornerRadius = radius
    }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

final class BackgroundView: NSView {
    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
    }
    required init?(coder: NSCoder) { fatalError() }
    override var wantsUpdateLayer: Bool { true }
    override func updateLayer() { layer?.backgroundColor = Palette.base.cgColor }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

final class LineView: NSView {
    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        translatesAutoresizingMaskIntoConstraints = false
    }
    required init?(coder: NSCoder) { fatalError() }
    override var wantsUpdateLayer: Bool { true }
    override func updateLayer() { layer?.backgroundColor = Palette.hairline.cgColor }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

final class ModeButton: NSButton {
    var selectedMode = false { didSet { needsDisplay = true } }

    init(title: String, target: AnyObject?, action: Selector?) {
        super.init(frame: .zero)
        self.title = title
        self.target = target
        self.action = action
        isBordered = false
        setButtonType(.momentaryChange)
        translatesAutoresizingMaskIntoConstraints = false
    }
    required init?(coder: NSCoder) { fatalError() }

    override func draw(_ dirtyRect: NSRect) {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            if selectedMode {
                let pill = bounds.insetBy(dx: 2, dy: 2)
                Palette.segment.setFill()
                NSBezierPath(roundedRect: pill, xRadius: 8, yRadius: 8).fill()
            }
            let para = NSMutableParagraphStyle()
            para.alignment = .center
            para.lineBreakMode = .byTruncatingTail
            let attrs: [NSAttributedString.Key: Any] = [
                .font: NSFont.systemFont(ofSize: 14, weight: .semibold),
                .foregroundColor: selectedMode ? Palette.textPrimary : Palette.textSecondary,
                .paragraphStyle: para,
            ]
            let size = title.size(withAttributes: attrs)
            title.draw(in: NSRect(x: 0, y: (bounds.height - size.height) / 2, width: bounds.width, height: size.height),
                       withAttributes: attrs)
        }
    }
    override var isHighlighted: Bool { didSet { needsDisplay = true } }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

final class ModeSwitchView: NSView {
    var onSelect: ((Int) -> Void)?
    private let buttons: [ModeButton]
    var selectedIndex = 0 {
        didSet {
            for (i, b) in buttons.enumerated() { b.selectedMode = i == selectedIndex }
        }
    }
    var switchEnabled = true {
        didSet { for b in buttons { b.isEnabled = switchEnabled } }
    }

    init(titles: [String]) {
        buttons = titles.enumerated().map { i, title in
            let b = ModeButton(title: title, target: nil, action: nil)
            b.tag = i
            return b
        }
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        let stack = NSStackView(views: buttons)
        stack.orientation = .horizontal
        stack.distribution = .fillEqually
        stack.spacing = 0
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: topAnchor),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])
        for b in buttons {
            b.heightAnchor.constraint(equalTo: heightAnchor).isActive = true
        }
        for (i, b) in buttons.enumerated() {
            b.target = self
            b.action = #selector(clicked(_:))
            b.selectedMode = i == 0
        }
        selectedIndex = 0
    }
    required init?(coder: NSCoder) { fatalError() }

    @objc private func clicked(_ sender: ModeButton) {
        guard switchEnabled else { return }
        selectedIndex = sender.tag
        onSelect?(selectedIndex)
    }

    override func draw(_ dirtyRect: NSRect) {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            let outer = bounds.insetBy(dx: 0.5, dy: 0.5)
            let path = NSBezierPath(roundedRect: outer, xRadius: 10, yRadius: 10)
            Palette.track.setFill()
            path.fill()
            Palette.hairline.setStroke()
            path.lineWidth = 1
            path.stroke()
            if buttons.count > 1 {
                Palette.hairline.setFill()
                NSRect(x: bounds.midX - 0.5, y: 10, width: 1, height: bounds.height - 20).fill()
            }
        }
    }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

final class FilledButton: NSButton {
    var fillColor: NSColor = Palette.textPrimary { didSet { needsDisplay = true } }
    var titleColor: NSColor = Palette.base { didSet { needsDisplay = true } }
    var cornerRadius: CGFloat = 10
    override var title: String { didSet { needsDisplay = true } }

    init(title: String, target: AnyObject?, action: Selector?) {
        super.init(frame: .zero)
        self.title = title
        self.target = target
        self.action = action
        isBordered = false
        setButtonType(.momentaryChange)
        translatesAutoresizingMaskIntoConstraints = false
    }
    required init?(coder: NSCoder) { fatalError() }

    override func draw(_ dirtyRect: NSRect) {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            let rect = bounds.insetBy(dx: 0.5, dy: 0.5)
            let path = NSBezierPath(roundedRect: rect, xRadius: cornerRadius, yRadius: cornerRadius)
            let fill = isEnabled ? fillColor : fillColor.withAlphaComponent(0.35)
            fill.setFill()
            path.fill()
            if isHighlighted {
                NSColor.black.withAlphaComponent(0.12).setFill()
                path.fill()
            }
            let para = NSMutableParagraphStyle()
            para.alignment = .center
            para.lineBreakMode = .byTruncatingTail
            let attrs: [NSAttributedString.Key: Any] = [
                .font: NSFont.systemFont(ofSize: 13, weight: .semibold),
                .foregroundColor: isEnabled ? titleColor : titleColor.withAlphaComponent(0.45),
                .paragraphStyle: para,
            ]
            let size = title.size(withAttributes: attrs)
            title.draw(in: NSRect(x: 8, y: (bounds.height - size.height) / 2, width: bounds.width - 16, height: size.height),
                       withAttributes: attrs)
        }
    }
    override var isHighlighted: Bool { didSet { needsDisplay = true } }
    override var isEnabled: Bool { didSet { needsDisplay = true } }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

func makeScrollTable(_ tableView: NSTableView) -> NSScrollView {
    let scroll = NSScrollView()
    scroll.translatesAutoresizingMaskIntoConstraints = false
    scroll.hasVerticalScroller = true
    scroll.autohidesScrollers = true
    scroll.borderType = .noBorder
    scroll.drawsBackground = false
    scroll.documentView = tableView
    return scroll
}

func makeLogScroll(_ textView: NSTextView, inset: NSSize) -> CardView {
    textView.isEditable = false
    textView.isSelectable = true
    textView.drawsBackground = false
    textView.textColor = Palette.textSecondary
    textView.insertionPointColor = Palette.textPrimary
    textView.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
    textView.textContainerInset = inset
    textView.isVerticallyResizable = true
    textView.textContainer?.widthTracksTextView = true
    textView.autoresizingMask = [.width]
    let scroll = NSScrollView()
    scroll.translatesAutoresizingMaskIntoConstraints = false
    scroll.hasVerticalScroller = true
    scroll.autohidesScrollers = true
    scroll.borderType = .noBorder
    scroll.drawsBackground = false
    scroll.documentView = textView
    let card = CardView()
    card.radius = 10
    card.addSubview(scroll)
    NSLayoutConstraint.activate([
        scroll.topAnchor.constraint(equalTo: card.topAnchor, constant: 1),
        scroll.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 1),
        scroll.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -1),
        scroll.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -1),
    ])
    return card
}

func styleTable(_ table: NSTableView) {
    table.backgroundColor = .clear
    table.usesAlternatingRowBackgroundColors = false
    table.intercellSpacing = NSSize(width: 0, height: 0)
    table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
    table.allowsEmptySelection = true
    table.allowsMultipleSelection = false
    table.focusRingType = .none
    table.headerView = nil
}

// MARK: - Install tab

final class DropZoneView: NSView {
    var onDrop: (([URL]) -> Void)?
    var onClick: (() -> Void)?
    private var highlighted = false { didSet { needsDisplay = true } }
    private var tracking: NSTrackingArea?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        registerForDraggedTypes([.fileURL])
        translatesAutoresizingMaskIntoConstraints = false
    }
    required init?(coder: NSCoder) { fatalError() }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let tracking { removeTrackingArea(tracking) }
        let t = NSTrackingArea(rect: bounds, options: [.mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect], owner: self, userInfo: nil)
        addTrackingArea(t)
        tracking = t
    }
    override func resetCursorRects() { addCursorRect(bounds, cursor: .pointingHand) }
    override func mouseEntered(with event: NSEvent) { NSCursor.pointingHand.push() }
    override func mouseExited(with event: NSEvent) { NSCursor.pop() }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }

    private func urls(from info: NSDraggingInfo) -> [URL] {
        let options: [NSPasteboard.ReadingOptionKey: Any] = [.urlReadingFileURLsOnly: true]
        return (info.draggingPasteboard.readObjects(forClasses: [NSURL.self], options: options) as? [URL]) ?? []
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        guard !urls(from: sender).isEmpty else { return [] }
        highlighted = true
        return .copy
    }
    override func draggingUpdated(_ sender: NSDraggingInfo) -> NSDragOperation {
        guard !urls(from: sender).isEmpty else { return [] }
        return .copy
    }
    override func draggingExited(_ sender: NSDraggingInfo?) { highlighted = false }
    override func prepareForDragOperation(_ sender: NSDraggingInfo) -> Bool { !urls(from: sender).isEmpty }
    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        let u = urls(from: sender)
        highlighted = false
        guard !u.isEmpty else { return false }
        onDrop?(u)
        return true
    }
    override func mouseDown(with event: NSEvent) { onClick?() }

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)
        effectiveAppearance.performAsCurrentDrawingAppearance {
            let r = bounds.insetBy(dx: 1, dy: 1)
            let path = NSBezierPath(roundedRect: r, xRadius: 16, yRadius: 16)
            let accent = Palette.accent
            (highlighted ? accent.withAlphaComponent(0.08) : Palette.card).setFill()
            path.fill()
            (highlighted ? accent : Palette.hairline).setStroke()
            path.lineWidth = highlighted ? 1.5 : 1
            let dash: [CGFloat] = [5, 5]
            path.setLineDash(dash, count: dash.count, phase: 0)
            path.stroke()
        }
    }
}

final class InstallTab: NSView {
    private let core: InstallerCore
    private var dropZone: DropZoneView!
    private var modeSwitch: ModeSwitchView!
    private var modeHintLabel: NSTextField!
    private var statusLabel: NSTextField!
    private var etaLabel: NSTextField!
    private var logView: NSTextView!
    private var progressBar: NSProgressIndicator!
    private(set) var busy = false
    private var mode: TranslationMode = .live
    var onInstallFinished: (() -> Void)?

    init(core: InstallerCore) {
        self.core = core
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        build()
    }
    required init?(coder: NSCoder) { fatalError() }

    private func build() {
        modeSwitch = ModeSwitchView(titles: ["실시간 번역", "네이티브 번역"])
        modeSwitch.onSelect = { [weak self] index in
            guard let self, !self.busy else { return }
            self.mode = index == 1 ? .native : .live
            self.updateModeHint()
        }
        addSubview(modeSwitch)

        modeHintLabel = uiLabel("", size: 11, color: Palette.textMuted, alignment: .center)
        updateModeHint()
        addSubview(modeHintLabel)

        dropZone = DropZoneView(frame: .zero)
        dropZone.onDrop = { [weak self] urls in self?.install(urls) }
        dropZone.onClick = { [weak self] in self?.browse() }

        let symbolCfg = NSImage.SymbolConfiguration(pointSize: 44, weight: .regular)
        let icon = NSImageView()
        if let sym = NSImage(systemSymbolName: "arrow.down.app", accessibilityDescription: nil)?.withSymbolConfiguration(symbolCfg) {
            icon.image = sym
            icon.contentTintColor = Palette.accent
        }
        icon.translatesAutoresizingMaskIntoConstraints = false
        let dropTitle = uiLabel("Apple Silicon 앱을 끌어다 놓으세요", size: 16, weight: .semibold, alignment: .center)
        let fromLabel = uiLabel("arm64", size: 11, weight: .medium, color: Palette.textMuted, monoDigits: true)
        let arrow = NSImageView()
        if let sym = NSImage(systemSymbolName: "arrow.right", accessibilityDescription: nil)?.withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 11, weight: .medium)) {
            arrow.image = sym
            arrow.contentTintColor = Palette.textMuted
        }
        arrow.translatesAutoresizingMaskIntoConstraints = false
        let toLabel = uiLabel("x86_64", size: 11, weight: .medium, color: Palette.textMuted, monoDigits: true)
        let archRow = NSStackView(views: [fromLabel, arrow, toLabel])
        archRow.orientation = .horizontal
        archRow.alignment = .centerY
        archRow.spacing = 6
        let dropStack = NSStackView(views: [icon, dropTitle, archRow])
        dropStack.orientation = .vertical
        dropStack.alignment = .centerX
        dropStack.setCustomSpacing(16, after: icon)
        dropStack.setCustomSpacing(8, after: dropTitle)
        dropStack.translatesAutoresizingMaskIntoConstraints = false
        dropZone.addSubview(dropStack)
        NSLayoutConstraint.activate([
            dropStack.centerXAnchor.constraint(equalTo: dropZone.centerXAnchor),
            dropStack.centerYAnchor.constraint(equalTo: dropZone.centerYAnchor),
            dropZone.heightAnchor.constraint(equalToConstant: 320),
        ])

        progressBar = NSProgressIndicator()
        progressBar.style = .bar
        progressBar.controlSize = .small
        progressBar.isIndeterminate = false
        progressBar.minValue = 0
        progressBar.maxValue = 1
        progressBar.doubleValue = 0
        progressBar.isHidden = true
        progressBar.translatesAutoresizingMaskIntoConstraints = false
        progressBar.setContentHuggingPriority(NSLayoutConstraint.Priority(1), for: .horizontal)
        progressBar.setContentCompressionResistancePriority(NSLayoutConstraint.Priority(1), for: .horizontal)
        NSLayoutConstraint.activate([
            progressBar.heightAnchor.constraint(equalToConstant: 6),
            progressBar.widthAnchor.constraint(greaterThanOrEqualToConstant: 80),
        ])

        statusLabel = uiLabel("", size: 12, color: Palette.textSecondary)
        statusLabel.setContentHuggingPriority(.required, for: .horizontal)
        statusLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
        etaLabel = uiLabel("", size: 12, color: Palette.textMuted, alignment: .right, monoDigits: true)
        etaLabel.setContentHuggingPriority(.required, for: .horizontal)
        etaLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
        let statusRow = NSStackView(views: [statusLabel, progressBar, etaLabel])
        statusRow.orientation = .horizontal
        statusRow.alignment = .centerY
        statusRow.spacing = 10
        statusRow.translatesAutoresizingMaskIntoConstraints = false

        logView = NSTextView(frame: NSRect(x: 0, y: 0, width: 320, height: 200))
        let logCard = makeLogScroll(logView, inset: NSSize(width: 12, height: 12))

        addSubview(dropZone)
        addSubview(statusRow)
        addSubview(logCard)
        NSLayoutConstraint.activate([
            modeSwitch.topAnchor.constraint(equalTo: topAnchor, constant: 12),
            modeSwitch.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            modeSwitch.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            modeSwitch.heightAnchor.constraint(equalToConstant: 44),
            modeHintLabel.topAnchor.constraint(equalTo: modeSwitch.bottomAnchor, constant: 7),
            modeHintLabel.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            modeHintLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            dropZone.topAnchor.constraint(equalTo: modeHintLabel.bottomAnchor, constant: 12),
            dropZone.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            dropZone.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            statusRow.topAnchor.constraint(equalTo: dropZone.bottomAnchor, constant: 12),
            statusRow.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            statusRow.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            logCard.topAnchor.constraint(equalTo: statusRow.bottomAnchor, constant: 8),
            logCard.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            logCard.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            logCard.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -16),
        ])
    }

    private func updateModeHint() {
        modeHintLabel.stringValue = mode == .native ? "설치는 느리지만 속도는 빠릅니다" : "설치는 빠르지만 속도는 느립니다"
    }

    private func formatDuration(_ seconds: Int) -> String {
        let s = max(1, seconds)
        if s < 60 { return "\(s)초" }
        let m = s / 60
        let r = s % 60
        return r == 0 ? "\(m)분" : "\(m)분 \(r)초"
    }

    private func estimateSeconds(for url: URL, mode: TranslationMode) -> Int {
        if mode == .live { return 5 }
        let fm = FileManager.default
        var isDir: ObjCBool = false
        var bytes: Int64 = 0
        if fm.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue {
            let plist = url.appendingPathComponent("Contents/Info.plist")
            if let data = try? Data(contentsOf: plist),
               let p = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
               let exe = p["CFBundleExecutable"] as? String {
                let exeURL = url.appendingPathComponent("Contents/MacOS/\(exe)")
                bytes = (try? exeURL.resourceValues(forKeys: [.fileSizeKey]).fileSize).map { Int64($0) } ?? 0
            }
        }
        if bytes == 0 {
            bytes = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map { Int64($0) } ?? 0
        }
        let secs = 15 + Int(Double(bytes) / 700_000.0)
        return max(20, min(7200, secs))
    }

    @objc private func browse() {
        guard !busy else { return }
        let panel = NSOpenPanel()
        panel.title = "앱 선택"
        panel.prompt = "선택"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false
        panel.allowedContentTypes = [.applicationBundle, .diskImage, .zip]
        if panel.runModal() == .OK { install(panel.urls) }
    }

    func install(_ urls: [URL]) {
        guard !busy, !urls.isEmpty else { return }
        setStatus("설치 중", color: Palette.textPrimary, busy: true)
        let mode = self.mode
        appendLog("번역 방식: " + (mode == .native ? "네이티브 번역" : "실시간 번역"))
        appendLog("설치 시작: " + urls.map { $0.lastPathComponent }.joined(separator: ", "))
        let core = self.core
        DispatchQueue.global(qos: .userInitiated).async {
            var ok = 0, failed = 0
            for url in urls {
                let estimate = self.estimateSeconds(for: url, mode: mode)
                let started = Date()
                DispatchQueue.main.async {
                    self.appendLog("")
                    self.appendLog(url.lastPathComponent)
                    self.progressBar.doubleValue = 0
                    let text = self.formatDuration(estimate)
                    self.etaLabel.stringValue = "예상 시간 약 \(text)"
                    self.appendLog("예상 시간 약 \(text)")
                }
                do {
                    let outcome = try core.install(url, logger: { line in DispatchQueue.main.async { self.appendLog(line) } }, mode: mode, progress: { fraction in
                        let clamped = min(max(fraction, 0.0), 1.0)
                        let safe = min(clamped, 0.98)
                        let elapsed = Date().timeIntervalSince(started)
                        let adjustedTotal = max(Double(estimate), elapsed / max(safe, 0.08))
                        let remain = max(1, Int((adjustedTotal * (1.0 - safe)).rounded()))
                        DispatchQueue.main.async {
                            self.progressBar.doubleValue = clamped
                            self.etaLabel.stringValue = "예상 남은 시간 약 \(self.formatDuration(remain))"
                        }
                    })
                    DispatchQueue.main.async { self.appendLog("설치 완료: \(outcome.installedApp.lastPathComponent)") }
                    do {
                        try core.launch(outcome.installedApp) { line in DispatchQueue.main.async { self.appendLog(line) } }
                    } catch {
                        failed += 1
                        DispatchQueue.main.async { self.appendLog("경고: 설치는 완료했지만 자동 실행하지 못했습니다. \(error.localizedDescription)") }
                        continue
                    }
                    ok += 1
                } catch {
                    failed += 1
                    DispatchQueue.main.async { self.appendLog("오류: \(error.localizedDescription)") }
                }
            }
            DispatchQueue.main.async {
                self.etaLabel.stringValue = ""
                if failed == 0 {
                    self.setStatus("설치하고 실행했습니다.", color: Palette.good, busy: false)
                } else if ok > 0 {
                    self.setStatus("일부 설치하지 못했습니다. 로그를 확인하세요.", color: Palette.warn, busy: false)
                } else {
                    self.setStatus("설치하지 못했습니다. 로그를 확인하세요.", color: Palette.bad, busy: false)
                }
                self.onInstallFinished?()
            }
        }
    }

    private func setStatus(_ text: String, color: NSColor, busy: Bool) {
        self.busy = busy
        statusLabel.stringValue = text
        statusLabel.textColor = color
        if busy {
            progressBar.doubleValue = 0
            progressBar.isHidden = false
        } else {
            progressBar.isHidden = true
        }
        modeSwitch.switchEnabled = !busy
    }

    private func appendLog(_ line: String) {
        if let storage = logView.textStorage {
            storage.append(NSAttributedString(string: line + "\n", attributes: [
                .font: NSFont.monospacedSystemFont(ofSize: 11, weight: .regular),
                .foregroundColor: Palette.textSecondary,
            ]))
        }
        logView.scrollToEndOfDocument(nil)
    }
}

// MARK: - Table cell views

final class ManagedCellView: NSTableCellView {
    let iconView = NSImageView()
    let titleLabel = uiLabel("", size: 13, weight: .medium)
    let detailLabel = uiLabel("", size: 12, color: Palette.textSecondary)
    let pathLabel = uiLabel("", size: 11, color: Palette.textMuted)

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        iconView.translatesAutoresizingMaskIntoConstraints = false
        iconView.imageScaling = .scaleProportionallyUpOrDown
        addSubview(iconView); addSubview(titleLabel); addSubview(detailLabel); addSubview(pathLabel)
        NSLayoutConstraint.activate([
            iconView.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            iconView.centerYAnchor.constraint(equalTo: centerYAnchor),
            iconView.widthAnchor.constraint(equalToConstant: 32),
            iconView.heightAnchor.constraint(equalToConstant: 32),
            titleLabel.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: 12),
            titleLabel.topAnchor.constraint(equalTo: topAnchor, constant: 8),
            titleLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            detailLabel.leadingAnchor.constraint(equalTo: titleLabel.leadingAnchor),
            detailLabel.topAnchor.constraint(equalTo: titleLabel.bottomAnchor, constant: 1),
            detailLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            pathLabel.leadingAnchor.constraint(equalTo: titleLabel.leadingAnchor),
            pathLabel.topAnchor.constraint(equalTo: detailLabel.bottomAnchor, constant: 1),
            pathLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
        ])
    }
    required init?(coder: NSCoder) { fatalError() }

    override var backgroundStyle: NSView.BackgroundStyle {
        didSet {
            let selected = backgroundStyle == .emphasized || backgroundStyle == .lowered
            titleLabel.textColor = selected ? .alternateSelectedControlTextColor : Palette.textPrimary
            detailLabel.textColor = selected ? NSColor.alternateSelectedControlTextColor.withAlphaComponent(0.85) : Palette.textSecondary
            pathLabel.textColor = selected ? NSColor.alternateSelectedControlTextColor.withAlphaComponent(0.7) : Palette.textMuted
        }
    }
}

final class CircleCheckButton: NSButton {
    var labelText: String?
    init(label: String? = nil) {
        labelText = label
        super.init(frame: .zero)
        isBordered = false
        setButtonType(.toggle)
        translatesAutoresizingMaskIntoConstraints = false
    }
    required init?(coder: NSCoder) { fatalError() }

    override var state: NSControl.StateValue { didSet { needsDisplay = true } }

    override func draw(_ dirtyRect: NSRect) {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            let d: CGFloat = 16
            let circle = NSRect(x: 1, y: (bounds.height - d) / 2, width: d, height: d)
            let path = NSBezierPath(ovalIn: circle)
            if state == .on {
                Palette.accent.setFill()
                path.fill()
                let check = NSBezierPath()
                check.move(to: NSPoint(x: circle.minX + 4.2, y: circle.midY + 0.2))
                check.line(to: NSPoint(x: circle.minX + 7.0, y: circle.midY - 2.8))
                check.line(to: NSPoint(x: circle.minX + 12.0, y: circle.midY + 3.6))
                check.lineWidth = 1.8
                check.lineCapStyle = .round
                check.lineJoinStyle = .round
                NSColor.white.setStroke()
                check.stroke()
            } else {
                Palette.card.setFill()
                path.fill()
                Palette.textMuted.withAlphaComponent(0.7).setStroke()
                path.lineWidth = 1.3
                path.stroke()
            }
            if let text = labelText {
                let attrs: [NSAttributedString.Key: Any] = [
                    .font: NSFont.systemFont(ofSize: 12, weight: .medium),
                    .foregroundColor: Palette.textSecondary,
                ]
                text.draw(in: NSRect(x: 22, y: (bounds.height - 16) / 2, width: bounds.width - 22, height: 16), withAttributes: attrs)
            }
        }
    }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
    override var intrinsicContentSize: NSSize {
        if let t = labelText {
            let w = (t as NSString).size(withAttributes: [.font: NSFont.systemFont(ofSize: 12, weight: .medium)]).width
            return NSSize(width: 22 + ceil(w), height: 20)
        }
        return NSSize(width: 18, height: 20)
    }
}

final class ToggleSwitch: NSButton {
    init(target: AnyObject?, action: Selector?) {
        super.init(frame: .zero)
        self.target = target
        self.action = action
        isBordered = false
        setButtonType(.toggle)
        translatesAutoresizingMaskIntoConstraints = false
    }
    required init?(coder: NSCoder) { fatalError() }

    override var state: NSControl.StateValue { didSet { needsDisplay = true } }

    override func draw(_ dirtyRect: NSRect) {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            let trackRect = NSRect(x: 1, y: (bounds.height - 24) / 2, width: bounds.width - 2, height: 24)
            let track = NSBezierPath(roundedRect: trackRect, xRadius: 12, yRadius: 12)
            if state == .on { Palette.accent.setFill() } else { Palette.raised.setFill() }
            track.fill()
            Palette.hairline.setStroke()
            track.lineWidth = 1
            track.stroke()
            let knobSize: CGFloat = 18
            let knobX = state == .on ? bounds.width - knobSize - 4 : 4
            let knob = NSBezierPath(ovalIn: NSRect(x: knobX, y: (bounds.height - knobSize) / 2, width: knobSize, height: knobSize))
            (state == .on ? NSColor.white : Palette.textSecondary).setFill()
            knob.fill()
        }
    }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}

final class AppTileView: NSView {
    let app: ScannedApp
    var onTap: (() -> Void)?
    private let appIcon: NSImage
    private let nameLabel = uiLabel("", size: 13, weight: .semibold)
    private let detailLabel = uiLabel("", size: 11, color: Palette.textSecondary, monoDigits: true)
    private var hovered = false { didSet { needsDisplay = true } }
    private var tracking: NSTrackingArea?

    init(app: ScannedApp) {
        self.app = app
        self.appIcon = NSWorkspace.shared.icon(forFile: app.url.path)
        super.init(frame: .zero)
        nameLabel.stringValue = app.name
        let mode = app.wrapped ? "arm64 래핑" : app.architecture
        detailLabel.stringValue = [app.version.isEmpty ? nil : "v\(app.version)", mode].compactMap { $0 }.joined(separator: " · ")
        addSubview(nameLabel)
        addSubview(detailLabel)
        NSLayoutConstraint.activate([
            nameLabel.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            nameLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            nameLabel.topAnchor.constraint(equalTo: topAnchor, constant: 62),
            detailLabel.leadingAnchor.constraint(equalTo: nameLabel.leadingAnchor),
            detailLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            detailLabel.topAnchor.constraint(equalTo: nameLabel.bottomAnchor, constant: 2),
        ])
    }
    required init?(coder: NSCoder) { fatalError() }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let tracking { removeTrackingArea(tracking) }
        let t = NSTrackingArea(rect: bounds, options: [.mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect], owner: self, userInfo: nil)
        addTrackingArea(t)
        tracking = t
    }
    override func resetCursorRects() { addCursorRect(bounds, cursor: .pointingHand) }
    override func mouseEntered(with event: NSEvent) { hovered = true }
    override func mouseExited(with event: NSEvent) { hovered = false }
    override func mouseDown(with event: NSEvent) { onTap?() }

    override func draw(_ dirtyRect: NSRect) {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            let r = bounds.insetBy(dx: 0.5, dy: 0.5)
            let path = NSBezierPath(roundedRect: r, xRadius: 14, yRadius: 14)
            (hovered ? Palette.raised : Palette.card).setFill()
            path.fill()
            Palette.hairline.setStroke()
            path.lineWidth = 1
            path.stroke()
            appIcon.draw(in: NSRect(x: 12, y: bounds.height - 12 - 40, width: 40, height: 40),
                         from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: true, hints: nil)
        }
    }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

final class LeftoverCellView: NSTableCellView {
    let checkbox = CircleCheckButton()
    let titleLabel = uiLabel("", size: 12, weight: .medium)
    let detailLabel = uiLabel("", size: 11, color: Palette.textSecondary)
    let sizeLabel = uiLabel("", size: 11, color: Palette.textMuted, alignment: .right, monoDigits: true)
    var index = 0
    var onToggle: ((Int, Bool) -> Void)?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        checkbox.target = self
        checkbox.action = #selector(toggled)
        addSubview(checkbox)
        addSubview(titleLabel)
        addSubview(detailLabel)
        addSubview(sizeLabel)
        sizeLabel.setContentHuggingPriority(.required, for: .horizontal)
        sizeLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
        NSLayoutConstraint.activate([
            checkbox.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            checkbox.centerYAnchor.constraint(equalTo: centerYAnchor),
            checkbox.widthAnchor.constraint(equalToConstant: 18),
            checkbox.heightAnchor.constraint(equalToConstant: 20),
            titleLabel.leadingAnchor.constraint(equalTo: checkbox.trailingAnchor, constant: 10),
            titleLabel.topAnchor.constraint(equalTo: topAnchor, constant: 8),
            titleLabel.trailingAnchor.constraint(lessThanOrEqualTo: sizeLabel.leadingAnchor, constant: -10),
            detailLabel.leadingAnchor.constraint(equalTo: titleLabel.leadingAnchor),
            detailLabel.topAnchor.constraint(equalTo: titleLabel.bottomAnchor, constant: 1),
            detailLabel.trailingAnchor.constraint(lessThanOrEqualTo: sizeLabel.leadingAnchor, constant: -10),
            sizeLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            sizeLabel.centerYAnchor.constraint(equalTo: centerYAnchor),
            sizeLabel.widthAnchor.constraint(greaterThanOrEqualToConstant: 52),
        ])
    }
    required init?(coder: NSCoder) { fatalError() }

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)
        effectiveAppearance.performAsCurrentDrawingAppearance {
            Palette.hairline.setFill()
            NSRect(x: 12, y: 0, width: bounds.width - 24, height: 1).fill()
        }
    }
    @objc private func toggled() { onToggle?(index, checkbox.state == .on) }
}

// MARK: - Managed apps tab

final class ManageTab: NSView, NSTableViewDataSource, NSTableViewDelegate {
    private let manager = ManagerCore()
    private let table = NSTableView()
    private weak var tableCard: CardView!
    private var rows: [ManagedAppRow] = []
    private let infoLabel = uiLabel("", size: 12, color: Palette.textSecondary, monoDigits: true)
    private let emptyLabel = uiLabel("설치 기록 없음", size: 13, color: Palette.textSecondary, alignment: .center)
    private var launchButton: NSButton!
    private var revealButton: NSButton!
    private var removeRecordButton: NSButton!
    private var uninstallButton: NSButton!
    private var reloadToken = UUID()
    var onUninstallRequest: ((ScannedApp) -> Void)?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        translatesAutoresizingMaskIntoConstraints = false
        build()
    }
    required init?(coder: NSCoder) { fatalError() }

    private func build() {
        let refresh = NSButton(title: "새로고침", target: self, action: #selector(reload))
        refresh.bezelStyle = .rounded
        refresh.translatesAutoresizingMaskIntoConstraints = false
        let topRow = NSStackView(views: [infoLabel, NSView(), refresh])
        topRow.orientation = .horizontal
        topRow.alignment = .centerY
        topRow.translatesAutoresizingMaskIntoConstraints = false

        let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("app"))
        col.resizingMask = .autoresizingMask
        table.addTableColumn(col)
        styleTable(table)
        table.rowHeight = 60
        table.dataSource = self
        table.delegate = self
        table.target = self
        table.doubleAction = #selector(launchSelected)
        let scroll = makeScrollTable(table)
        let card = CardView()
        card.addSubview(scroll)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: card.topAnchor, constant: 1),
            scroll.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 1),
            scroll.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -1),
            scroll.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -1),
        ])
        tableCard = card
        addSubview(topRow); addSubview(card); addSubview(emptyLabel)
        emptyLabel.isHidden = true

        launchButton = NSButton(title: "실행", target: self, action: #selector(launchSelected))
        revealButton = NSButton(title: "보기", target: self, action: #selector(revealSelected))
        removeRecordButton = NSButton(title: "기록 삭제", target: self, action: #selector(removeSelectedRecord))
        uninstallButton = NSButton(title: "제거", target: self, action: #selector(uninstallSelected))
        for b in [launchButton!, revealButton!, removeRecordButton!, uninstallButton!] {
            b.bezelStyle = .rounded
            b.translatesAutoresizingMaskIntoConstraints = false
        }
        let buttons = NSStackView(views: [NSView(), removeRecordButton, revealButton, launchButton, uninstallButton])
        buttons.orientation = .horizontal
        buttons.spacing = 8
        buttons.translatesAutoresizingMaskIntoConstraints = false
        addSubview(buttons)

        NSLayoutConstraint.activate([
            topRow.topAnchor.constraint(equalTo: topAnchor, constant: 16),
            topRow.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            topRow.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            card.topAnchor.constraint(equalTo: topRow.bottomAnchor, constant: 12),
            card.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            card.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            card.bottomAnchor.constraint(equalTo: buttons.topAnchor, constant: -12),
            emptyLabel.centerXAnchor.constraint(equalTo: card.centerXAnchor),
            emptyLabel.centerYAnchor.constraint(equalTo: card.centerYAnchor),
            emptyLabel.widthAnchor.constraint(lessThanOrEqualTo: card.widthAnchor, constant: -32),
            buttons.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            buttons.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            buttons.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -16),
        ])
        updateButtons()
    }

    @objc func reload() {
        let token = UUID()
        reloadToken = token
        DispatchQueue.global(qos: .userInitiated).async {
            let rows = self.manager.managedRows()
            DispatchQueue.main.async {
                guard self.reloadToken == token else { return }
                self.rows = rows
                self.table.reloadData()
                let tracked = rows.filter { $0.record != nil }.count
                let total = rows.count
                self.infoLabel.stringValue = "앱 \(total) · 기록 \(tracked) · 감지 \(total - tracked)"
                self.emptyLabel.isHidden = !rows.isEmpty
                self.updateButtons()
            }
        }
    }

    private var selectedRow: ManagedAppRow? {
        let i = table.selectedRow
        guard i >= 0, i < rows.count else { return nil }
        return rows[i]
    }

    private func updateButtons() {
        let r = selectedRow
        let exists = r?.app != nil
        launchButton.isEnabled = exists
        revealButton.isEnabled = exists
        uninstallButton.isEnabled = r != nil
        removeRecordButton.isEnabled = r?.record != nil
        uninstallButton.title = (r?.missing == true) ? "기록 삭제" : "제거"
    }

    func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let id = NSUserInterfaceItemIdentifier("ManagedCell")
        let cell = (tableView.makeView(withIdentifier: id, owner: self) as? ManagedCellView) ?? {
            let c = ManagedCellView(frame: .zero); c.identifier = id; return c
        }()
        let r = rows[row]
        let iconPath = r.app?.url.path ?? r.path
        cell.iconView.image = NSWorkspace.shared.icon(forFile: iconPath)
        cell.titleLabel.stringValue = r.name + (r.missing ? " · 찾을 수 없음" : "")
        let mode = r.wrapped ? "arm64 래핑" : "네이티브"
        let date = formatInstallDate(r.installedAt)
        let source = r.record != nil ? r.source : "rebar 래핑 감지"
        var parts: [String] = []
        if !r.version.isEmpty { parts.append("v\(r.version)") }
        parts.append(mode)
        if !date.isEmpty { parts.append(date) }
        parts.append(source)
        cell.detailLabel.stringValue = parts.joined(separator: " · ")
        cell.pathLabel.stringValue = abbreviateHome(r.path)
        cell.toolTip = r.path
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) { updateButtons() }

    @objc private func launchSelected() {
        guard let app = selectedRow?.app else { return }
        NSWorkspace.shared.open(app.url)
    }

    @objc private func revealSelected() {
        guard let app = selectedRow?.app else { return }
        NSWorkspace.shared.activateFileViewerSelecting([app.url])
    }

    @objc private func removeSelectedRecord() {
        guard let r = selectedRow, r.record != nil else { return }
        InstallRegistry.shared.remove(path: r.path, bundleID: r.record?.bundleID)
        reload()
    }

    @objc private func uninstallSelected() {
        guard let r = selectedRow else { return }
        if let app = r.app {
            onUninstallRequest?(app)
        } else {
            removeSelectedRecord()
        }
    }
}

// MARK: - Uninstall tab

final class UninstallTab: NSView, NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate {
    private let manager = ManagerCore()
    private let pickerView = NSView()
    private let reviewView = NSView()
    private let pickerTitle = uiLabel("앱 제거", size: 20, weight: .semibold)
    private let pickerCount = uiLabel("", size: 12, color: Palette.textMuted, monoDigits: true)
    private let searchField = NSSearchField()
    private let pickerScroll = NSScrollView()
    private let gridHost = FlippedView()
    private let pickerEmptyLabel = uiLabel("앱 없음", size: 12, color: Palette.textMuted, alignment: .center)
    private let pickerStatusLabel = uiLabel("", size: 12, color: Palette.textSecondary)
    private let backButton = NSButton(title: "앱 선택", target: nil, action: nil)
    private let iconFrame = CardView()
    private let iconView = NSImageView()
    private let nameLabel = uiLabel("", size: 20, weight: .semibold, alignment: .center)
    private let metaLabel = uiLabel("", size: 12, color: Palette.textSecondary, alignment: .center, monoDigits: true)
    private let pathLabel = uiLabel("", size: 11, color: Palette.textMuted, alignment: .center)
    private let statsCard = CardView()
    private let appSizeValue = uiLabel("—", size: 20, weight: .semibold, alignment: .center, monoDigits: true)
    private let leftoverCountValue = uiLabel("—", size: 20, weight: .semibold, alignment: .center, monoDigits: true)
    private let leftoverSizeValue = uiLabel("—", size: 20, weight: .semibold, alignment: .center, monoDigits: true)
    private let sectionLabel = uiLabel("연결 파일", size: 12, weight: .medium, color: Palette.textSecondary)
    private let selectAllButton = CircleCheckButton(label: "전체 선택")
    private let leftoverTable = NSTableView()
    private let leftoverEmptyLabel = uiLabel("검사 중", size: 12, color: Palette.textMuted, alignment: .center)
    private let logView = NSTextView()
    private let logEmptyLabel = uiLabel("기록 없음", size: 11, color: Palette.textMuted, alignment: .center)
    private let trashLabel = uiLabel("휴지통으로 이동", size: 13, color: Palette.textSecondary)
    private let trashToggle = ToggleSwitch(target: nil, action: nil)
    private let deleteButton = FilledButton(title: "앱 삭제", target: nil, action: nil)
    private var allApps: [ScannedApp] = []
    private var filteredApps: [ScannedApp] = []
    private var tileViews: [AppTileView] = []
    private var currentApp: ScannedApp?
    private var leftovers: [LeftoverItem] = []
    private var selectedFlags: [Bool] = []
    private var scanToken = UUID()
    private var working = false
    private var loadToken = UUID()
    var onDataChanged: (() -> Void)?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        translatesAutoresizingMaskIntoConstraints = false
        build()
    }
    required init?(coder: NSCoder) { fatalError() }

    private func statColumn(caption: String, value: NSTextField) -> NSView {
        let cap = uiLabel(caption, size: 11, color: Palette.textMuted, alignment: .center)
        let stack = NSStackView(views: [value, cap])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 4
        stack.translatesAutoresizingMaskIntoConstraints = false
        return stack
    }

    private func build() {
        pickerView.translatesAutoresizingMaskIntoConstraints = false
        reviewView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(pickerView)
        addSubview(reviewView)
        NSLayoutConstraint.activate([
            pickerView.topAnchor.constraint(equalTo: topAnchor),
            pickerView.leadingAnchor.constraint(equalTo: leadingAnchor),
            pickerView.trailingAnchor.constraint(equalTo: trailingAnchor),
            pickerView.bottomAnchor.constraint(equalTo: bottomAnchor),
            reviewView.topAnchor.constraint(equalTo: topAnchor),
            reviewView.leadingAnchor.constraint(equalTo: leadingAnchor),
            reviewView.trailingAnchor.constraint(equalTo: trailingAnchor),
            reviewView.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])

        buildPicker()
        buildReview()
        reviewView.isHidden = true
        clearReviewState()
        applyFilter()
    }

    private func buildPicker() {
        searchField.placeholderString = "앱 검색"
        searchField.delegate = self
        searchField.target = self
        searchField.action = #selector(searchChanged)
        searchField.translatesAutoresizingMaskIntoConstraints = false

        gridHost.frame = NSRect(x: 0, y: 0, width: 388, height: 1)
        pickerScroll.translatesAutoresizingMaskIntoConstraints = false
        pickerScroll.hasVerticalScroller = true
        pickerScroll.autohidesScrollers = true
        pickerScroll.drawsBackground = false
        pickerScroll.borderType = .noBorder
        pickerScroll.documentView = gridHost

        pickerEmptyLabel.translatesAutoresizingMaskIntoConstraints = false
        pickerStatusLabel.translatesAutoresizingMaskIntoConstraints = false

        pickerView.addSubview(pickerTitle)
        pickerView.addSubview(pickerCount)
        pickerView.addSubview(searchField)
        pickerView.addSubview(pickerScroll)
        pickerView.addSubview(pickerEmptyLabel)
        pickerView.addSubview(pickerStatusLabel)
        NSLayoutConstraint.activate([
            pickerTitle.topAnchor.constraint(equalTo: pickerView.topAnchor, constant: 16),
            pickerTitle.leadingAnchor.constraint(equalTo: pickerView.leadingAnchor, constant: 16),
            pickerCount.centerYAnchor.constraint(equalTo: pickerTitle.centerYAnchor),
            pickerCount.trailingAnchor.constraint(equalTo: pickerView.trailingAnchor, constant: -16),
            searchField.topAnchor.constraint(equalTo: pickerTitle.bottomAnchor, constant: 12),
            searchField.leadingAnchor.constraint(equalTo: pickerView.leadingAnchor, constant: 16),
            searchField.trailingAnchor.constraint(equalTo: pickerView.trailingAnchor, constant: -16),
            searchField.heightAnchor.constraint(equalToConstant: 32),
            pickerScroll.topAnchor.constraint(equalTo: searchField.bottomAnchor, constant: 12),
            pickerScroll.leadingAnchor.constraint(equalTo: pickerView.leadingAnchor, constant: 16),
            pickerScroll.trailingAnchor.constraint(equalTo: pickerView.trailingAnchor, constant: -16),
            pickerScroll.bottomAnchor.constraint(equalTo: pickerStatusLabel.topAnchor, constant: -8),
            pickerEmptyLabel.centerXAnchor.constraint(equalTo: pickerScroll.centerXAnchor),
            pickerEmptyLabel.centerYAnchor.constraint(equalTo: pickerScroll.centerYAnchor),
            pickerStatusLabel.leadingAnchor.constraint(equalTo: pickerView.leadingAnchor, constant: 16),
            pickerStatusLabel.trailingAnchor.constraint(lessThanOrEqualTo: pickerView.trailingAnchor, constant: -16),
            pickerStatusLabel.bottomAnchor.constraint(equalTo: pickerView.bottomAnchor, constant: -14),
        ])
    }

    private func buildReview() {
        backButton.isBordered = false
        backButton.font = NSFont.systemFont(ofSize: 13, weight: .medium)
        backButton.contentTintColor = Palette.accent
        if let img = NSImage(systemSymbolName: "chevron.left", accessibilityDescription: nil)?
            .withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 12, weight: .semibold)) {
            backButton.image = img
            backButton.imagePosition = .imageLeading
        }
        backButton.target = self
        backButton.action = #selector(backTapped)
        backButton.translatesAutoresizingMaskIntoConstraints = false

        iconFrame.radius = 20
        iconFrame.addSubview(iconView)
        iconView.translatesAutoresizingMaskIntoConstraints = false
        iconView.imageScaling = .scaleProportionallyUpOrDown
        NSLayoutConstraint.activate([
            iconView.centerXAnchor.constraint(equalTo: iconFrame.centerXAnchor),
            iconView.centerYAnchor.constraint(equalTo: iconFrame.centerYAnchor),
            iconView.widthAnchor.constraint(equalToConstant: 56),
            iconView.heightAnchor.constraint(equalToConstant: 56),
        ])

        statsCard.radius = 14
        let c1 = statColumn(caption: "앱 크기", value: appSizeValue)
        let c2 = statColumn(caption: "연결 파일", value: leftoverCountValue)
        let c3 = statColumn(caption: "정리 용량", value: leftoverSizeValue)
        let s1 = LineView()
        let s2 = LineView()
        let statsStack = NSStackView(views: [c1, s1, c2, s2, c3])
        statsStack.orientation = .horizontal
        statsStack.alignment = .centerY
        statsStack.distribution = .fill
        statsStack.translatesAutoresizingMaskIntoConstraints = false
        statsCard.addSubview(statsStack)
        NSLayoutConstraint.activate([
            statsStack.centerYAnchor.constraint(equalTo: statsCard.centerYAnchor),
            statsStack.leadingAnchor.constraint(equalTo: statsCard.leadingAnchor, constant: 8),
            statsStack.trailingAnchor.constraint(equalTo: statsCard.trailingAnchor, constant: -8),
            c1.widthAnchor.constraint(equalTo: c2.widthAnchor),
            c2.widthAnchor.constraint(equalTo: c3.widthAnchor),
            s1.widthAnchor.constraint(equalToConstant: 1),
            s1.heightAnchor.constraint(equalToConstant: 32),
            s2.widthAnchor.constraint(equalToConstant: 1),
            s2.heightAnchor.constraint(equalToConstant: 32),
        ])

        let lcol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("leftover"))
        lcol.resizingMask = .autoresizingMask
        leftoverTable.addTableColumn(lcol)
        styleTable(leftoverTable)
        leftoverTable.rowHeight = 48
        leftoverTable.selectionHighlightStyle = .none
        leftoverTable.dataSource = self
        leftoverTable.delegate = self
        leftoverTable.tag = 2
        let leftoverScroll = makeScrollTable(leftoverTable)
        let leftoverCard = CardView()
        leftoverCard.addSubview(leftoverScroll)
        leftoverEmptyLabel.translatesAutoresizingMaskIntoConstraints = false
        leftoverCard.addSubview(leftoverEmptyLabel)
        NSLayoutConstraint.activate([
            leftoverScroll.topAnchor.constraint(equalTo: leftoverCard.topAnchor, constant: 1),
            leftoverScroll.leadingAnchor.constraint(equalTo: leftoverCard.leadingAnchor, constant: 1),
            leftoverScroll.trailingAnchor.constraint(equalTo: leftoverCard.trailingAnchor, constant: -1),
            leftoverScroll.bottomAnchor.constraint(equalTo: leftoverCard.bottomAnchor, constant: -1),
            leftoverEmptyLabel.centerXAnchor.constraint(equalTo: leftoverCard.centerXAnchor),
            leftoverEmptyLabel.centerYAnchor.constraint(equalTo: leftoverCard.centerYAnchor),
        ])

        selectAllButton.target = self
        selectAllButton.action = #selector(toggleSelectAll)
        selectAllButton.isEnabled = false

        let logCard = makeLogScroll(logView, inset: NSSize(width: 8, height: 8))
        logEmptyLabel.translatesAutoresizingMaskIntoConstraints = false
        logCard.addSubview(logEmptyLabel)
        NSLayoutConstraint.activate([
            logEmptyLabel.centerXAnchor.constraint(equalTo: logCard.centerXAnchor),
            logEmptyLabel.centerYAnchor.constraint(equalTo: logCard.centerYAnchor),
        ])

        trashLabel.translatesAutoresizingMaskIntoConstraints = false
        trashToggle.target = self
        trashToggle.action = #selector(trashToggled)
        trashToggle.state = .on
        deleteButton.fillColor = Palette.danger
        deleteButton.titleColor = .white
        deleteButton.cornerRadius = 10
        deleteButton.target = self
        deleteButton.action = #selector(deleteClicked)
        deleteButton.isEnabled = false

        for v in [backButton, iconFrame, nameLabel, metaLabel, pathLabel, statsCard, sectionLabel, selectAllButton, leftoverCard, logCard, trashLabel, trashToggle, deleteButton] as [NSView] {
            reviewView.addSubview(v)
        }
        NSLayoutConstraint.activate([
            backButton.topAnchor.constraint(equalTo: reviewView.topAnchor, constant: 12),
            backButton.leadingAnchor.constraint(equalTo: reviewView.leadingAnchor, constant: 12),
            backButton.heightAnchor.constraint(equalToConstant: 24),
            iconFrame.topAnchor.constraint(equalTo: backButton.bottomAnchor, constant: 10),
            iconFrame.centerXAnchor.constraint(equalTo: reviewView.centerXAnchor),
            iconFrame.widthAnchor.constraint(equalToConstant: 84),
            iconFrame.heightAnchor.constraint(equalToConstant: 84),
            nameLabel.topAnchor.constraint(equalTo: iconFrame.bottomAnchor, constant: 10),
            nameLabel.leadingAnchor.constraint(greaterThanOrEqualTo: reviewView.leadingAnchor, constant: 16),
            nameLabel.trailingAnchor.constraint(lessThanOrEqualTo: reviewView.trailingAnchor, constant: -16),
            nameLabel.centerXAnchor.constraint(equalTo: reviewView.centerXAnchor),
            metaLabel.topAnchor.constraint(equalTo: nameLabel.bottomAnchor, constant: 2),
            metaLabel.centerXAnchor.constraint(equalTo: reviewView.centerXAnchor),
            pathLabel.topAnchor.constraint(equalTo: metaLabel.bottomAnchor, constant: 2),
            pathLabel.leadingAnchor.constraint(greaterThanOrEqualTo: reviewView.leadingAnchor, constant: 20),
            pathLabel.trailingAnchor.constraint(lessThanOrEqualTo: reviewView.trailingAnchor, constant: -20),
            pathLabel.centerXAnchor.constraint(equalTo: reviewView.centerXAnchor),
            statsCard.topAnchor.constraint(equalTo: pathLabel.bottomAnchor, constant: 14),
            statsCard.leadingAnchor.constraint(equalTo: reviewView.leadingAnchor, constant: 16),
            statsCard.trailingAnchor.constraint(equalTo: reviewView.trailingAnchor, constant: -16),
            statsCard.heightAnchor.constraint(equalToConstant: 72),
            sectionLabel.topAnchor.constraint(equalTo: statsCard.bottomAnchor, constant: 14),
            sectionLabel.leadingAnchor.constraint(equalTo: reviewView.leadingAnchor, constant: 16),
            selectAllButton.centerYAnchor.constraint(equalTo: sectionLabel.centerYAnchor),
            selectAllButton.trailingAnchor.constraint(equalTo: reviewView.trailingAnchor, constant: -16),
            leftoverCard.topAnchor.constraint(equalTo: sectionLabel.bottomAnchor, constant: 8),
            leftoverCard.leadingAnchor.constraint(equalTo: reviewView.leadingAnchor, constant: 16),
            leftoverCard.trailingAnchor.constraint(equalTo: reviewView.trailingAnchor, constant: -16),
            leftoverCard.heightAnchor.constraint(greaterThanOrEqualToConstant: 80),
            logCard.topAnchor.constraint(equalTo: leftoverCard.bottomAnchor, constant: 10),
            logCard.leadingAnchor.constraint(equalTo: reviewView.leadingAnchor, constant: 16),
            logCard.trailingAnchor.constraint(equalTo: reviewView.trailingAnchor, constant: -16),
            logCard.heightAnchor.constraint(equalToConstant: 44),
            trashToggle.bottomAnchor.constraint(equalTo: deleteButton.topAnchor, constant: -10),
            trashToggle.trailingAnchor.constraint(equalTo: reviewView.trailingAnchor, constant: -16),
            trashToggle.widthAnchor.constraint(equalToConstant: 44),
            trashToggle.heightAnchor.constraint(equalToConstant: 24),
            trashLabel.centerYAnchor.constraint(equalTo: trashToggle.centerYAnchor),
            trashLabel.leadingAnchor.constraint(equalTo: reviewView.leadingAnchor, constant: 16),
            logCard.bottomAnchor.constraint(equalTo: trashToggle.topAnchor, constant: -10),
            deleteButton.leadingAnchor.constraint(equalTo: reviewView.leadingAnchor, constant: 16),
            deleteButton.trailingAnchor.constraint(equalTo: reviewView.trailingAnchor, constant: -16),
            deleteButton.bottomAnchor.constraint(equalTo: reviewView.bottomAnchor, constant: -16),
            deleteButton.heightAnchor.constraint(equalToConstant: 44),
        ])
    }

    private func rebuildGrid() {
        for v in tileViews { v.removeFromSuperview() }
        tileViews = []
        let width: CGFloat = 388
        let gap: CGFloat = 10
        let tileW = floor((width - gap) / 2)
        let tileH: CGFloat = 110
        let rowGap: CGFloat = 10
        for (i, app) in filteredApps.enumerated() {
            let tile = AppTileView(app: app)
            tile.onTap = { [weak self] in self?.showReview(for: app) }
            let col = i % 2
            let row = i / 2
            tile.frame = NSRect(x: CGFloat(col) * (tileW + gap), y: CGFloat(row) * (tileH + rowGap), width: tileW, height: tileH)
            gridHost.addSubview(tile)
            tileViews.append(tile)
        }
        let rows = (filteredApps.count + 1) / 2
        let height = max(CGFloat(rows) * (tileH + rowGap) - rowGap, 1)
        gridHost.frame = NSRect(x: 0, y: 0, width: width, height: height)
        pickerEmptyLabel.isHidden = !filteredApps.isEmpty
        pickerCount.stringValue = "\(filteredApps.count)개"
    }

    private func applyFilter() {
        let q = searchField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        filteredApps = q.isEmpty ? allApps : allApps.filter { $0.name.lowercased().contains(q) || $0.bundleID.lowercased().contains(q) }
        rebuildGrid()
    }

    @objc func reloadApps(selecting path: String? = nil) {
        let token = UUID()
        loadToken = token
        DispatchQueue.global(qos: .userInitiated).async {
            let apps = self.manager.discoverApps()
            DispatchQueue.main.async {
                guard self.loadToken == token else { return }
                self.allApps = apps
                self.applyFilter()
                if let path, let app = apps.first(where: { $0.url.standardizedFileURL.path == path }) {
                    self.showReview(for: app)
                }
            }
        }
    }

    func selectApp(_ app: ScannedApp) {
        reloadApps(selecting: app.url.standardizedFileURL.path)
    }

    @objc private func searchChanged() { applyFilter() }
    func controlTextDidChange(_ obj: Notification) { applyFilter() }

    private func clearReviewState() {
        currentApp = nil
        leftovers = []
        selectedFlags = []
        leftoverTable.reloadData()
        appSizeValue.stringValue = "—"
        leftoverCountValue.stringValue = "—"
        leftoverSizeValue.stringValue = "—"
        leftoverEmptyLabel.stringValue = "검사 중"
        leftoverEmptyLabel.isHidden = false
        selectAllButton.isEnabled = false
        selectAllButton.state = .off
        deleteButton.isEnabled = false
        deleteButton.title = trashToggle.state == .on ? "휴지통으로 이동" : "삭제"
        logEmptyLabel.isHidden = !logView.string.isEmpty
    }

    private func showReview(for app: ScannedApp) {
        pickerStatusLabel.stringValue = ""
        pickerView.isHidden = true
        reviewView.isHidden = false
        beginReview(for: app)
    }

    @objc private func backTapped() {
        guard !working else { return }
        reviewView.isHidden = true
        pickerView.isHidden = false
        clearReviewState()
        applyFilter()
    }

    private func beginReview(for app: ScannedApp) {
        guard !working else { return }
        currentApp = app
        leftovers = []
        selectedFlags = []
        leftoverTable.reloadData()
        iconView.image = NSWorkspace.shared.icon(forFile: app.url.path)
        nameLabel.stringValue = app.name
        metaLabel.stringValue = [app.version.isEmpty ? nil : "v\(app.version)", app.wrapped ? "arm64 래핑" : app.architecture].compactMap { $0 }.joined(separator: " · ")
        pathLabel.stringValue = abbreviateHome(app.url.path)
        pathLabel.toolTip = app.url.path
        appSizeValue.stringValue = "—"
        leftoverCountValue.stringValue = "—"
        leftoverSizeValue.stringValue = "—"
        leftoverEmptyLabel.stringValue = "검사 중"
        leftoverEmptyLabel.isHidden = false
        selectAllButton.isEnabled = false
        selectAllButton.state = .off
        deleteButton.isEnabled = false
        let token = UUID()
        scanToken = token
        DispatchQueue.global(qos: .userInitiated).async {
            let items = self.manager.scanLeftovers(for: app)
            let appSize = self.manager.sizeOf(app.url)
            DispatchQueue.main.async {
                guard self.scanToken == token, self.currentApp?.url == app.url else { return }
                self.leftovers = items
                self.selectedFlags = Array(repeating: true, count: items.count)
                self.leftoverTable.reloadData()
                let total = items.reduce(Int64(0)) { $0 + $1.size }
                self.appSizeValue.stringValue = formatBytes(appSize)
                self.leftoverCountValue.stringValue = "\(items.count)"
                self.leftoverSizeValue.stringValue = formatBytes(total)
                self.leftoverEmptyLabel.stringValue = "연결 파일 없음"
                self.leftoverEmptyLabel.isHidden = !items.isEmpty
                self.selectAllButton.isEnabled = !items.isEmpty
                self.selectAllButton.state = items.isEmpty ? .off : .on
                self.updateSelectionSummary()
            }
        }
    }

    private func updateSelectionSummary() {
        guard currentApp != nil else {
            deleteButton.isEnabled = false
            return
        }
        let chosen = zip(leftovers, selectedFlags).filter { $0.1 }.map { $0.0 }
        let allOn = !selectedFlags.isEmpty && selectedFlags.allSatisfy { $0 }
        let noneOn = selectedFlags.isEmpty || selectedFlags.allSatisfy { !$0 }
        selectAllButton.state = allOn ? .on : (noneOn ? .off : .mixed)
        let trash = trashToggle.state == .on
        if chosen.isEmpty {
            deleteButton.title = trash ? "휴지통으로 이동" : "앱 삭제"
        } else {
            deleteButton.title = "\(chosen.count)개 \(trash ? "이동" : "삭제")"
        }
        deleteButton.isEnabled = !working
    }

    func numberOfRows(in tableView: NSTableView) -> Int {
        leftovers.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let id = NSUserInterfaceItemIdentifier("LeftoverCell")
        let cell = (tableView.makeView(withIdentifier: id, owner: self) as? LeftoverCellView) ?? {
            let c = LeftoverCellView(frame: .zero); c.identifier = id; return c
        }()
        let item = leftovers[row]
        cell.index = row
        cell.checkbox.state = (row < selectedFlags.count && selectedFlags[row]) ? .on : .off
        cell.titleLabel.stringValue = abbreviateHome(item.url.path)
        cell.toolTip = item.url.path
        cell.detailLabel.stringValue = item.kind + (item.requiresAdmin ? " · 관리자 권한" : "")
        cell.sizeLabel.stringValue = formatBytes(item.size)
        cell.onToggle = { [weak self] idx, on in
            guard let self, idx < self.selectedFlags.count else { return }
            self.selectedFlags[idx] = on
            self.updateSelectionSummary()
        }
        return cell
    }

    @objc private func toggleSelectAll() {
        let on = selectAllButton.state == .on
        selectedFlags = Array(repeating: on, count: selectedFlags.count)
        leftoverTable.reloadData()
        updateSelectionSummary()
    }

    @objc private func trashToggled() { updateSelectionSummary() }

    @objc private func deleteClicked() {
        guard let app = currentApp, !working else { return }
        let chosen = zip(leftovers, selectedFlags).filter { $0.1 }.map { $0.0 }
        let trash = trashToggle.state == .on
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "\(app.name) 삭제"
        alert.informativeText = "앱과 선택한 항목 \(chosen.count)개를 " + (trash ? "휴지통으로 이동합니다." : "영구 삭제합니다.")
        alert.addButton(withTitle: trash ? "휴지통으로 이동" : "영구 삭제")
        alert.addButton(withTitle: "취소")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        working = true
        deleteButton.isEnabled = false
        selectAllButton.isEnabled = false
        logView.string = ""
        logEmptyLabel.isHidden = true
        appendLog("\(app.name) 삭제")
        let manager = self.manager
        DispatchQueue.global(qos: .userInitiated).async {
            let result = manager.uninstall(app: app, leftovers: chosen, moveToTrash: trash, logger: { line in
                DispatchQueue.main.async { self.appendLog(line) }
            })
            DispatchQueue.main.async {
                self.working = false
                let done = result.removed.count + result.trashed.count
                let failed = result.failed.count
                self.appendLog("처리 \(done)개 · 실패 \(failed)개")
                self.onDataChanged?()
                let message = trash ? "\(done)개 이동 · \(failed)개 실패" : "\(done)개 삭제 · \(failed)개 실패"
                self.reviewView.isHidden = true
                self.pickerView.isHidden = false
                self.clearReviewState()
                self.pickerStatusLabel.stringValue = message
                self.pickerStatusLabel.textColor = failed == 0 ? Palette.good : Palette.warn
                self.reloadApps()
            }
        }
    }

    private func appendLog(_ line: String) {
        logEmptyLabel.isHidden = true
        if let storage = logView.textStorage {
            storage.append(NSAttributedString(string: line + "\n", attributes: [
                .font: NSFont.monospacedSystemFont(ofSize: 11, weight: .regular),
                .foregroundColor: Palette.textSecondary,
            ]))
        }
        logView.scrollToEndOfDocument(nil)
    }
}

// MARK: - App delegate

final class AppDelegate: NSObject, NSApplicationDelegate {
    private let core = InstallerCore()
    private let manager = ManagerCore()
    private var window: NSWindow!
    private var segmented: NSSegmentedControl!
    private var container: NSView!
    private var installTab: InstallTab!
    private var manageTab: ManageTab!
    private var uninstallTab: UninstallTab!
    private var pendingURLs: [URL]?

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMenu()
        buildWindow()
        if let urls = pendingURLs, !urls.isEmpty {
            pendingURLs = nil
            showTab(0)
            DispatchQueue.main.async { self.installTab.install(urls) }
        }
    }

    private func buildMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem()
        main.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(NSMenuItem(title: "Reverse Rosetta 종료", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        appItem.submenu = appMenu
        let fileItem = NSMenuItem()
        main.addItem(fileItem)
        let fileMenu = NSMenu(title: "파일")
        let open = NSMenuItem(title: "앱 설치…", action: #selector(browseInstall), keyEquivalent: "o")
        open.target = self
        fileMenu.addItem(open)
        let refresh = NSMenuItem(title: "목록 새로고침", action: #selector(refreshCurrentTab), keyEquivalent: "r")
        refresh.target = self
        fileMenu.addItem(refresh)
        fileItem.submenu = fileMenu
        let viewItem = NSMenuItem()
        main.addItem(viewItem)
        let viewMenu = NSMenu(title: "보기")
        for (i, title) in ["설치", "설치한 앱", "앱 삭제"].enumerated() {
            let item = NSMenuItem(title: title, action: #selector(selectTabFromMenu(_:)), keyEquivalent: "\(i + 1)")
            item.tag = i
            item.target = self
            viewMenu.addItem(item)
        }
        viewItem.submenu = viewMenu
        NSApp.mainMenu = main
    }

    private func buildWindow() {
        let W: CGFloat = 420, H: CGFloat = 782
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: W, height: H),
                          styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Reverse Rosetta"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isReleasedWhenClosed = false
        window.backgroundColor = Palette.base
        window.center()
        let content = BackgroundView(frame: NSRect(x: 0, y: 0, width: W, height: H))
        window.contentView = content

        let title = uiLabel("Reverse Rosetta", size: 17, weight: .semibold)

        segmented = NSSegmentedControl(labels: ["설치", "설치한 앱", "앱 삭제"], trackingMode: .selectOne, target: self, action: #selector(tabChanged))
        segmented.selectedSegment = 0
        segmented.segmentStyle = .rounded
        segmented.controlSize = .small
        segmented.translatesAutoresizingMaskIntoConstraints = false

        let sep = LineView()

        container = NSView()
        container.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(title); content.addSubview(segmented); content.addSubview(sep); content.addSubview(container)
        NSLayoutConstraint.activate([
            title.topAnchor.constraint(equalTo: content.topAnchor, constant: 16),
            title.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
            segmented.centerYAnchor.constraint(equalTo: title.centerYAnchor),
            segmented.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),
            sep.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 12),
            sep.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            sep.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            sep.heightAnchor.constraint(equalToConstant: 1),
            container.topAnchor.constraint(equalTo: sep.bottomAnchor),
            container.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            container.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            container.bottomAnchor.constraint(equalTo: content.bottomAnchor),
        ])

        installTab = InstallTab(core: core)
        manageTab = ManageTab()
        uninstallTab = UninstallTab()
        for tab in [installTab!, manageTab!, uninstallTab!] as [NSView] {
            container.addSubview(tab)
            NSLayoutConstraint.activate([
                tab.topAnchor.constraint(equalTo: container.topAnchor),
                tab.leadingAnchor.constraint(equalTo: container.leadingAnchor),
                tab.trailingAnchor.constraint(equalTo: container.trailingAnchor),
                tab.bottomAnchor.constraint(equalTo: container.bottomAnchor),
            ])
        }
        installTab.onInstallFinished = { [weak self] in
            self?.manageTab.reload()
            self?.uninstallTab.reloadApps()
        }
        manageTab.onUninstallRequest = { [weak self] app in
            self?.showTab(2)
            self?.uninstallTab.selectApp(app)
        }
        uninstallTab.onDataChanged = { [weak self] in
            self?.manageTab.reload()
        }
        showTab(0)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func tabChanged() { showTab(segmented.selectedSegment) }

    @objc private func selectTabFromMenu(_ sender: NSMenuItem) { showTab(sender.tag) }

    private func showTab(_ index: Int) {
        segmented.selectedSegment = index
        installTab.isHidden = index != 0
        manageTab.isHidden = index != 1
        uninstallTab.isHidden = index != 2
        if index == 1 { manageTab.reload() }
        if index == 2 { uninstallTab.reloadApps() }
    }

    @objc private func browseInstall() {
        showTab(0)
        guard !installTab.busy else { return }
        let panel = NSOpenPanel()
        panel.title = "앱 선택"
        panel.prompt = "선택"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false
        panel.allowedContentTypes = [.applicationBundle, .diskImage, .zip]
        if panel.runModal() == .OK { installTab.install(panel.urls) }
    }

    @objc private func refreshCurrentTab() {
        if segmented.selectedSegment == 1 { manageTab.reload() }
        if segmented.selectedSegment == 2 { uninstallTab.reloadApps() }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if window == nil { pendingURLs = urls; return }
        showTab(0)
        installTab.install(urls)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}
