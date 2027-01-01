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
    var drawsSeparator = false { didSet { needsDisplay = true } }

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
            (selectedMode ? Palette.raised : Palette.card).setFill()
            bounds.fill()
            if selectedMode {
                Palette.accent.setFill()
                NSRect(x: 0, y: 0, width: bounds.width, height: 2).fill()
            }
            if drawsSeparator {
                Palette.hairline.setFill()
                NSRect(x: bounds.width - 1, y: 0, width: 1, height: bounds.height).fill()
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
    private var liveModeButton: ModeButton!
    private var nativeModeButton: ModeButton!
    private var statusLabel: NSTextField!
    private var logView: NSTextView!
    private var spinner: NSProgressIndicator!
    private var browseButton: FilledButton!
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
        liveModeButton = ModeButton(title: "실시간 번역", target: self, action: #selector(selectLive))
        nativeModeButton = ModeButton(title: "네이티브 번역", target: self, action: #selector(selectNative))
        liveModeButton.drawsSeparator = true
        liveModeButton.selectedMode = true
        let modeBar = NSStackView(views: [liveModeButton, nativeModeButton])
        modeBar.orientation = .horizontal
        modeBar.distribution = .fillEqually
        modeBar.spacing = 0
        modeBar.translatesAutoresizingMaskIntoConstraints = false
        let modeRule = LineView()
        addSubview(modeBar)
        addSubview(modeRule)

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

        spinner = NSProgressIndicator()
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isIndeterminate = true
        spinner.isHidden = true
        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.widthAnchor.constraint(equalToConstant: 16).isActive = true
        spinner.heightAnchor.constraint(equalToConstant: 16).isActive = true

        statusLabel = uiLabel("", size: 12, color: Palette.textSecondary)
        let statusRow = NSStackView(views: [spinner, statusLabel])
        statusRow.orientation = .horizontal
        statusRow.alignment = .centerY
        statusRow.spacing = 8
        statusRow.translatesAutoresizingMaskIntoConstraints = false

        logView = NSTextView(frame: NSRect(x: 0, y: 0, width: 320, height: 200))
        let logCard = makeLogScroll(logView, inset: NSSize(width: 12, height: 12))

        browseButton = FilledButton(title: "파일 선택", target: self, action: #selector(browse))

        addSubview(dropZone)
        addSubview(statusRow)
        addSubview(logCard)
        addSubview(browseButton)
        NSLayoutConstraint.activate([
            modeBar.topAnchor.constraint(equalTo: topAnchor),
            modeBar.leadingAnchor.constraint(equalTo: leadingAnchor),
            modeBar.trailingAnchor.constraint(equalTo: trailingAnchor),
            modeBar.heightAnchor.constraint(equalToConstant: 48),
            modeRule.topAnchor.constraint(equalTo: modeBar.bottomAnchor),
            modeRule.leadingAnchor.constraint(equalTo: leadingAnchor),
            modeRule.trailingAnchor.constraint(equalTo: trailingAnchor),
            modeRule.heightAnchor.constraint(equalToConstant: 1),
            dropZone.topAnchor.constraint(equalTo: modeRule.bottomAnchor, constant: 16),
            dropZone.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            dropZone.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            statusRow.topAnchor.constraint(equalTo: dropZone.bottomAnchor, constant: 12),
            statusRow.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            statusRow.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -16),
            logCard.topAnchor.constraint(equalTo: statusRow.bottomAnchor, constant: 8),
            logCard.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            logCard.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            logCard.bottomAnchor.constraint(equalTo: browseButton.topAnchor, constant: -12),
            browseButton.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            browseButton.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -16),
            browseButton.widthAnchor.constraint(equalToConstant: 132),
            browseButton.heightAnchor.constraint(equalToConstant: 44),
        ])
    }

    @objc private func selectLive() {
        guard !busy else { return }
        mode = .live
        syncMode()
    }

    @objc private func selectNative() {
        guard !busy else { return }
        mode = .native
        syncMode()
    }

    private func syncMode() {
        liveModeButton.selectedMode = mode == .live
        nativeModeButton.selectedMode = mode == .native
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
                DispatchQueue.main.async {
                    self.appendLog("")
                    self.appendLog(url.lastPathComponent)
                }
                do {
                    let outcome = try core.install(url, logger: { line in DispatchQueue.main.async { self.appendLog(line) } }, mode: mode)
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
        if busy { spinner.isHidden = false; spinner.startAnimation(nil) } else { spinner.stopAnimation(nil); spinner.isHidden = true }
        browseButton.isEnabled = !busy
        liveModeButton.isEnabled = !busy
        nativeModeButton.isEnabled = !busy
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

final class AppCellView: NSTableCellView {
    let iconView = NSImageView()
    let titleLabel = uiLabel("", size: 13, weight: .medium)
    let detailLabel = uiLabel("", size: 12, color: Palette.textSecondary)

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        iconView.translatesAutoresizingMaskIntoConstraints = false
        iconView.imageScaling = .scaleProportionallyUpOrDown
        addSubview(iconView); addSubview(titleLabel); addSubview(detailLabel)
        NSLayoutConstraint.activate([
            iconView.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 8),
            iconView.centerYAnchor.constraint(equalTo: centerYAnchor),
            iconView.widthAnchor.constraint(equalToConstant: 24),
            iconView.heightAnchor.constraint(equalToConstant: 24),
            titleLabel.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: 8),
            titleLabel.topAnchor.constraint(equalTo: topAnchor, constant: 6),
            titleLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -8),
            detailLabel.leadingAnchor.constraint(equalTo: titleLabel.leadingAnchor),
            detailLabel.topAnchor.constraint(equalTo: titleLabel.bottomAnchor, constant: 1),
            detailLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -8),
        ])
    }
    required init?(coder: NSCoder) { fatalError() }

    override var backgroundStyle: NSView.BackgroundStyle {
        didSet {
            let selected = backgroundStyle == .emphasized || backgroundStyle == .lowered
            titleLabel.textColor = selected ? .alternateSelectedControlTextColor : Palette.textPrimary
            detailLabel.textColor = selected ? NSColor.alternateSelectedControlTextColor.withAlphaComponent(0.85) : Palette.textSecondary
        }
    }
}

final class LeftoverCellView: NSTableCellView {
    let checkbox = NSButton(checkboxWithTitle: "", target: nil, action: nil)
    let titleLabel = uiLabel("", size: 12, weight: .medium)
    let detailLabel = uiLabel("", size: 11, color: Palette.textSecondary)
    let sizeLabel = uiLabel("", size: 12, color: Palette.textSecondary, alignment: .right, monoDigits: true)
    var index = 0
    var onToggle: ((Int, Bool) -> Void)?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        checkbox.translatesAutoresizingMaskIntoConstraints = false
        checkbox.target = self
        checkbox.action = #selector(toggled)
        addSubview(checkbox); addSubview(titleLabel); addSubview(detailLabel); addSubview(sizeLabel)
        sizeLabel.setContentHuggingPriority(.required, for: .horizontal)
        sizeLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
        NSLayoutConstraint.activate([
            checkbox.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            checkbox.centerYAnchor.constraint(equalTo: centerYAnchor),
            titleLabel.leadingAnchor.constraint(equalTo: checkbox.trailingAnchor, constant: 4),
            titleLabel.topAnchor.constraint(equalTo: topAnchor, constant: 5),
            titleLabel.trailingAnchor.constraint(lessThanOrEqualTo: sizeLabel.leadingAnchor, constant: -12),
            detailLabel.leadingAnchor.constraint(equalTo: titleLabel.leadingAnchor),
            detailLabel.topAnchor.constraint(equalTo: titleLabel.bottomAnchor, constant: 1),
            sizeLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            sizeLabel.centerYAnchor.constraint(equalTo: centerYAnchor),
            sizeLabel.widthAnchor.constraint(greaterThanOrEqualToConstant: 60),
        ])
    }
    required init?(coder: NSCoder) { fatalError() }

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
    private let searchField = NSSearchField()
    private let appTable = NSTableView()
    private let iconView = NSImageView()
    private let nameLabel = uiLabel("앱 선택", size: 18, weight: .semibold)
    private let detailLabel = uiLabel("", size: 12, color: Palette.textSecondary, monoDigits: true)
    private let pathLabel = uiLabel("", size: 11, color: Palette.textMuted)
    private let statusLabel = uiLabel("", size: 12, color: Palette.textSecondary, wraps: true, lines: 2)
    private let selectAllCheckbox = NSButton(checkboxWithTitle: "전체 선택", target: nil, action: nil)
    private let trashCheckbox = NSButton(checkboxWithTitle: "휴지통으로 이동", target: nil, action: nil)
    private let deleteButton = FilledButton(title: "앱 삭제", target: nil, action: nil)
    private let leftoverTable = NSTableView()
    private let logView = NSTextView()
    private var allApps: [ScannedApp] = []
    private var filteredApps: [ScannedApp] = []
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

    private func build() {
        searchField.placeholderString = "앱 검색"
        searchField.delegate = self
        searchField.translatesAutoresizingMaskIntoConstraints = false
        searchField.target = self
        searchField.action = #selector(searchChanged)

        let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("app"))
        col.resizingMask = .autoresizingMask
        appTable.addTableColumn(col)
        styleTable(appTable)
        appTable.rowHeight = 48
        appTable.dataSource = self
        appTable.delegate = self
        appTable.tag = 1
        appTable.target = self
        appTable.doubleAction = nil
        let leftScroll = makeScrollTable(appTable)
        let leftCard = CardView()
        leftCard.addSubview(leftScroll)
        NSLayoutConstraint.activate([
            leftScroll.topAnchor.constraint(equalTo: leftCard.topAnchor, constant: 1),
            leftScroll.leadingAnchor.constraint(equalTo: leftCard.leadingAnchor, constant: 1),
            leftScroll.trailingAnchor.constraint(equalTo: leftCard.trailingAnchor, constant: -1),
            leftScroll.bottomAnchor.constraint(equalTo: leftCard.bottomAnchor, constant: -1),
        ])

        iconView.translatesAutoresizingMaskIntoConstraints = false
        iconView.imageScaling = .scaleProportionallyUpOrDown
        iconView.contentTintColor = Palette.textMuted
        selectAllCheckbox.target = self
        selectAllCheckbox.action = #selector(toggleSelectAll)
        selectAllCheckbox.translatesAutoresizingMaskIntoConstraints = false
        selectAllCheckbox.isEnabled = false
        selectAllCheckbox.font = NSFont.systemFont(ofSize: 12)

        let lcol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("leftover"))
        lcol.resizingMask = .autoresizingMask
        leftoverTable.addTableColumn(lcol)
        styleTable(leftoverTable)
        leftoverTable.rowHeight = 44
        leftoverTable.selectionHighlightStyle = .none
        leftoverTable.dataSource = self
        leftoverTable.delegate = self
        leftoverTable.tag = 2
        let leftoverScroll = makeScrollTable(leftoverTable)
        let leftoverCard = CardView()
        leftoverCard.addSubview(leftoverScroll)
        NSLayoutConstraint.activate([
            leftoverScroll.topAnchor.constraint(equalTo: leftoverCard.topAnchor, constant: 1),
            leftoverScroll.leadingAnchor.constraint(equalTo: leftoverCard.leadingAnchor, constant: 1),
            leftoverScroll.trailingAnchor.constraint(equalTo: leftoverCard.trailingAnchor, constant: -1),
            leftoverScroll.bottomAnchor.constraint(equalTo: leftoverCard.bottomAnchor, constant: -1),
        ])

        trashCheckbox.state = .on
        trashCheckbox.target = self
        trashCheckbox.action = #selector(trashToggled)
        trashCheckbox.translatesAutoresizingMaskIntoConstraints = false
        trashCheckbox.font = NSFont.systemFont(ofSize: 12)
        deleteButton.bezelStyle = .rounded
        deleteButton.target = self
        deleteButton.action = #selector(deleteClicked)
        deleteButton.isEnabled = false
        deleteButton.translatesAutoresizingMaskIntoConstraints = false

        let logCard = makeLogScroll(logView, inset: NSSize(width: 8, height: 8))

        let headerText = NSStackView(views: [nameLabel, detailLabel, pathLabel])
        headerText.orientation = .vertical
        headerText.alignment = .leading
        headerText.spacing = 2
        let headerStack = NSStackView(views: [iconView, headerText])
        headerStack.orientation = .horizontal
        headerStack.alignment = .centerY
        headerStack.spacing = 12
        headerStack.translatesAutoresizingMaskIntoConstraints = false

        addSubview(searchField)
        addSubview(leftCard)
        addSubview(headerStack)
        addSubview(statusLabel)
        addSubview(selectAllCheckbox)
        addSubview(leftoverCard)
        addSubview(logCard)
        addSubview(trashCheckbox)
        addSubview(deleteButton)
        NSLayoutConstraint.activate([
            searchField.topAnchor.constraint(equalTo: topAnchor, constant: 16),
            searchField.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            searchField.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            leftCard.topAnchor.constraint(equalTo: searchField.bottomAnchor, constant: 8),
            leftCard.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            leftCard.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            leftCard.heightAnchor.constraint(equalToConstant: 140),
            headerStack.topAnchor.constraint(equalTo: leftCard.bottomAnchor, constant: 12),
            headerStack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            headerStack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            iconView.widthAnchor.constraint(equalToConstant: 36),
            iconView.heightAnchor.constraint(equalToConstant: 36),
            statusLabel.topAnchor.constraint(equalTo: headerStack.bottomAnchor, constant: 6),
            statusLabel.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            statusLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            selectAllCheckbox.topAnchor.constraint(equalTo: statusLabel.bottomAnchor, constant: 8),
            selectAllCheckbox.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            leftoverCard.topAnchor.constraint(equalTo: selectAllCheckbox.bottomAnchor, constant: 8),
            leftoverCard.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            leftoverCard.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            leftoverCard.heightAnchor.constraint(greaterThanOrEqualToConstant: 100),
            logCard.topAnchor.constraint(equalTo: leftoverCard.bottomAnchor, constant: 12),
            logCard.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            logCard.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            logCard.heightAnchor.constraint(equalToConstant: 72),
            logCard.bottomAnchor.constraint(equalTo: trashCheckbox.topAnchor, constant: -12),
            trashCheckbox.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            trashCheckbox.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -16),
            deleteButton.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            deleteButton.centerYAnchor.constraint(equalTo: trashCheckbox.centerYAnchor),
            deleteButton.heightAnchor.constraint(equalToConstant: 36),
            deleteButton.widthAnchor.constraint(greaterThanOrEqualToConstant: 96),
        ])
        clearSelectionUI()
    }

    private func clearSelectionUI() {
        currentApp = nil
        leftovers = []
        selectedFlags = []
        leftoverTable.reloadData()
        iconView.image = NSImage(systemSymbolName: "trash", accessibilityDescription: nil)
        nameLabel.stringValue = "앱 선택"
        detailLabel.stringValue = ""
        pathLabel.stringValue = ""
        statusLabel.stringValue = ""
        statusLabel.textColor = Palette.textSecondary
        selectAllCheckbox.isEnabled = false
        selectAllCheckbox.state = .off
        deleteButton.isEnabled = false
        deleteButton.title = "앱 삭제"
    }

    @objc func reloadApps(selecting path: String? = nil) {
        let token = UUID()
        loadToken = token
        let keepPath = path ?? currentApp?.url.standardizedFileURL.path
        DispatchQueue.global(qos: .userInitiated).async {
            let apps = self.manager.discoverApps()
            DispatchQueue.main.async {
                guard self.loadToken == token else { return }
                self.allApps = apps
                self.applyFilter(selecting: keepPath)
            }
        }
    }

    private func applyFilter(selecting path: String? = nil) {
        let q = searchField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        filteredApps = q.isEmpty ? allApps : allApps.filter { $0.name.lowercased().contains(q) || $0.bundleID.lowercased().contains(q) }
        appTable.reloadData()
        appTable.deselectAll(nil)
        if let path, let idx = filteredApps.firstIndex(where: { $0.url.standardizedFileURL.path == path }) {
            appTable.selectRowIndexes(IndexSet(integer: idx), byExtendingSelection: false)
            appTable.scrollRowToVisible(idx)
        } else if let cur = currentApp, let idx = filteredApps.firstIndex(where: { $0.url.standardizedFileURL.path == cur.url.standardizedFileURL.path }) {
            appTable.selectRowIndexes(IndexSet(integer: idx), byExtendingSelection: false)
        } else {
            clearSelectionUI()
        }
    }

    @objc private func searchChanged() { applyFilter(selecting: nil) }
    func controlTextDidChange(_ obj: Notification) { applyFilter(selecting: nil) }

    func selectApp(_ app: ScannedApp) {
        reloadApps(selecting: app.url.standardizedFileURL.path)
    }

    func numberOfRows(in tableView: NSTableView) -> Int {
        tableView.tag == 1 ? filteredApps.count : leftovers.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        if tableView.tag == 1 {
            let id = NSUserInterfaceItemIdentifier("AppCell")
            let cell = (tableView.makeView(withIdentifier: id, owner: self) as? AppCellView) ?? {
                let c = AppCellView(frame: .zero); c.identifier = id; return c
            }()
            let app = filteredApps[row]
            cell.iconView.image = NSWorkspace.shared.icon(forFile: app.url.path)
            cell.titleLabel.stringValue = app.name
            let wrap = app.wrapped ? "arm64 래핑" : app.architecture
            cell.detailLabel.stringValue = [app.version.isEmpty ? nil : "v\(app.version)", wrap].compactMap { $0 }.joined(separator: " · ")
            return cell
        }
        let id = NSUserInterfaceItemIdentifier("LeftoverCell")
        let cell = (tableView.makeView(withIdentifier: id, owner: self) as? LeftoverCellView) ?? {
            let c = LeftoverCellView(frame: .zero); c.identifier = id; return c
        }()
        let item = leftovers[row]
        cell.index = row
        cell.checkbox.state = (row < selectedFlags.count && selectedFlags[row]) ? .on : .off
        cell.titleLabel.stringValue = abbreviateHome(item.url.path)
        cell.toolTip = item.url.path
        cell.detailLabel.stringValue = item.kind + (item.requiresAdmin ? " · 관리자 권한 필요" : "")
        cell.sizeLabel.stringValue = formatBytes(item.size)
        cell.onToggle = { [weak self] idx, on in
            guard let self, idx < self.selectedFlags.count else { return }
            self.selectedFlags[idx] = on
            self.updateSelectionSummary()
        }
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        guard let tv = notification.object as? NSTableView, tv.tag == 1 else { return }
        let i = tv.selectedRow
        guard i >= 0, i < filteredApps.count else { clearSelectionUI(); return }
        beginScan(for: filteredApps[i])
    }

    private func beginScan(for app: ScannedApp) {
        guard !working else { return }
        currentApp = app
        leftovers = []
        selectedFlags = []
        leftoverTable.reloadData()
        iconView.image = NSWorkspace.shared.icon(forFile: app.url.path)
        nameLabel.stringValue = app.name
        detailLabel.stringValue = ["v\(app.version)", app.bundleID, app.wrapped ? "arm64 래핑" : app.architecture].filter { !$0.isEmpty && $0 != "v" }.joined(separator: " · ")
        pathLabel.stringValue = app.url.path
        statusLabel.stringValue = "찌꺼기를 찾는 중"
        statusLabel.textColor = Palette.textSecondary
        selectAllCheckbox.isEnabled = false
        selectAllCheckbox.state = .off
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
                self.detailLabel.stringValue = ["v\(app.version)", app.bundleID, app.wrapped ? "arm64 래핑" : app.architecture, "앱 \(formatBytes(appSize))"].filter { !$0.isEmpty && $0 != "v" }.joined(separator: " · ")
                self.statusLabel.stringValue = items.isEmpty ? "찌꺼기가 없습니다. 앱만 삭제합니다." : "찌꺼기 \(items.count)개 · \(formatBytes(total)) · 앱 \(formatBytes(appSize))"
                self.selectAllCheckbox.isEnabled = !items.isEmpty
                self.selectAllCheckbox.state = items.isEmpty ? .off : .on
                self.deleteButton.isEnabled = true
                self.updateSelectionSummary()
            }
        }
    }

    private func updateSelectionSummary() {
        guard currentApp != nil else { return }
        let chosen = zip(leftovers, selectedFlags).filter { $0.1 }.map { $0.0 }
        let allOn = !selectedFlags.isEmpty && selectedFlags.allSatisfy { $0 }
        let noneOn = selectedFlags.allSatisfy { !$0 }
        selectAllCheckbox.state = allOn ? .on : (noneOn ? .off : .mixed)
        deleteButton.title = chosen.isEmpty ? "앱 삭제" : "앱과 \(chosen.count)개 항목 삭제"
        deleteButton.isEnabled = !working
    }

    @objc private func toggleSelectAll() {
        let on = selectAllCheckbox.state == .on
        selectedFlags = Array(repeating: on, count: selectedFlags.count)
        leftoverTable.reloadData()
        updateSelectionSummary()
    }

    @objc private func trashToggled() { updateSelectionSummary() }

    @objc private func deleteClicked() {
        guard let app = currentApp, !working else { return }
        let chosen = zip(leftovers, selectedFlags).filter { $0.1 }.map { $0.0 }
        let appSize = manager.sizeOf(app.url)
        let total = chosen.reduce(Int64(0)) { $0 + $1.size } + appSize
        let trash = trashCheckbox.state == .on
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "\(app.name) 삭제"
        alert.informativeText = "앱과 선택한 항목 \(chosen.count)개 · \(formatBytes(total))\n" +
            (trash ? "휴지통으로 이동합니다. 휴지통에서 되돌릴 수 있습니다." : "영구 삭제합니다. 되돌릴 수 없습니다.") +
            "\n실행 중이면 먼저 종료합니다."
        alert.addButton(withTitle: trash ? "휴지통으로 이동" : "영구 삭제")
        alert.addButton(withTitle: "취소")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        working = true
        deleteButton.isEnabled = false
        selectAllCheckbox.isEnabled = false
        statusLabel.stringValue = "제거 중"
        statusLabel.textColor = Palette.textSecondary
        logView.string = ""
        appendLog("\(app.name) 제거 시작")
        let manager = self.manager
        DispatchQueue.global(qos: .userInitiated).async {
            let result = manager.uninstall(app: app, leftovers: chosen, moveToTrash: trash, logger: { line in
                DispatchQueue.main.async { self.appendLog(line) }
            })
            DispatchQueue.main.async {
                self.working = false
                let done = result.removed.count + result.trashed.count
                self.appendLog("처리 \(done)개, 실패 \(result.failed.count)개")
                self.onDataChanged?()
                self.clearSelectionUI()
                if result.failed.isEmpty {
                    self.statusLabel.stringValue = trash ? "\(done)개 항목을 휴지통으로 이동했습니다." : "\(done)개 항목을 삭제했습니다."
                    self.statusLabel.textColor = Palette.good
                } else {
                    self.statusLabel.stringValue = "일부 항목을 처리하지 못했습니다. \(done)개 처리, \(result.failed.count)개 실패."
                    self.statusLabel.textColor = Palette.warn
                }
                self.reloadApps()
            }
        }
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
        let W: CGFloat = 420, H: CGFloat = 820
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
