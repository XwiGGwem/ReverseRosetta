import AppKit

// Draws the installer icon (rounded blue tile + white "arrow.down.app.fill" symbol) into an .iconset directory.
let outDir = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16), ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32), ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128), ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256), ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512), ("icon_512x512@2x.png", 1024),
]

for (name, px) in specs {
    let size = CGFloat(px)
    let image = NSImage(size: NSSize(width: size, height: size))
    image.lockFocus()
    let rect = NSRect(x: size * 0.055, y: size * 0.055, width: size * 0.89, height: size * 0.89)
    let path = NSBezierPath(roundedRect: rect, xRadius: size * 0.20, yRadius: size * 0.20)
    let top = NSColor(calibratedRed: 0.20, green: 0.50, blue: 0.98, alpha: 1)
    let bottom = NSColor(calibratedRed: 0.06, green: 0.13, blue: 0.34, alpha: 1)
    NSGradient(colors: [top, bottom])!.draw(in: path, angle: -90)
    NSColor.white.withAlphaComponent(0.20).setStroke()
    path.lineWidth = max(1, size * 0.012)
    path.stroke()

    let cfg = NSImage.SymbolConfiguration(pointSize: size * 0.50, weight: .semibold)
    if let sym = (NSImage(systemSymbolName: "arrow.down.app.fill", accessibilityDescription: nil) ?? NSImage(systemSymbolName: "arrow.down.circle.fill", accessibilityDescription: nil))?.withSymbolConfiguration(cfg) {
        let s = sym.size
        let scale = min(size * 0.60 / max(s.width, 1), size * 0.60 / max(s.height, 1))
        let w = s.width * scale, h = s.height * scale
        let tinted = NSImage(size: s)
        tinted.lockFocus()
        NSColor.white.setFill()
        NSRect(origin: .zero, size: s).fill()
        sym.draw(at: .zero, from: .zero, operation: .destinationIn, fraction: 1.0)
        tinted.unlockFocus()
        tinted.draw(in: NSRect(x: (size - w) / 2, y: (size - h) / 2, width: w, height: h))
    }
    image.unlockFocus()
    guard let tiff = image.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff),
          let png = rep.representation(using: .png, properties: [:]) else {
        fputs("icon generation failed\n", stderr)
        exit(1)
    }
    try png.write(to: outDir.appendingPathComponent(name))
}
