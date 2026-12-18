// Draws the app icon: a mint key (the SF Symbol the menu bar uses) on a
// dark tile, in the website's colours. A placeholder until there's a real one.
//
//   swift scripts/make-icon.swift <out.iconset>
//
// scripts/make-icon.sh runs this and packs the result into
// app/Resources/AppIcon.icns.

import AppKit

let out = URL(fileURLWithPath: CommandLine.arguments.dropFirst().first ?? "AppIcon.iconset")
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)

func color(_ hex: UInt32) -> NSColor {
    NSColor(srgbRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255,
            blue: CGFloat(hex & 0xff) / 255, alpha: 1)
}
let tileTop = color(0x1b2028), tileBottom = color(0x0d0f12), edge = color(0x2a303a)
let mint = color(0x7ee0b5), mintDeep = color(0x3fbf8a)

func render(_ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: px, height: px)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let s = CGFloat(px) / 1024  // drawn on Apple's 1024 grid

    // Tile: 824 pt rounded square, centred, with a soft drop shadow.
    let tile = NSRect(x: 100 * s, y: 100 * s, width: 824 * s, height: 824 * s)
    let path = NSBezierPath(roundedRect: tile, xRadius: 185 * s, yRadius: 185 * s)
    NSGraphicsContext.saveGraphicsState()
    let shadow = NSShadow()
    shadow.shadowColor = NSColor.black.withAlphaComponent(0.35)
    shadow.shadowOffset = NSSize(width: 0, height: -10 * s)
    shadow.shadowBlurRadius = 24 * s
    shadow.set()
    NSGradient(starting: tileTop, ending: tileBottom)!.draw(in: path, angle: -90)
    NSGraphicsContext.restoreGraphicsState()
    edge.setStroke()
    path.lineWidth = max(1, 4 * s)
    path.stroke()

    // Key, tilted up a little, with a mint gradient.
    let config = NSImage.SymbolConfiguration(pointSize: 470 * s, weight: .semibold)
    let symbol = NSImage(systemSymbolName: "key.horizontal.fill", accessibilityDescription: nil)!
        .withSymbolConfiguration(config)!
    let size = symbol.size
    // The gradient, masked to the symbol's shape.
    let masked = NSImage(size: size, flipped: false) { r in
        NSGradient(starting: mint, ending: mintDeep)!.draw(in: r, angle: -90)
        symbol.draw(in: r, from: .zero, operation: .destinationIn, fraction: 1)
        return true
    }
    let ctx = NSGraphicsContext.current!.cgContext
    ctx.saveGState()
    ctx.translateBy(x: 512 * s, y: 512 * s)
    ctx.rotate(by: .pi / 4.5)
    masked.draw(in: NSRect(x: -size.width / 2, y: -size.height / 2, width: size.width, height: size.height))
    ctx.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

for (name, px) in [("16x16", 16), ("16x16@2x", 32), ("32x32", 32), ("32x32@2x", 64), ("128x128", 128),
                   ("128x128@2x", 256), ("256x256", 256), ("256x256@2x", 512), ("512x512", 512),
                   ("512x512@2x", 1024)] {
    try render(px).write(to: out.appendingPathComponent("icon_\(name).png"))
}
print("Wrote \(out.path)")
