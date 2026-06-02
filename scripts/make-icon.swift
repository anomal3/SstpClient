import AppKit
import Foundation

// Renders a 1024×1024 app icon: a blue squircle with a white shield and a
// keyhole — matching the menu-bar lock.shield motif.
let size: CGFloat = 1024
let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon_1024.png"

guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size),
                                 bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                 colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else {
    fputs("failed to create bitmap\n", stderr); exit(1)
}

NSGraphicsContext.saveGraphicsState()
let gctx = NSGraphicsContext(bitmapImageRep: rep)!
NSGraphicsContext.current = gctx
let ctx = gctx.cgContext

// — Background squircle with a vertical blue gradient —
let inset: CGFloat = 92
let bgRect = NSRect(x: inset, y: inset, width: size - 2*inset, height: size - 2*inset)
let bg = NSBezierPath(roundedRect: bgRect, xRadius: 186, yRadius: 186)

ctx.saveGState()
bg.addClip()
let top = NSColor(srgbRed: 0.27, green: 0.62, blue: 1.00, alpha: 1)
let bottom = NSColor(srgbRed: 0.03, green: 0.36, blue: 0.86, alpha: 1)
NSGradient(starting: bottom, ending: top)!.draw(in: bgRect, angle: 90)
ctx.restoreGState()

// — Shield (white) —
let cx: CGFloat = 512
let w: CGFloat = 212
let topY: CGFloat = 738
let midY: CGFloat = 470
let botY: CGFloat = 286
let r: CGFloat = 46 // top corner radius

let shield = NSBezierPath()
shield.move(to: NSPoint(x: cx - w + r, y: topY))
shield.line(to: NSPoint(x: cx + w - r, y: topY))
shield.appendArc(withCenter: NSPoint(x: cx + w - r, y: topY - r), radius: r, startAngle: 90, endAngle: 0, clockwise: true)
shield.line(to: NSPoint(x: cx + w, y: midY))
shield.curve(to: NSPoint(x: cx, y: botY),
             controlPoint1: NSPoint(x: cx + w, y: midY - 96),
             controlPoint2: NSPoint(x: cx + 118, y: botY + 14))
shield.curve(to: NSPoint(x: cx - w, y: midY),
             controlPoint1: NSPoint(x: cx - 118, y: botY + 14),
             controlPoint2: NSPoint(x: cx - w, y: midY - 96))
shield.line(to: NSPoint(x: cx - w, y: topY - r))
shield.appendArc(withCenter: NSPoint(x: cx - w + r, y: topY - r), radius: r, startAngle: 180, endAngle: 90, clockwise: true)
shield.close()

NSColor.white.setFill()
shield.fill()

// — Keyhole (blue knockout) —
let keyColor = NSColor(srgbRed: 0.05, green: 0.42, blue: 0.92, alpha: 1)
keyColor.setFill()
let holeCenter = NSPoint(x: cx, y: 556)
let holeR: CGFloat = 60
let circle = NSBezierPath(ovalIn: NSRect(x: holeCenter.x - holeR, y: holeCenter.y - holeR,
                                         width: holeR*2, height: holeR*2))
circle.fill()
// tapered stem
let stem = NSBezierPath()
stem.move(to: NSPoint(x: cx - 30, y: holeCenter.y - 8))
stem.line(to: NSPoint(x: cx + 30, y: holeCenter.y - 8))
stem.line(to: NSPoint(x: cx + 46, y: 408))
stem.line(to: NSPoint(x: cx - 46, y: 408))
stem.close()
stem.fill()

NSGraphicsContext.restoreGraphicsState()

guard let data = rep.representation(using: .png, properties: [:]) else {
    fputs("failed to encode png\n", stderr); exit(1)
}
do {
    try data.write(to: URL(fileURLWithPath: out))
    print("wrote \(out)")
} catch {
    fputs("write failed: \(error)\n", stderr); exit(1)
}
