// Regenerate ProtocolAnalyzer.iconset with the circular waveform motif
// (waveform.circle.fill). Runtime uses the packaged ICNS/ICO, never requires Swift.
import AppKit
import Foundation

let root = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
let space = CGColorSpace(name: CGColorSpace.sRGB)!

func rgb(_ hex: UInt32, _ a: CGFloat = 1.0) -> CGColor {
    return CGColor(
        colorSpace: space,
        components: [
            CGFloat((hex >> 16) & 255) / 255.0,
            CGFloat((hex >> 8) & 255) / 255.0,
            CGFloat(hex & 255) / 255.0,
            a,
        ]
    )!
}

func draw(_ n: Int) -> Data {
    let g = CGContext(
        data: nil,
        width: n,
        height: n,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: space,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!
    g.interpolationQuality = .high
    g.setAllowsAntialiasing(true)
    g.setShouldAntialias(true)
    g.scaleBy(x: CGFloat(n) / 1024.0, y: CGFloat(n) / 1024.0)

    let tileRect = CGRect(x: 99, y: 99, width: 826, height: 826)
    let tile = CGPath(roundedRect: tileRect, cornerWidth: 190, cornerHeight: 190, transform: nil)

    // Soft macOS dock shadow beneath the squircle tile.
    g.saveGState()
    g.setShadow(offset: CGSize(width: 0, height: -14), blur: 32, color: rgb(0x041736, 0.30))
    g.setFillColor(rgb(0x0D2C62))
    g.addPath(tile)
    g.fillPath()
    g.restoreGState()

    // Clipped interior of the squircle tile.
    g.saveGState()
    g.addPath(tile)
    g.clip()

    // Deep sapphire-indigo directional gradient.
    let bg = CGGradient(
        colorsSpace: space,
        colors: [rgb(0x2F7EE8), rgb(0x174CA3), rgb(0x0B2354)] as CFArray,
        locations: [0.0, 0.54, 1.0]
    )!
    g.drawLinearGradient(
        bg,
        start: CGPoint(x: 240, y: 940),
        end: CGPoint(x: 780, y: 90),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )

    // Subtle top cool-cyan specular glow for depth (startRadius: 0 avoids center hole).
    let topGlow = CGGradient(
        colorsSpace: space,
        colors: [rgb(0x74D4FF, 0.28), rgb(0x479BFF, 0.08), rgb(0x164AA1, 0.0)] as CFArray,
        locations: [0.0, 0.48, 1.0]
    )!
    g.drawRadialGradient(
        topGlow,
        startCenter: CGPoint(x: 512, y: 880),
        startRadius: 0,
        endCenter: CGPoint(x: 512, y: 820),
        endRadius: 520,
        options: []
    )

    // Delicate inner border highlight along the squircle perimeter.
    g.setLineWidth(n < 48 ? 14 : 8)
    g.addPath(tile)
    g.setStrokeColor(rgb(0xFFFFFF, 0.22))
    g.strokePath()

    let cx: CGFloat = 512
    let cy: CGFloat = 512
    let small = n < 48
    let tiny = n <= 20
    let medalR: CGFloat = small ? 302 : 284

    // Soft outer halo behind the luminous circular medallion.
    if !tiny {
        let haloR = medalR + 30
        g.setFillColor(rgb(0x88DAFF, 0.14))
        g.fillEllipse(
            in: CGRect(x: cx - haloR, y: cy - haloR, width: haloR * 2, height: haloR * 2)
        )
    }

    // Luminous white / ice-cyan circular medallion with soft elevation shadow.
    let medalRect = CGRect(x: cx - medalR, y: cy - medalR, width: medalR * 2, height: medalR * 2)
    let medalPath = CGPath(ellipseIn: medalRect, transform: nil)
    g.saveGState()
    g.setShadow(offset: CGSize(width: 0, height: -10), blur: 26, color: rgb(0x041230, 0.34))
    g.setFillColor(rgb(0xF6FBFF))
    g.addPath(medalPath)
    g.fillPath()
    g.restoreGState()

    g.saveGState()
    g.addPath(medalPath)
    g.clip()
    let medalGrad = CGGradient(
        colorsSpace: space,
        colors: [rgb(0xFFFFFF), rgb(0xF2F9FF), rgb(0xDFF1FF)] as CFArray,
        locations: [0.0, 0.58, 1.0]
    )!
    g.drawLinearGradient(
        medalGrad,
        start: CGPoint(x: cx, y: cy + medalR),
        end: CGPoint(x: cx, y: cy - medalR),
        options: []
    )

    // Symmetric rounded-pill network waveform carved inside the circular medallion.
    // Adapts bar count/thickness at tiny sizes (16px/32px) so strokes stay razor-sharp.
    let bars: [CGFloat]
    let barW: CGFloat
    let pitch: CGFloat
    if tiny {
        bars = [240, 420, 240]
        barW = 96
        pitch = 176
    } else if small {
        bars = [124, 276, 412, 276, 124]
        barW = 48
        pitch = 104
    } else {
        bars = [92, 224, 154, 386, 154, 224, 92]
        barW = 35
        pitch = 57
    }

    let wavePath = CGMutablePath()
    let midIdx = CGFloat(bars.count - 1) * 0.5
    for (idx, h) in bars.enumerated() {
        let x = cx + (CGFloat(idx) - midIdx) * pitch
        let rect = CGRect(x: x - barW * 0.5, y: cy - h * 0.5, width: barW, height: h)
        let r = barW * 0.5
        wavePath.addRoundedRect(in: rect, cornerWidth: r, cornerHeight: r)
    }

    g.saveGState()
    g.addPath(wavePath)
    g.clip()
    let waveGrad = CGGradient(
        colorsSpace: space,
        colors: [rgb(0x1E6AE0), rgb(0x13459B), rgb(0x0B2963)] as CFArray,
        locations: [0.0, 0.55, 1.0]
    )!
    g.drawLinearGradient(
        waveGrad,
        start: CGPoint(x: cx, y: cy + 210),
        end: CGPoint(x: cx, y: cy - 210),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )
    g.restoreGState()

    // Crisp rim highlight on the medallion edge.
    g.setLineWidth(small ? 8 : 5)
    g.addPath(medalPath)
    g.setStrokeColor(rgb(0xFFFFFF, 0.72))
    g.strokePath()
    g.restoreGState()

    g.restoreGState()
    return NSBitmapImageRep(cgImage: g.makeImage()!).representation(using: .png, properties: [:])!
}

for pt in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let name = "icon_\(pt)x\(pt)" + (scale == 1 ? "" : "@2x") + ".png"
        try draw(pt * scale).write(to: root.appendingPathComponent(name), options: .withoutOverwriting)
    }
}
