import SwiftUI

/// SwiftUI's own state macro needs Xcode. This works with Command Line Tools alone.
final class Flag: ObservableObject {
    @Published var on = false
}

extension NSColor {
    convenience init(hex: UInt32) {
        self.init(
            srgbRed: CGFloat(hex >> 16 & 0xFF) / 255, green: CGFloat(hex >> 8 & 0xFF) / 255,
            blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }
}

extension Color {
    init(hex: UInt32) { self.init(nsColor: NSColor(hex: hex)) }

    static func adaptive(light: UInt32, dark: UInt32) -> Color {
        Color(
            nsColor: NSColor(name: nil) { look in
                NSColor(hex: look.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light)
            })
    }

    // Lime and forest come from the app icon. They mark identity, never a state or a control.
    static let lime = Color(hex: 0xB5E655)
    static let forest = Color(hex: 0x0D3917)
    static let brand = adaptive(light: 0x2C6B1F, dark: 0xB5E655)
    static let page = adaptive(light: 0xF7F9F4, dark: 0x1B1D1A)
    static let card = adaptive(light: 0xFFFFFF, dark: 0x262925)
    static let well = adaptive(light: 0xF1F4EC, dark: 0x1F211E)
}

struct Card: ViewModifier {
    @Environment(\.colorScheme) var scheme
    var tint: Color?
    var padding: CGFloat = 16

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        content.padding(padding).frame(maxWidth: .infinity, alignment: .leading)
            .background {
                shape.fill(Color.card)
                    .overlay { if let tint { shape.fill(tint.opacity(0.09)) } }
                    .shadow(color: .black.opacity(scheme == .dark ? 0 : 0.05), radius: 5, y: 2)
            }
            .overlay { shape.strokeBorder(tint?.opacity(0.35) ?? Color.primary.opacity(0.09)) }
    }
}

extension View {
    func card(tint: Color? = nil, padding: CGFloat = 16) -> some View {
        modifier(Card(tint: tint, padding: padding))
    }
}

/// The app icon's colors with a symbol, for report kinds and numbered steps.
struct Tile<Content: View>: View {
    var size: CGFloat = 26
    @ViewBuilder let content: Content

    var body: some View {
        content.font(.system(size: size * 0.5, weight: .semibold)).foregroundStyle(Color.forest)
            .frame(width: size, height: size)
            .background(
                LinearGradient(colors: [Color(hex: 0xC9F07A), Color(hex: 0xA6DB43)], startPoint: .top, endPoint: .bottom),
                in: RoundedRectangle(cornerRadius: size * 0.26, style: .continuous))
    }
}

struct KindTile: View {
    let report: Report
    var size: CGFloat = 26

    var body: some View {
        Tile(size: size) { Image(systemName: report.icon) }
            .help("\(report.kind.capitalized) report\n\(report.purpose)")
            .accessibilityElement(children: .ignore).accessibilityLabel("\(report.kind.capitalized) report")
    }
}

/// Names a path the same way in every view. The letter carries the meaning, the color only helps to spot it.
struct PathBadge: View {
    let index: Int
    var size: CGFloat = 18

    // Checked for color blindness and contrast on both backgrounds. Later paths share a neutral gray.
    private static let fills: [(light: UInt32, dark: UInt32)] = [
        (0x6A4CE2, 0x9887EF), (0xC2377E, 0xE24D8B), (0xC48A00, 0xD28E05), (0x0089A3, 0x00A3B8),
    ]
    private static let inks: [UInt32] = [0xFFFFFF, 0xFFFFFF, 0x111111, 0x111111]

    static func color(_ index: Int) -> Color {
        fills.indices.contains(index)
            ? .adaptive(light: fills[index].light, dark: fills[index].dark) : .adaptive(light: 0x5F665C, dark: 0xA3AA9F)
    }

    private var ink: Color {
        .adaptive(light: Self.inks.indices.contains(index) ? Self.inks[index] : 0xFFFFFF, dark: 0x111111)
    }

    var body: some View {
        let name = Detail.pathName(index)
        Text(name).font(.system(size: size * 0.61, weight: .bold, design: .rounded)).foregroundStyle(ink)
            .frame(width: size, height: size).background(Self.color(index), in: Circle())
            .accessibilityLabel("Path \(name)")
    }
}

/// The paths in Findings that cite a step.
struct PathBadges: View {
    let indexes: [Int]

    var body: some View {
        let names = (indexes.count == 1 ? "path " : "paths ") + indexes.map(Detail.pathName).joined(separator: ", ")
        HStack(spacing: 3) { ForEach(indexes, id: \.self) { PathBadge(index: $0, size: 16) } }
            .accessibilityElement(children: .ignore).accessibilityLabel("Cited by \(names)")
            .help("Cited by \(names) in Findings")
    }
}

struct KeyCaps: View {
    let keys: String

    var body: some View {
        Text(keys).font(.callout.weight(.medium)).monospacedDigit().padding(.horizontal, 8).padding(.vertical, 3)
            .background(Color.well, in: RoundedRectangle(cornerRadius: 6))
            .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(Color.primary.opacity(0.15)) }
    }
}
