import SwiftUI

/// A question mark next to the thing it explains. Hover for one sentence, click for the terms.
struct HelpButton: View {
    @EnvironmentObject var model: Model
    @StateObject private var popover = Flag()
    let topic: HelpTopic

    init(_ topic: HelpTopic) { self.topic = topic }

    var body: some View {
        Button {
            popover.on = true
        } label: {
            Image(systemName: "questionmark.circle").font(.body).foregroundStyle(.secondary)
                .frame(width: 20, height: 18).contentShape(Rectangle())
        }
        .buttonStyle(.borderless).help(topic.summary)
        .accessibilityLabel("Help: \(topic.title)").accessibilityHint(topic.summary)
        .popover(isPresented: $popover.on, arrowEdge: .bottom) {
            HelpCard(topic: topic) {
                popover.on = false
                model.openGuide(topic)
            }
        }
    }
}

struct HelpCard: View {
    let topic: HelpTopic
    let more: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(topic.title).font(.headline).accessibilityAddTraits(.isHeader)
                Text(topic.summary).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            HelpItems(topic: topic)
            Divider()
            Button("Open Guide", action: more).buttonStyle(.link).help("See every topic in one window (⌘?)")
        }
        // A popover inherits the font of the heading it belongs to.
        .font(.body).multilineTextAlignment(.leading).lineLimit(nil)
        .fixedSize(horizontal: false, vertical: true).padding(16).frame(width: 330, alignment: .leading)
    }
}

private struct HelpItems: View {
    let topic: HelpTopic

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(Array(topic.items.enumerated()), id: \.offset) { index, item in
                switch topic {
                case .shortcuts:
                    HStack(spacing: 12) {
                        KeyCaps(keys: item.term).frame(width: 84, alignment: .leading)
                        Text(item.text)
                    }.accessibilityElement(children: .combine)
                case .start:
                    HStack(alignment: .top, spacing: 12) {
                        Tile(size: 24) { Text("\(index + 1)") }
                        entry(item)
                    }.accessibilityElement(children: .combine)
                default:
                    entry(item).accessibilityElement(children: .combine)
                }
            }
        }
    }

    private func entry(_ item: HelpTopic.Item) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(item.term).fontWeight(.semibold)
            Text(item.text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }.textSelection(.enabled)
    }
}

/// Every help topic in one window that can stay open beside the report.
@MainActor
final class Guide: ObservableObject {
    static let documentation = URL(string: "https://hendrikreh.github.io/hopper_reverse_toolkit/hopper_investigations")!

    @Published var topic: HelpTopic = .start

    func makeWindow() -> NSWindow {
        let window = NSWindow(contentViewController: NSHostingController(rootView: GuideView(guide: self)))
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable]
        window.title = "Hopper Investigations Guide"
        window.setContentSize(NSSize(width: 720, height: 540))
        window.isReleasedWhenClosed = false
        return window
    }
}

private struct GuideView: View {
    @ObservedObject var guide: Guide

    var body: some View {
        HStack(spacing: 0) {
            List(selection: Binding<HelpTopic?>(get: { guide.topic }, set: { if let topic = $0 { guide.topic = topic } })) {
                ForEach(HelpTopic.allCases) { topic in
                    Label(topic.title, systemImage: topic.icon).tag(topic).help(topic.summary)
                }
            }.listStyle(.sidebar).frame(width: 216)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(spacing: 14) {
                        Tile(size: 40) { Image(systemName: guide.topic.icon) }.accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(guide.topic.title).font(.title2.bold()).accessibilityAddTraits(.isHeader)
                            Text(guide.topic.summary).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    HelpItems(topic: guide.topic).card()
                    Button("Open Online Documentation") { NSWorkspace.shared.open(Guide.documentation) }
                        .buttonStyle(.link).help(Guide.documentation.absoluteString)
                }.padding(24).frame(maxWidth: 560, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
            }.id(guide.topic).background(Color.page)
        }.frame(minWidth: 620, minHeight: 380)
    }
}
