import SwiftUI

@MainActor
final class About: ObservableObject {
    let info: AppInfo
    private let path: String?
    var close: () -> Void = {}
    @Published private var python = "Checking…"
    @Published private(set) var copied = false
    private var timer: Task<Void, Never>?

    init(info: AppInfo = AppInfo(Bundle.main.infoDictionary ?? [:]), python path: String?) {
        self.info = info
        self.path = path
        Task { python = await Engine.version(of: path) ?? "Not found. Python 3.10 or later is required." }
    }

    var details: [AppInfo.Row] { info.details(python: python, path: path) }

    func copy() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(info.text(details), forType: .string)
        copied = true
        timer?.cancel()
        timer = Task {
            try? await Task.sleep(for: .seconds(2))
            if !Task.isCancelled { copied = false }
        }
    }

    static func makeWindow(python: String?) -> NSWindow {
        let about = About(python: python)
        let panel = AboutPanel(contentViewController: NSHostingController(rootView: AboutView(about: about)))
        panel.styleMask = [.titled, .closable, .fullSizeContentView]
        panel.title = "About \(about.info.name)"
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.isMovableByWindowBackground = true
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.isExcludedFromWindowsMenu = true
        about.close = { [weak panel] in panel?.performClose(nil) }
        return panel
    }
}

private final class AboutPanel: NSPanel {
    /// Esc closes the window, like the standard About panel. Return does what the Close button does.
    override func cancelOperation(_ sender: Any?) { performClose(sender) }
    override func keyDown(with event: NSEvent) {
        // The button's own Return shortcut does not fire in this panel.
        let keys = ["\u{1b}", "\r", "\u{3}"]  // Esc, Return and Enter
        if keys.contains(event.charactersIgnoringModifiers ?? "") {
            performClose(nil)
        } else {
            super.keyDown(with: event)
        }
    }
}

struct AboutView: View {
    @ObservedObject var about: About

    var body: some View {
        VStack(spacing: 16) {
            VStack(spacing: 4) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 88, height: 88)
                    .accessibilityHidden(true)
                Text(about.info.name).font(.title2.weight(.semibold)).padding(.top, 4)
                Text("Version \(about.info.version)").foregroundStyle(.secondary)
            }
            Divider()
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 7) {
                ForEach(about.details) { row in
                    GridRow {
                        Text(row.id).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(row.short ?? row.value).font(row.code ? .callout.monospaced() : .callout)
                                .fixedSize(horizontal: false, vertical: true).help(row.value)
                            if let note = row.note {
                                Text(note).font(.caption).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
                    }
                }
            }.font(.callout).frame(maxWidth: .infinity, alignment: .leading)
            Divider()
            HStack {
                Button(about.copied ? "Copied" : "Copy Details", action: about.copy)
                    .help("Copy the version, full commit ID and system details")
                Button("Close", action: about.close).keyboardShortcut(.defaultAction)
            }
            Text(about.info.copyright).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
        }
        // The transparent title bar already adds space above.
        .padding(EdgeInsets(top: 6, leading: 28, bottom: 22, trailing: 28)).frame(width: 400)
    }
}
