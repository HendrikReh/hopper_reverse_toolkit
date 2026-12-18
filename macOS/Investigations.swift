import Combine
import SwiftUI

@main
@MainActor
final class Investigations: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let model = Model()
    private var window: NSWindow!

    static func main() {
        let delegate = Investigations()
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let menu = NSMenu()
        func submenu(_ title: String) -> NSMenu {
            let item = menu.addItem(withTitle: title, action: nil, keyEquivalent: "")
            item.submenu = NSMenu(title: title)
            return item.submenu!
        }
        let app = submenu("Hopper Investigations")
        app.addItem(
            withTitle: "About Hopper Investigations", action: #selector(NSApp.orderFrontStandardAboutPanel(_:)),
            keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(
            withTitle: "Hide Hopper Investigations", action: #selector(NSApp.hide(_:)), keyEquivalent: "h")
        app.addItem(
            withTitle: "Quit Hopper Investigations", action: #selector(NSApp.terminate(_:)), keyEquivalent: "q")
        let file = submenu("File")
        for (name, action, key) in [
            ("New Investigation…", #selector(newCase), "n"),
            ("Open Investigation…", #selector(openCase), "o"),
            ("Create StateUniversal Example…", #selector(example), ""),
            ("Import Reports…", #selector(addReports), "i"),
            ("Import Object Files…", #selector(objects), ""),
            ("Reload Shared Selection", #selector(reload), "r"),
            ("Save Note", #selector(save), "s"),
            ("Export HTML Review", #selector(export), "e"),
        ] {
            file.addItem(withTitle: name, action: action, keyEquivalent: key).target = self
        }
        file.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        let edit = submenu("Edit")
        for (name, key) in [
            ("Undo", "z"), ("Redo", "Z"), ("Cut", "x"), ("Copy", "c"), ("Paste", "v"), ("Select All", "a"),
        ] {
            let selector = name == "Select All" ? "selectAll:" : name.lowercased() + ":"
            edit.addItem(withTitle: name, action: NSSelectorFromString(selector), keyEquivalent: key)
        }
        let view = submenu("View")
        view.addItem(withTitle: "Follow System Appearance", action: #selector(followSystem), keyEquivalent: "")
            .target = self
        NSApp.mainMenu = menu
        NSApp.appearance = model.theme.appearance.flatMap(NSAppearance.init(named:))
        let controller = NSHostingController(rootView: RootView().environmentObject(model))
        window = NSWindow(contentViewController: controller)
        window.title = "Hopper Investigations"
        window.setContentSize(NSSize(width: 1220, height: 768))
        window.center()
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.setFrameAutosaveName("Investigation")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
        if let file = CommandLine.arguments.dropFirst().first, file.hasPrefix("/") {
            model.receive(URL(fileURLWithPath: file))
        }
    }

    @objc func followSystem() { model.theme = .system }
    @objc func newCase() { if !model.busy { model.create() } }
    @objc func openCase() { if !model.busy { model.chooseWorkspace() } }
    @objc func example() { if !model.busy { model.create(sample: true) } }
    @objc func objects() { if !model.busy { model.create(objectsOnly: true) } }
    @objc func addReports() { if !model.busy { model.addReports() } }
    @objc func reload() { if let folder = model.folder { model.open(folder) } }
    @objc func save() { model.saveNote() }
    @objc func export() { model.exportHTML() }

    func application(_ application: NSApplication, open urls: [URL]) {
        if let file = urls.last { model.receive(file) }
        window?.makeKeyAndOrderFront(nil)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        model.canLeave() ? .terminateNow : .terminateCancel
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        NSApp.terminate(nil)
        return false
    }
}

struct RootView: View {
    @EnvironmentObject var model: Model
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(spacing: 0) {
            if let folder = model.folder {
                toolbar(folder)
                Divider()
                if let pending = model.pending, model.dirty {
                    HStack {
                        Label(
                            "New selection in \(pending.lastPathComponent). Save your note to continue.",
                            systemImage: "tray.and.arrow.down")
                        Spacer()
                        Button("Show Draft") { model.tab = .notes }
                        Button("Switch…") { model.open(pending) }
                    }.padding(10).background(.orange.opacity(0.12))
                }
                HSplitView {
                    Sidebar().frame(minWidth: 228, idealWidth: 250, maxWidth: 280)
                    if let report = model.report, let detail = model.detail {
                        Review(report: report, detail: detail).frame(minWidth: 490, maxWidth: .infinity)
                        Inspector(report: report, detail: detail).frame(
                            minWidth: 230, idealWidth: 255, maxWidth: 280)
                    } else {
                        ContentUnavailableView {
                            Label("Ready for a selection", systemImage: "scope")
                        } description: {
                            Text(
                                "In Hopper Toolkit, choose More… → Ask About This… and select this folder’s manifest.json."
                            )
                        } actions: {
                            Button("Reveal Manifest") {
                                NSWorkspace.shared.activateFileViewerSelecting([
                                    folder.appendingPathComponent("manifest.json")
                                ])
                            }
                            Button("Import Reports…", action: model.addReports)
                        }
                    }
                }
            } else {
                Welcome()
            }
        }
        .frame(minWidth: 990, minHeight: 610)
        .disabled(model.busy)
        .overlay(alignment: .bottom) {
            if let message = model.notice {
                Text(message).padding(.horizontal, 16).padding(.vertical, 8)
                    .background(.regularMaterial, in: Capsule()).shadow(radius: 3).padding()
            }
        }
        .overlay {
            if model.busy {
                ProgressView().controlSize(.small).padding().background(.regularMaterial, in: Circle())
            }
        }
        .onChange(of: model.theme) { _, theme in
            NSApp.appearance = theme.appearance.flatMap(NSAppearance.init(named:))
        }
        .onReceive(timer) { _ in model.tick() }
        .alert(
            "Hopper Investigations",
            isPresented: Binding(get: { model.failure != nil }, set: { if !$0 { model.failure = nil } })
        ) {
            Button("OK") { model.failure = nil }
        } message: {
            Text(model.failure ?? "")
        }
        .sheet(isPresented: $model.handoff) {
            if let folder = model.folder, let report = model.report { Handoff(folder: folder, report: report) }
        }
    }

    private func toolbar(_ folder: URL) -> some View {
        HStack(spacing: 14) {
            Menu {
                Button("New Investigation…") { model.create() }
                Button("Open Investigation…", action: model.chooseWorkspace)
                Button("Create StateUniversal Example…") { model.create(sample: true) }
                Divider()
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([folder]) }
            } label: {
                Image(systemName: "folder").font(.title3)
            }
            .menuStyle(.borderlessButton).fixedSize().help("Open or create an investigation")
            VStack(alignment: .leading, spacing: 2) {
                Text(folder.lastPathComponent).font(.headline).lineLimit(1).help(folder.path)
                Text(model.counts)
                    .font(.caption).foregroundStyle(.secondary)
            }
            Button {
                model.open(folder)
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.borderless).help("Reload shared selection (⌘R)")
            Spacer()
            ThemeButton()
            Divider().frame(height: 20)
            Menu {
                Button("Saved Reports…", action: model.addReports)
                Button("Object Files in New Investigation…") { model.create(objectsOnly: true) }
            } label: {
                Label("Import", systemImage: "square.and.arrow.down")
            }.fixedSize()
            Button(action: model.exportHTML) { Label("Export HTML", systemImage: "square.and.arrow.up") }
                .help("Rebuild index.html without notes and show it in Finder")
            Button(action: model.share) {
                Label("Ask About This…", systemImage: "bubble.left.and.text.bubble.right")
            }
            .buttonStyle(.borderedProminent).disabled(model.report == nil || model.pending != nil)
            .help("Set the shared report for this workspace and prepare an MCP prompt")
        }.padding(.horizontal, 18).padding(.vertical, 11)
    }
}

private struct ThemeButton: View {
    @EnvironmentObject var model: Model
    @Environment(\.colorScheme) var scheme

    var body: some View {
        let next = model.theme.toggled(systemDark: scheme == .dark)
        let label = "Switch to \(next.rawValue) mode"
        Button {
            model.theme = next
        } label: {
            Image(systemName: next == .light ? "sun.max.fill" : "moon.fill")
                .font(.system(size: 16)).frame(width: 26, height: 24).contentShape(Rectangle())
        }
        .buttonStyle(.borderless).accessibilityLabel(label).help(label)
    }
}

private struct Welcome: View {
    @EnvironmentObject var model: Model
    var body: some View {
        VStack(spacing: 20) {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 105, height: 105)
            Text("Hopper Investigations").font(.largeTitle.bold())
            Text("Review local evidence from Hopper Toolkit.").foregroundStyle(.secondary)
            HStack {
                Button("New Investigation…") { model.create() }
                Button("Open Investigation…", action: model.chooseWorkspace).buttonStyle(.borderedProminent)
            }.controlSize(.large)
            if let url = model.recent {
                Button("Resume \(url.lastPathComponent)") { model.open(url) }.buttonStyle(.link).help(url.path)
            }
            Divider().frame(width: 350)
            Button("Create StateUniversal Example…") { model.create(sample: true) }.buttonStyle(.link)
            Text("Explore six saved reports across arm64 and arm64e.").font(.callout).foregroundStyle(
                .secondary)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
            .overlay(alignment: .topTrailing) { ThemeButton().padding(20) }
    }
}

private struct Sidebar: View {
    @EnvironmentObject var model: Model
    var body: some View {
        let matches = model.reports.filter { $0.matches(model.query) }
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Search reports or addresses", text: $model.query).textFieldStyle(.plain)
                if !model.query.isEmpty {
                    Button {
                        model.query = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                    }.buttonStyle(.plain)
                }
            }.padding(7).background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8)).padding(12)
            Text("Reports  ·  \(matches.count)").font(.headline).foregroundStyle(.secondary).padding(
                .leading, 17)
            List(
                matches,
                selection: Binding<String?>(
                    get: { model.report?.id }, set: { if let id = $0 { model.browse(id) } })
            ) { report in
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(report.kind.capitalized).fontWeight(.semibold)
                        Spacer()
                        if report.hasNote { Image(systemName: "note.text").help("Analyst note") }
                        if report.id == model.snapshot?.selected {
                            Image(systemName: "scope").help("Shared selection")
                        }
                        Text(report.arch).font(.caption).monospaced()
                    }
                    Text(report.location).monospaced()
                    Text(report.title.count <= 5 ? "\(report.title) · \(report.count) steps" : report.title)
                        .font(.callout).lineLimit(1).foregroundStyle(.secondary)
                }.padding(.vertical, 6).tag(report.id).help(report.id)
            }.listStyle(.sidebar).scrollContentBackground(.hidden)
            if matches.isEmpty && !model.query.isEmpty { Text("No matching reports").padding() }
            Divider()
            Label("Shared selection", systemImage: "scope").foregroundStyle(.secondary).font(.caption).padding(
                14)
        }.background(.thinMaterial)
    }
}

private final class HandoffOptions: ObservableObject {
    @Published var claude = false
    @Published var setup = false
    @Published var copied = ""
}

private struct Handoff: View {
    @EnvironmentObject var model: Model
    let folder: URL
    let report: Report
    @StateObject private var options = HandoffOptions()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Ask About This").font(.title.bold())
            Label("\(folder.lastPathComponent) · \(report.label)", systemImage: "scope")
            Text(
                "This is now the shared selection. A connected client can read all saved reports in this workspace. The app sends nothing to an assistant."
            )
            Text(report.prompt).textSelection(.enabled).padding().background(
                .quaternary, in: RoundedRectangle(cornerRadius: 10))
            DisclosureGroup("Connect a client in saved-only mode", isExpanded: $options.setup) {
                VStack(alignment: .leading, spacing: 10) {
                    Picker("Client", selection: $options.claude) {
                        Text("Codex").tag(false)
                        Text("Claude Code").tag(true)
                    }.pickerStyle(.segmented)
                    Text(
                        "Review these commands before running them in Terminal. They install the optional MCP SDK and register hopper-rt. Keep the app in its current location."
                    )
                    let commands = model.engine.setup(for: folder, claude: options.claude)
                    ScrollView { Text(commands).font(.caption.monospaced()).textSelection(.enabled) }.frame(
                        maxHeight: 142)
                    Button("Copy Setup Commands") {
                        model.copy(commands)
                        options.copied = "Setup copied"
                    }
                }.padding(.top, 8)
            }
            HStack {
                Text(options.copied).foregroundStyle(.secondary)
                Spacer()
                Button("Done") { model.handoff = false }.keyboardShortcut(.cancelAction)
                Button("Copy Prompt") {
                    model.copy(report.prompt)
                    options.copied = "Prompt copied"
                }.keyboardShortcut(.defaultAction)
            }
        }.padding(26).frame(width: 570)
    }
}
