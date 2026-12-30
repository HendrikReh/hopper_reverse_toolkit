import Combine
import SwiftUI
import WebKit

private struct OfflinePreview: NSViewRepresentable {
    let page: String

    func makeNSView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.defaultWebpagePreferences.allowsContentJavaScript = false
        let browser = WKWebView(frame: .zero, configuration: config)
        browser.loadHTMLString(page, baseURL: nil)
        return browser
    }

    func updateNSView(_ view: WKWebView, context: Context) {}
}

struct RootView: View {
    @EnvironmentObject var model: Model
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    static func makeWindow(_ model: Model) -> NSWindow {
        let controller = NSHostingController(rootView: RootView().environmentObject(model))
        controller.sceneBridgingOptions = [.toolbars, .title]
        let window = NSWindow(contentViewController: controller)
        window.styleMask.insert(.fullSizeContentView)
        window.toolbarStyle = .unified
        window.title = "Hopper Investigations"
        window.setContentSize(NSSize(width: 1220, height: 768))
        return window
    }

    var body: some View {
        Group {
            if let folder = model.folder { workspace(folder) } else { Welcome() }
        }
        .frame(minWidth: 1000, minHeight: 560)
        .overlay(alignment: .bottom) { status }
        .onChange(of: model.theme) { _, theme in
            NSApp.appearance = theme.appearance.flatMap(NSAppearance.init(named:))
        }
        .onReceive(timer) { _ in model.tick() }
        .alert(
            model.failureTitle,
            isPresented: Binding(get: { model.failure != nil }, set: { if !$0 { model.failure = nil } })
        ) {
            Button("OK") { model.failure = nil }
        } message: {
            Text(model.failure ?? "")
        }
        .sheet(item: $model.exportPreview) { preview in
            VStack(alignment: .leading, spacing: 12) {
                Text("Review the HTML export").font(.title2.bold())
                Text("Notes stay private. Review symbols and free text before sharing. Interactive filters are disabled in this preview.")
                OfflinePreview(page: preview.html)
                HStack {
                    Text("Generation " + String(preview.generation.prefix(12))).font(.caption.monospaced())
                    Spacer()
                    Button("Cancel") { model.exportPreview = nil }.keyboardShortcut(.cancelAction)
                    Button("Export and Show in Finder") { model.approveHTML(preview) }
                }
            }.padding(20).frame(width: 840, height: 630)
        }
        .sheet(isPresented: $model.handoff) {
            if let folder = model.folder, let report = model.report { Handoff(folder: folder, report: report) }
        }
        .sheet(isPresented: Binding(get: { model.crash != nil }, set: { if !$0 { model.crash = nil } })) {
            if let form = model.crash { CrashSheet(form: form).interactiveDismissDisabled(model.busy) }
        }
    }

    // Keep controls enabled while a report loads. Disabling them flickers and drops keyboard focus.
    // Block clicks on the content, not on the whole column. Otherwise macOS drops the column's safe area
    // while busy, and the report slides under the sidebar and the toolbar.
    private func workspace(_ folder: URL) -> some View {
        NavigationSplitView(columnVisibility: $model.sidebar) {
            Sidebar().toolbar(removing: .sidebarToggle)
                .navigationSplitViewColumnWidth(min: 230, ideal: 270, max: 400)
        } detail: {
            Group {
                if let report = model.report, let detail = model.detail {
                    Review(report: report, detail: detail).allowsHitTesting(!model.busy)
                        .inspector(isPresented: $model.inspector) {
                            Inspector(report: report, detail: detail).allowsHitTesting(!model.busy)
                                .inspectorColumnWidth(min: 230, ideal: 260, max: 360)
                        }
                } else {
                    EmptyWorkspace().allowsHitTesting(!model.busy)
                }
            }
        }
        .navigationTitle(folder.lastPathComponent)
        .navigationSubtitle(model.counts)
        .toolbar { WorkspaceToolbar(model: model, folder: folder) }
    }

    @ViewBuilder private var status: some View {
        if let text = model.progress {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(text)
                Button("Cancel") { model.cancelOperation() }
            }.modifier(StatusCapsule())
        } else if let text = model.notice {
            Label(text, systemImage: "checkmark").modifier(StatusCapsule())
        }
    }
}

private struct StatusCapsule: ViewModifier {
    func body(content: Content) -> some View {
        content.padding(.horizontal, 16).padding(.vertical, 8)
            .background(.regularMaterial, in: Capsule())
            .overlay(Capsule().strokeBorder(.quaternary))
            .shadow(color: .black.opacity(0.15), radius: 4, y: 1).padding()
            .accessibilityElement(children: .combine)
    }
}

private struct WorkspaceToolbar: ToolbarContent {
    @ObservedObject var model: Model
    let folder: URL

    var body: some ToolbarContent {
        ToolbarItem(placement: .navigation) {
            let hidden = model.sidebar == .detailOnly
            Button {
                model.sidebar = hidden ? .all : .detailOnly
            } label: {
                Label("Sidebar", systemImage: "sidebar.leading")
            }.help(hidden ? "Show the reports (⌃⌘S)" : "Hide the reports (⌃⌘S)")
        }
        ToolbarItemGroup(placement: .primaryAction) {
            Button {
                model.open(folder)
            } label: {
                Label("Reload", systemImage: "arrow.clockwise")
            }.help("Return to the shared selection and reload saved reports (⌘R)")
            Button(action: model.exportHTML) {
                Label("Export HTML", systemImage: "square.and.arrow.up")
            }.help("Preview index.html and review the disclosure before export (⌘E)")
            Menu {
                Button("Saved Reports…", systemImage: "doc.badge.plus", action: model.addReports)
                    .help("Add toolkit JSON from a build registered in this investigation (⌘I)")
                Button("Object Files in New Investigation…", systemImage: "shippingbox") {
                    model.create(objectsOnly: true)
                }.help("Inspect sections, symbols and relocations of Mach-O .o files")
                Button("Crash Report…", systemImage: "burst", action: model.explainCrash)
                    .help("Match an Apple crash report to the program that crashed")
            } label: {
                Label("Import", systemImage: "square.and.arrow.down")
            }.help("Add saved toolkit reports, inspect object files or explain a crash report")
        }
        ToolbarItemGroup(placement: .primaryAction) {
            ThemeButton()
            GuideButton(model: model)
        }
        ToolbarItem(placement: .primaryAction) {
            Button(action: model.share) {
                Label("Ask About This…", systemImage: "bubble.left.and.text.bubble.right")
                    .labelStyle(.titleAndIcon)
            }
            .buttonStyle(.borderedProminent).disabled(model.report == nil || model.pending != nil)
            .help("Make this the shared selection and prepare a prompt for your assistant (⇧⌘A)")
        }
        ToolbarItem(placement: .primaryAction) {
            Button {
                model.inspector.toggle()
            } label: {
                Label("Inspector", systemImage: "sidebar.trailing")
            }
            .disabled(model.report == nil)
            .help(model.inspector ? "Hide the inspector (⌥⌘I)" : "Show the inspector (⌥⌘I)")
        }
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
            Label(label, systemImage: next == .light ? "sun.max" : "moon")
        }.help(label)
    }
}

private struct GuideButton: View {
    @ObservedObject var model: Model

    var body: some View {
        Button {
            model.openGuide(.start)
        } label: {
            Label("Guide", systemImage: "questionmark.circle")
        }.help("Learn how to read a report and what each term means (⌘?)")
    }
}

struct PendingBanner: View {
    @EnvironmentObject var model: Model
    let folder: URL

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "tray.and.arrow.down").foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 1) {
                Text("New selection in \(folder.lastPathComponent)").fontWeight(.semibold)
                Text("Your note on this report has unsaved changes.").font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Button("Show Note") { model.tab = .notes }.help("Read the note before you decide")
            // The new selection opens by itself once the draft is saved.
            Button("Save and Switch") { model.saveNote() }.buttonStyle(.borderedProminent)
                .help("Save the note, then open the new selection")
        }
        .padding(.horizontal, 20).padding(.vertical, 10)
        .background(.orange.opacity(0.12), ignoresSafeAreaEdges: [])
        .overlay(alignment: .bottom) { Divider() }
    }
}

private struct Choice: View {
    let title, detail, icon, tip: String
    var prominent = false
    let action: () -> Void
    @StateObject private var hover = Flag()

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        Button(action: action) {
            HStack(spacing: 14) {
                Image(systemName: icon).font(.title2).frame(width: 30)
                    .foregroundStyle(prominent ? AnyShapeStyle(.white) : AnyShapeStyle(Color.accentColor))
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).fontWeight(.semibold).lineLimit(1)
                    Text(detail).font(.callout).lineLimit(1).truncationMode(.middle)
                        .foregroundStyle(prominent ? AnyShapeStyle(.white.opacity(0.9)) : AnyShapeStyle(.secondary))
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.right").font(.callout.weight(.semibold)).opacity(hover.on ? 0.8 : 0.3)
            }
            .padding(.horizontal, 14).padding(.vertical, 12).contentShape(Rectangle())
            .foregroundStyle(prominent ? AnyShapeStyle(.white) : AnyShapeStyle(.primary))
            .background(prominent ? AnyShapeStyle(Color.accentColor) : AnyShapeStyle(Color.card), in: shape)
            .overlay { shape.fill(Color.primary.opacity(hover.on ? 0.05 : 0)) }
            .overlay { if !prominent { shape.strokeBorder(Color.primary.opacity(0.10)) } }
        }.buttonStyle(.plain).help(tip).onHover { hover.on = $0 }
    }
}

private struct Welcome: View {
    @EnvironmentObject var model: Model

    var body: some View {
        HStack(spacing: 0) {
            introduction.frame(width: 440)
            choices.frame(maxWidth: .infinity, maxHeight: .infinity).background(Color.page)
        }
        .allowsHitTesting(!model.busy)
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                ThemeButton()
                GuideButton(model: model)
            }
        }
        .navigationTitle("Hopper Investigations").navigationSubtitle("")
    }

    private var introduction: some View {
        VStack(alignment: .leading, spacing: 32) {
            VStack(alignment: .leading, spacing: 10) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 96, height: 96)
                    .padding(.leading, -8).accessibilityHidden(true)
                Text("Hopper Investigations").font(.system(size: 32, weight: .bold))
                Text("Read the evidence behind saved Hopper Toolkit reports.").font(.title3)
                    .foregroundStyle(.white.opacity(0.8))
            }
            VStack(alignment: .leading, spacing: 18) {
                step(1, "Select", "In Hopper, choose Ask About This… for the instruction you want to understand.")
                step(2, "Read", "See each possible result with its condition and the steps that support it.")
                step(3, "Check", "Verify the evidence against the original binary, then keep or share it.")
            }
        }
        .foregroundStyle(.white).padding(.horizontal, 44)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background {
            ZStack {
                LinearGradient(
                    colors: [Color(hex: 0x1B5A2A), .forest, Color(hex: 0x061E0C)], startPoint: .topLeading,
                    endPoint: .bottomTrailing)
                Leaps().stroke(
                    LinearGradient(colors: [.lime.opacity(0), .lime.opacity(0.35)], startPoint: .leading, endPoint: .trailing),
                    lineWidth: 1.5)
            }.accessibilityHidden(true)
        }
    }

    private func step(_ number: Int, _ title: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Tile(size: 28) { Text("\(number)") }.accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline)
                Text(text).foregroundStyle(.white.opacity(0.8)).fixedSize(horizontal: false, vertical: true)
            }
        }.accessibilityElement(children: .combine)
    }

    // Offer one obvious next step: the last workspace, or the example on a first visit.
    private var choices: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Text(model.recent == nil ? "Start here" : "Welcome back").font(.title2.bold())
                HelpButton(.start)
            }.padding(.bottom, 4)
            if let url = model.recent {
                Choice(
                    title: "Resume \(url.lastPathComponent)",
                    detail: (url.deletingLastPathComponent().path as NSString).abbreviatingWithTildeInPath,
                    icon: "clock.arrow.circlepath", tip: url.path, prominent: true
                ) { model.open(url) }
            } else {
                example(prominent: true)
            }
            Choice(
                title: "New Investigation…", detail: "Register the binaries you are analyzing in Hopper",
                icon: "plus.rectangle.on.folder",
                tip: "Choose one or more Mach-O files, then a folder for the reports (⌘N).\nThe folder stores no copy of the files."
            ) { model.create() }
            Choice(
                title: "Open Investigation…", detail: "Choose a workspace folder or its manifest.json",
                icon: "folder", tip: "Continue with an existing investigation (⌘O)", action: model.chooseWorkspace)
            Choice(
                title: "Explain a Crash Report…", detail: "Find where a program crashed and what led there",
                icon: "burst", tip: "Match an Apple crash report (.ips) to the program that crashed.\nHopper is not required.",
                action: model.explainCrash)
            if model.recent != nil { example(prominent: false) }
        }.frame(width: 420)
    }

    private func example(prominent: Bool) -> some View {
        Choice(
            title: "Create StateUniversal Example…",
            detail: "Explore six saved reports. Hopper is not required", icon: "sparkles.rectangle.stack",
            tip: "Copy a sample investigation to a folder you choose.\nThe best way to see what the app does.",
            prominent: prominent
        ) { model.create(sample: true) }
    }
}

/// The arcs behind the grasshopper in the project's banner.
private struct Leaps: Shape {
    func path(in area: CGRect) -> Path {
        Path { line in
            for index in 0..<5 {
                let rise = CGFloat(index) * area.height * 0.055
                line.move(to: CGPoint(x: area.width * 0.05, y: area.height + rise))
                line.addQuadCurve(
                    to: CGPoint(x: area.width * 1.02, y: area.height * 0.70 + rise),
                    control: CGPoint(x: area.width * 0.45, y: area.height * 0.70 + rise * 1.2))
            }
        }
    }
}

private struct EmptyWorkspace: View {
    @EnvironmentObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 8) {
                Label("Bring in your first report", systemImage: "scope").font(.title2.bold())
                HelpButton(.start)
            }
            step(1, "Open the registered binary in Hopper and wait for its analysis to finish.")
            step(2, "Select an instruction, then choose Scripts → Hopper Toolkit → More… → Ask About This…")
            step(3, "Select this investigation’s manifest.json. The report opens here by itself.")
            HStack {
                Button("Show manifest.json") { model.reveal("manifest.json") }.buttonStyle(.borderedProminent)
                    .help("Reveal the file that Hopper asks for in step 3")
                Button("Import Saved Reports…", action: model.addReports)
                    .help("Add toolkit reports you already saved (⌘I)")
            }.padding(.top, 4)
        }
        .frame(width: 460, alignment: .leading).padding(28).background(Color.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay { RoundedRectangle(cornerRadius: 16).strokeBorder(Color.primary.opacity(0.09)) }
        .frame(maxWidth: .infinity, maxHeight: .infinity).background(Color.page)
    }

    private func step(_ number: Int, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Tile(size: 24) { Text("\(number)") }
            Text(text).fixedSize(horizontal: false, vertical: true).padding(.top, 3)
        }.accessibilityElement(children: .combine)
    }
}

private struct Sidebar: View {
    @EnvironmentObject var model: Model
    @FocusState private var searching: Bool

    var body: some View {
        let slices = model.snapshot?.slices(matching: model.query, additional: model.searchHits) ?? []
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                SearchField(prompt: "Search reports and evidence", text: $model.query).focused($searching)
                    .help("Try an address, x1 = 9, arm64e or a mnemonic (⌘F)")
                if model.searchingEvidence { ProgressView().controlSize(.small) }
                HelpButton(.reports)
            }.padding(.horizontal, 12).padding(.vertical, 8)
            if let warning = model.searchWarning {
                Text(warning).font(.caption).padding(.horizontal, 12)
            }
            List(
                selection: Binding<String?>(
                    get: { model.browsing ?? model.report?.id }, set: { if let id = $0 { model.browse(id) } })
            ) {
                ForEach(slices) { slice in
                    let count = slice.reports.count
                    SwiftUI.Section("\(slice.title) · \(count) report\(count == 1 ? "" : "s")") {
                        ForEach(slice.reports) { ReportRow(report: $0).tag($0.id) }
                    }
                }
            }
            .listStyle(.sidebar)
            .overlay {
                if slices.isEmpty && !model.query.isEmpty && !model.searchingEvidence && model.searchWarning == nil {
                    ContentUnavailableView {
                        Label("No matching reports", systemImage: "magnifyingglass")
                    } description: {
                        Text("Search by address, result, instruction, slice or report ID.")
                    } actions: {
                        Button("Clear Search") { model.query = "" }
                    }
                }
            }
        }
        .onChange(of: model.focus, initial: true) { _, field in
            guard field == .reports else { return }
            searching = true
            model.focus = nil
        }
    }
}

struct SearchField: View {
    let prompt: String
    @Binding var text: String

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
            TextField(prompt, text: $text).textFieldStyle(.plain).onExitCommand { text = "" }
            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                }.buttonStyle(.plain).help("Clear").accessibilityLabel("Clear")
            }
        }.padding(.horizontal, 9).padding(.vertical, 6)
            .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
    }
}

private struct ReportRow: View {
    @EnvironmentObject var model: Model
    let report: Report

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            KindTile(report: report, size: 24).padding(.top, 1)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(report.location).monospaced().fontWeight(.semibold)
                    Spacer(minLength: 0)
                    if report.hasNote {
                        Image(systemName: "note.text").font(.caption).foregroundStyle(.secondary)
                            .help("Has an analyst note").accessibilityLabel("Has a note")
                    }
                    if report.id == model.snapshot?.selected { SharedBadge() }
                }
                // The operand at the end often tells two instructions apart.
                Text(report.headline).font(.callout.monospaced()).lineLimit(report.result == nil ? 2 : 1)
                    .truncationMode(.middle)
                if let result = report.result {
                    Text(result).font(.callout.monospaced()).lineLimit(1).foregroundStyle(.secondary)
                }
                if model.searchHits.contains(report.id) || (!model.query.isEmpty && report.matchesOnlyEvidence(model.query)) {
                    Label("Match in evidence", systemImage: "list.number").font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 4)
        .help([report.label, report.headline, report.result].compactMap { $0 }.joined(separator: "\n"))
        .accessibilityElement(children: .combine)
        .contextMenu {
            if !report.site.isEmpty { Button("Copy Address") { model.copy(report.site, as: "Address") } }
            Button("Copy Report ID") { model.copy(report.id, as: "Report ID") }
        }
    }
}

struct SharedBadge: View {
    var body: some View {
        Text("Shared").font(.caption2.weight(.semibold)).padding(.horizontal, 6).padding(.vertical, 2)
            .foregroundStyle(Color.brand).background(Color.lime.opacity(0.28), in: Capsule())
            .help("The shared selection. Hopper and connected assistants start from this report.")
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
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("Ask About This").font(.title2.bold())
                    HelpButton(.ask)
                }
                Text("\(report.label) is now the shared selection in \(folder.lastPathComponent).")
                    .foregroundStyle(.secondary)
            }
            Text("Paste this prompt into a connected assistant.").font(.headline)
            ScrollView { Text(report.prompt).textSelection(.enabled).padding(12) }
                .frame(height: 148)
                .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
            Label(
                "New setup grants access to this report only. Existing workspace connections can read other reports. Notes stay private.",
                systemImage: "lock"
            ).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if report.isCrash {
                Label(
                    "Messages, symbol names and register values in this crash report can contain data from the app. Read it before you share it.",
                    systemImage: "exclamationmark.triangle.fill"
                ).symbolRenderingMode(.multicolor).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            DisclosureGroup("Not connected yet? Set up Codex or Claude Code", isExpanded: $options.setup) {
                VStack(alignment: .leading, spacing: 10) {
                    Picker("Client", selection: $options.claude) {
                        Text("Codex").tag(false)
                        Text("Claude Code").tag(true)
                    }.pickerStyle(.segmented).labelsHidden()
                    Text(
                        "Review these commands, then run them in Terminal. They install the optional MCP SDK and pin hopper-rt to this report ID. Keep the app in its current location."
                    ).font(.callout).fixedSize(horizontal: false, vertical: true)
                    let commands = model.engine.setup(for: folder, reportID: report.id, claude: options.claude)
                    ScrollView { Text(commands).font(.caption.monospaced()).textSelection(.enabled) }.frame(
                        maxHeight: 142)
                    Button("Copy Setup Commands") {
                        model.copy(commands, as: "Setup commands")
                        options.copied = "Setup commands copied"
                    }.help("Put the commands on the clipboard. Nothing runs until you paste them in Terminal.")
                }.padding(.top, 8)
            }.help("Show the commands that connect an assistant to this workspace")
            HStack {
                Text(options.copied).foregroundStyle(.secondary)
                Spacer()
                Button("Done") { model.handoff = false }.keyboardShortcut(.cancelAction)
                    .help("Close this sheet. The report stays shared (Esc)")
                Button("Copy Prompt") {
                    model.copy(report.prompt, as: "Prompt")
                    options.copied = "Prompt copied"
                }.keyboardShortcut(.defaultAction).help("Put the prompt on the clipboard (Return)")
            }
        }.padding(24).frame(width: 570)
    }
}
