import Combine
import SwiftUI

struct RootView: View {
    @EnvironmentObject var model: Model
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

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
        .sheet(isPresented: $model.handoff) {
            if let folder = model.folder, let report = model.report { Handoff(folder: folder, report: report) }
        }
    }

    // Keep controls enabled while a report loads. Disabling them flickers and drops keyboard focus.
    private func workspace(_ folder: URL) -> some View {
        NavigationSplitView(columnVisibility: $model.sidebar) {
            Sidebar().toolbar(removing: .sidebarToggle)
                .navigationSplitViewColumnWidth(min: 230, ideal: 270, max: 400)
        } detail: {
            Group {
                if let report = model.report, let detail = model.detail {
                    Review(report: report, detail: detail)
                        .inspector(isPresented: $model.inspector) {
                            Inspector(report: report, detail: detail)
                                .inspectorColumnWidth(min: 230, ideal: 260, max: 360)
                        }
                } else {
                    EmptyWorkspace()
                }
            }
            .allowsHitTesting(!model.busy)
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
            ThemeButton()
            Menu {
                Button("Saved Reports…", action: model.addReports)
                Button("Object Files in New Investigation…") { model.create(objectsOnly: true) }
            } label: {
                Label("Import", systemImage: "square.and.arrow.down")
            }.help("Add saved toolkit reports or inspect object files")
            Button(action: model.exportHTML) {
                Label("Export HTML", systemImage: "square.and.arrow.up")
            }.help("Rebuild index.html without notes and show it in Finder (⌘E)")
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
            Button("Show Note") { model.tab = .notes }
            // The new selection opens by itself once the draft is saved.
            Button("Save and Switch") { model.saveNote() }.buttonStyle(.borderedProminent)
        }
        .padding(.horizontal, 20).padding(.vertical, 10)
        .background(.orange.opacity(0.12), ignoresSafeAreaEdges: [])
        .overlay(alignment: .bottom) { Divider() }
    }
}

private struct Choice: View {
    let title, detail, icon: String
    var prominent = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 14) {
                Image(systemName: icon).font(.title2).frame(width: 30)
                    .foregroundStyle(prominent ? AnyShapeStyle(.white) : AnyShapeStyle(Color.accentColor))
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).fontWeight(.semibold).lineLimit(1)
                    Text(detail).font(.callout).lineLimit(1).truncationMode(.middle)
                        .foregroundStyle(prominent ? AnyShapeStyle(.white.opacity(0.85)) : AnyShapeStyle(.secondary))
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 14).padding(.vertical, 11).contentShape(Rectangle())
            .foregroundStyle(prominent ? AnyShapeStyle(.white) : AnyShapeStyle(.primary))
            .background(
                prominent ? AnyShapeStyle(Color.accentColor) : AnyShapeStyle(.quaternary.opacity(0.5)),
                in: RoundedRectangle(cornerRadius: 10))
        }.buttonStyle(.plain)
    }
}

private struct Welcome: View {
    @EnvironmentObject var model: Model

    var body: some View {
        VStack(spacing: 24) {
            VStack(spacing: 8) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 88, height: 88)
                Text("Hopper Investigations").font(.largeTitle.bold())
                Text("Read the evidence behind saved Hopper Toolkit reports.").foregroundStyle(.secondary)
            }
            VStack(spacing: 8) {
                if let url = model.recent {
                    Choice(
                        title: "Resume \(url.lastPathComponent)",
                        detail: (url.deletingLastPathComponent().path as NSString).abbreviatingWithTildeInPath,
                        icon: "clock.arrow.circlepath", prominent: true
                    ) { model.open(url) }.help(url.path)
                }
                Choice(
                    title: "New Investigation…", detail: "Register the binaries you are analyzing in Hopper",
                    icon: "plus.rectangle.on.folder"
                ) { model.create() }
                Choice(
                    title: "Open Investigation…", detail: "Choose a workspace folder or its manifest.json",
                    icon: "folder", action: model.chooseWorkspace)
                Choice(
                    title: "Create StateUniversal Example…",
                    detail: "Explore six saved reports. Hopper is not required", icon: "sparkles.rectangle.stack"
                ) { model.create(sample: true) }
            }.frame(width: 420)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .allowsHitTesting(!model.busy)
        .toolbar { ToolbarItem(placement: .primaryAction) { ThemeButton() } }
        .navigationTitle("Hopper Investigations").navigationSubtitle("")
    }
}

private struct EmptyWorkspace: View {
    @EnvironmentObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Label("Bring in your first report", systemImage: "scope").font(.title2.bold())
            step(1, "Open the registered binary in Hopper and wait for its analysis to finish.")
            step(2, "Select an instruction, then choose Scripts → Hopper Toolkit → More… → Ask About This…")
            step(3, "Select this investigation’s manifest.json. The report opens here by itself.")
            HStack {
                Button("Show manifest.json") { model.reveal("manifest.json") }.buttonStyle(.borderedProminent)
                Button("Import Saved Reports…", action: model.addReports)
            }.padding(.top, 4)
        }
        .frame(width: 460, alignment: .leading)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func step(_ number: Int, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("\(number)").font(.headline).foregroundStyle(Color.accentColor).frame(width: 14)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct Sidebar: View {
    @EnvironmentObject var model: Model
    @FocusState private var searching: Bool

    var body: some View {
        let slices = model.snapshot?.slices(matching: model.query) ?? []
        VStack(spacing: 0) {
            SearchField(prompt: "Search reports and evidence", text: $model.query)
                .focused($searching).padding(.horizontal, 12).padding(.vertical, 8)
            List(
                selection: Binding<String?>(
                    get: { model.browsing ?? model.report?.id }, set: { if let id = $0 { model.browse(id) } })
            ) {
                ForEach(slices) { slice in
                    SwiftUI.Section("\(slice.title) · \(slice.reports.count)") {
                        ForEach(slice.reports) { ReportRow(report: $0).tag($0.id) }
                    }
                }
            }
            .listStyle(.sidebar)
            .overlay {
                if slices.isEmpty && !model.query.isEmpty {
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
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: report.icon).foregroundStyle(.secondary).frame(width: 16)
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
                Text(report.headline).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                if !report.preview.isEmpty {
                    Text(report.preview).font(.callout.monospaced()).lineLimit(1).foregroundStyle(.secondary)
                }
                if !model.query.isEmpty && report.matchesOnlyEvidence(model.query) {
                    Label("Match in evidence", systemImage: "list.number").font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 4)
        .help([report.label, report.headline, report.preview].filter { !$0.isEmpty }.joined(separator: "\n"))
        .accessibilityElement(children: .combine)
        .contextMenu {
            Button("Copy Address") { model.copy(report.site, as: "Address") }
            Button("Copy Report ID") { model.copy(report.id, as: "Report ID") }
        }
    }
}

struct SharedBadge: View {
    var body: some View {
        Text("Shared").font(.caption2.weight(.semibold)).padding(.horizontal, 6).padding(.vertical, 2)
            .background(.quaternary, in: Capsule())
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
                Text("Ask About This").font(.title2.bold())
                Text("\(report.label) is now the shared selection in \(folder.lastPathComponent).")
                    .foregroundStyle(.secondary)
            }
            Text("Paste this prompt into a connected assistant.").font(.headline)
            ScrollView { Text(report.prompt).textSelection(.enabled).padding(12) }
                .frame(height: 148)
                .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
            Label(
                "The app sends nothing. A connected assistant can read every saved report in this workspace, but not your notes.",
                systemImage: "lock"
            ).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            DisclosureGroup("Not connected yet? Set up Codex or Claude Code", isExpanded: $options.setup) {
                VStack(alignment: .leading, spacing: 10) {
                    Picker("Client", selection: $options.claude) {
                        Text("Codex").tag(false)
                        Text("Claude Code").tag(true)
                    }.pickerStyle(.segmented).labelsHidden()
                    Text(
                        "Review these commands, then run them in Terminal. They install the optional MCP SDK and register hopper-rt in saved-only mode. Keep the app in its current location."
                    ).font(.callout).fixedSize(horizontal: false, vertical: true)
                    let commands = model.engine.setup(for: folder, claude: options.claude)
                    ScrollView { Text(commands).font(.caption.monospaced()).textSelection(.enabled) }.frame(
                        maxHeight: 142)
                    Button("Copy Setup Commands") {
                        model.copy(commands, as: "Setup commands")
                        options.copied = "Setup commands copied"
                    }
                }.padding(.top, 8)
            }
            HStack {
                Text(options.copied).foregroundStyle(.secondary)
                Spacer()
                Button("Done") { model.handoff = false }.keyboardShortcut(.cancelAction)
                Button("Copy Prompt") {
                    model.copy(report.prompt, as: "Prompt")
                    options.copied = "Prompt copied"
                }.keyboardShortcut(.defaultAction)
            }
        }.padding(24).frame(width: 570)
    }
}
