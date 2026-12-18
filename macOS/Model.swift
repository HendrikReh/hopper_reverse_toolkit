import SwiftUI
import UniformTypeIdentifiers

enum Theme: String, CaseIterable {
    case system = "System"
    case light = "Light"
    case dark = "Dark"

    func toggled(systemDark: Bool) -> Theme {
        self == .dark || (self == .system && systemDark) ? .light : .dark
    }

    var appearance: NSAppearance.Name? {
        switch self {
        case .system: nil
        case .light: .aqua
        case .dark: .darkAqua
        }
    }
}

enum Section: String, CaseIterable {
    case findings = "Findings"
    case evidence = "Evidence"
    case compare = "Compare"
    case notes = "Notes"
}

// Changes to a selection are atomic file replacements. Remember both the inode
// and date so a new share of the same report still brings it into focus.
private struct Stamp: Equatable {
    let inode: UInt64
    let modified: Date
    let size: UInt64

    init?(_ file: URL) {
        guard let a = try? FileManager.default.attributesOfItem(atPath: file.path),
            let inode = a[.systemFileNumber] as? UInt64, let date = a[.modificationDate] as? Date,
            let size = a[.size] as? UInt64
        else { return nil }
        self.inode = inode
        self.modified = date
        self.size = size
    }
}

@MainActor
final class Model: ObservableObject {
    let engine: Engine

    private let preferences: UserDefaults

    init(engine: Engine = Engine(resources: Bundle.main.resourceURL!), preferences: UserDefaults = .standard) {
        self.engine = engine
        self.preferences = preferences
        theme = Theme(rawValue: preferences.string(forKey: "theme") ?? "") ?? .system
    }

    @Published var theme: Theme {
        didSet { preferences.set(theme.rawValue, forKey: "theme") }
    }
    @Published var folder: URL?
    @Published var snapshot: Snapshot?
    @Published var detail: Detail?
    @Published var tab: Section = .findings
    @Published var query = ""
    @Published var filter = ""
    @Published var ref = 1
    @Published var peer = ""
    @Published var comparison: Comparison?
    @Published var draft = ""
    @Published var busy = false
    @Published var failure: String?
    @Published var handoff = false
    @Published var pending: URL?
    @Published var verification: Status?
    @Published var notice: String?
    private var selection: Stamp?
    private var checked: (URL, Stamp)?
    private var saved = ""
    private var noticeTimer: Task<Void, Never>?

    var dirty: Bool { draft != saved }
    var recent: URL? { preferences.url(forKey: "lastWorkspace") }
    var reports: [Report] { snapshot?.reports ?? [] }
    var counts: String {
        let slices = snapshot?.imageCount ?? 0
        return
            "\(reports.count) report\(reports.count == 1 ? "" : "s") · \(slices) slice\(slices == 1 ? "" : "s")"
    }
    var report: Report? { reports.first { $0.id == detail?.id } }
    var step: Step? { detail?.steps.first { $0.ref == ref } }
    var peers: [Report] {
        guard let report else { return [] }
        return snapshot?.comparisons(for: report) ?? []
    }

    func related(to step: Step) -> [Report] {
        guard let report else { return [] }
        return reports.filter { $0.id != report.id && $0.image == report.image && $0.site == step.address }
    }

    func notify(_ text: String) {
        notice = text
        noticeTimer?.cancel()
        noticeTimer = Task {
            try? await Task.sleep(for: .seconds(3))
            if !Task.isCancelled { notice = nil }
        }
    }

    func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        notify("Copied to clipboard")
    }

    func canLeave() -> Bool {
        guard !busy else { return false }
        guard dirty else { return true }
        let alert = NSAlert()
        alert.messageText = "Discard your unsaved note?"
        alert.informativeText = "Choose Cancel to return to your draft and save it."
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Discard").hasDestructiveAction = true
        return alert.runModal() == .alertSecondButtonReturn
    }

    private func perform(_ action: @escaping @MainActor () async throws -> Void) {
        guard !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            do { try await action() } catch { failure = error.localizedDescription }
        }
    }

    func receive(_ url: URL) {
        guard url.isFileURL, url.lastPathComponent == "manifest.json" else {
            failure = "Choose an investigation’s manifest.json."
            return
        }
        pending = url.deletingLastPathComponent()
        tick()
    }

    func tick() {
        if let (file, stamp) = checked, Stamp(file) != stamp {
            verification = Status(status: "stale", message: "The file changed or moved. Verify again.")
            checked = nil
        }
        guard !busy, failure == nil else { return }
        if pending == nil, let folder, selection != Stamp(folder.appendingPathComponent("selection.json")) {
            pending = folder
        }
        if let pending, !dirty, !handoff { open(pending) }
    }

    func open(_ root: URL, binaries: [URL]? = nil, importing: [URL]? = nil, sample: Bool = false) {
        guard canLeave() else { return }
        pending = nil
        let op = binaries != nil ? "create" : importing != nil ? "import" : "open"
        perform { [self] in
            if sample { try FileManager.default.copyItem(at: engine.sample, to: root) }
            let file = root.appendingPathComponent("selection.json")
            let stamp = Stamp(file)
            if folder == root { selection = stamp }
            let data: Snapshot = try await engine.run(Request(op, root, paths: importing, binaries: binaries))
            let id = data.selected ?? data.reports.first?.id
            let view: Detail? = if let id { try await engine.run(Request("detail", root, id)) } else { nil }
            folder = root
            snapshot = data
            selection = op == "open" ? stamp : Stamp(file)
            query = ""
            show(view)
            preferences.set(root, forKey: "lastWorkspace")
        }
    }

    private func show(_ view: Detail?) {
        detail = view
        tab = .findings
        ref = 1
        filter = ""
        saved = view?.note ?? ""
        draft = saved
        verification = nil
        checked = nil
        comparison = nil
        peer = peers.first?.id ?? ""
    }

    func browse(_ id: String) {
        guard let folder, id != detail?.id, canLeave() else { return }
        perform { [self] in
            let data: Detail = try await engine.run(Request("detail", folder, id))
            show(data)
        }
    }

    func compare(save: Bool = false) {
        guard let folder, let report, !peer.isEmpty else { return }
        comparison = nil
        perform { [self] in
            let delta: Comparison = try await engine.run(
                Request("compare", folder, report.id, other: peer, save: save))
            comparison = delta
            if save { notify("Saved in comparisons/") }
        }
    }

    func saveNote() {
        guard let folder, let report, dirty else { return }
        let text = draft
        perform { [self] in
            let _: Status = try await engine.run(
                Request("note", folder, report.id, note: text, previous: saved))
            saved = text
            if let index = reports.firstIndex(where: { $0.id == report.id }) {
                snapshot?.reports[index].hasNote = true
            }
            notify("Analyst note saved")
        }
    }

    func share() {
        guard let folder, let report, pending == nil else { return }
        perform { [self] in
            let _: Status = try await engine.run(Request("select", folder, report.id))
            selection = Stamp(folder.appendingPathComponent("selection.json"))
            snapshot?.selected = report.id
            handoff = true
        }
    }

    func exportHTML() {
        guard let folder else { return }
        perform { [self] in
            let _: Status = try await engine.run(Request("export", folder))
            NSWorkspace.shared.activateFileViewerSelecting([folder.appendingPathComponent("index.html")])
        }
    }

    func verify() {
        guard let folder, let report else { return }
        let picker = NSOpenPanel()
        picker.message = "Select the Mach-O containing the saved \(report.arch) slice."
        picker.prompt = "Verify"
        guard picker.runModal() == .OK, let file = picker.url, let start = Stamp(file) else { return }
        verification = nil
        checked = nil
        perform { [self] in
            let result: Status = try await engine.run(Request("verify", folder, report.id, binary: file))
            checked = (file, start)
            verification = result
        }
    }

    func chooseWorkspace() {
        let picker = NSOpenPanel()
        picker.canChooseDirectories = true
        picker.allowedContentTypes = [.json]
        picker.message = "Choose a workspace folder or its manifest.json."
        guard picker.runModal() == .OK, let url = picker.url else { return }
        if url.hasDirectoryPath {
            open(url)
        } else if url.lastPathComponent == "manifest.json" {
            open(url.deletingLastPathComponent())
        } else {
            failure = "Choose manifest.json, or import a report into an existing workspace."
        }
    }

    func create(sample: Bool = false, objectsOnly: Bool = false) {
        var binaries: [URL]?
        if !sample {
            let picker = NSOpenPanel()
            picker.allowsMultipleSelection = true
            if objectsOnly, let type = UTType(filenameExtension: "o") {
                picker.allowedContentTypes = [type]
            }
            picker.message =
                objectsOnly
                ? "Choose Mach-O .o files to inspect in a new investigation."
                : "Register Mach-O binaries or import .o files. The workspace stores no binary copies or paths."
            picker.prompt = objectsOnly ? "Import" : "Register"
            guard picker.runModal() == .OK else { return }
            binaries = picker.urls
        }
        let save = NSSavePanel()
        save.message = "Choose a name for a new investigation folder."
        save.nameFieldStringValue = sample ? "StateUniversal" : "Investigation"
        save.prompt = "Create"
        guard save.runModal() == .OK, let url = save.url else { return }
        guard !FileManager.default.fileExists(atPath: url.path) else {
            failure = "Choose a new folder name."
            return
        }
        open(url, binaries: binaries, sample: sample)
    }

    func addReports() {
        guard let folder else { return }
        let picker = NSOpenPanel()
        picker.allowedContentTypes = [.json]
        picker.message = "Import saved toolkit reports. The last report becomes the shared selection."
        picker.prompt = "Import"
        picker.allowsMultipleSelection = true
        if picker.runModal() == .OK { open(folder, importing: picker.urls) }
    }
}
