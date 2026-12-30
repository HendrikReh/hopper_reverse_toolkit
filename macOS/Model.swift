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

enum Field { case reports, evidence }

enum LeaveChoice { case save, discard, cancel }

/// What the helper is doing, for the progress label and the title of a failure.
enum Activity {
    case open, report, compare, save, share, export, verify, crash

    var progress: String {
        switch self {
        case .open: "Opening investigation…"
        case .report: "Opening report…"
        case .compare: "Comparing reports…"
        case .save: "Saving note…"
        case .share: "Sharing selection…"
        case .export: "Exporting HTML review…"
        case .verify: "Verifying against the binary…"
        case .crash: "Explaining the crash report…"
        }
    }

    var failure: String {
        switch self {
        case .open: "Couldn’t open the investigation"
        case .report: "Couldn’t open the report"
        case .compare: "Couldn’t compare the reports"
        case .save: "Couldn’t save the note"
        case .share: "Couldn’t share the selection"
        case .export: "Couldn’t export the HTML review"
        case .verify: "Couldn’t verify the report"
        case .crash: "Couldn’t explain the crash report"
        }
    }
}

/// The choices in the crash report sheet. They survive a failure, so one can be changed and tried again.
@MainActor
final class CrashForm: ObservableObject {
    enum Source {
        case file(URL)
        case text(String)
    }

    @Published var source: Source? { didSet { problem = nil } }
    @Published var program: URL? { didSet { problem = nil } }
    /// Save in a new investigation instead of the open one.
    @Published var separate: Bool { didSet { problem = nil } }
    @Published var problem: String?

    init(separate: Bool) { self.separate = separate }

    var ready: Bool { source != nil && program != nil }

    var sourceName: String? {
        switch source {
        case .file(let url): url.lastPathComponent
        case .text(let text): "Pasted text, \(text.utf8.count.formatted(.byteCount(style: .file)))"
        case nil: nil
        }
    }

    /// The Mach-O inside an app. Anything else is taken as it is.
    var executable: URL? {
        program.map { $0.pathExtension == "app" ? Bundle(url: $0)?.executableURL ?? $0 : $0 }
    }

    func paste(_ text: String?) {
        guard let text, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            problem = "The clipboard has no text. Copy the complete crash report first."
            return
        }
        source = .text(text)
    }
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
        inspector = preferences.object(forKey: "inspector") as? Bool ?? true
        details = preferences.bool(forKey: "details")
    }

    @Published var theme: Theme {
        didSet { preferences.set(theme.rawValue, forKey: "theme") }
    }
    @Published var inspector: Bool {
        didSet { preferences.set(inspector, forKey: "inspector") }
    }
    @Published var details: Bool {
        didSet { preferences.set(details, forKey: "details") }
    }
    @Published var sidebar = NavigationSplitViewVisibility.all
    @Published var focus: Field?
    @Published var folder: URL?
    @Published var snapshot: Snapshot?
    @Published var exportPreview: ExportPreview?
    @Published var detail: Detail?
    @Published var tab: Section = .findings {
        didSet { follow() }
    }
    @Published var query = "" {
        didSet { searchEvidence() }
    }
    @Published private(set) var searchHits = Set<String>()
    @Published private(set) var searchingEvidence = false
    @Published private(set) var searchWarning: String?
    private var searchTask: Task<Void, Never>?

    private func searchEvidence() {
        searchTask?.cancel()
        searchHits = []
        searchWarning = nil
        searchingEvidence = false
        guard let folder, let snapshot, !query.isEmpty,
              snapshot.reports.contains(where: { $0.searchTruncated == true }) else { return }
        searchingEvidence = true
        searchTask = Task { [weak self, engine, query] in
            do {
                let plan = try await snapshot.searchEvidence(query)
                try Task.checkCancellation()
                self?.searchHits = plan.hits
                if !plan.missing.isEmpty {
                    try await Task.sleep(for: .milliseconds(200))
                    let matches: [String] = try await engine.run(
                        Request("search", folder, text: query, searchIDs: plan.missing,
                                generation: snapshot.generation))
                    try Task.checkCancellation()
                    self?.searchHits.formUnion(matches)
                }
            } catch {
                guard !Task.isCancelled else { return }
                self?.searchWarning = "Partial results. " + error.localizedDescription
            }
            self?.searchingEvidence = false
        }
    }

    @Published var filter = ""
    @Published var citedOnly = false
    @Published var ref = 1
    @Published var peer = "" {
        didSet {
            guard peer != oldValue else { return }
            comparison = nil
            follow()
        }
    }
    @Published var comparison: Comparison?
    @Published var draft = ""
    @Published var busy = false
    /// The row to highlight while its details load.
    @Published var browsing: String?
    /// Shown only when the helper takes long enough to notice.
    @Published var progress: String?
    @Published var failure: String?
    var failureTitle = Model.checkChoice
    @Published var handoff = false
    /// Set while the crash report sheet is open.
    @Published var crash: CrashForm?
    @Published var pending: URL?
    @Published var verification: Status?
    @Published var notice: String?
    private var selection: Stamp?
    private var checked: (URL, Stamp)?
    private var saved = ""
    private var noticeTimer: Task<Void, Never>?

    static let checkChoice = "Check your choice"
    var ask: () -> LeaveChoice = Model.confirmLeaving
    var openGuide: (HelpTopic) -> Void = { _ in }

    var canEditNote: Bool { detail != nil && detail?.noteWarning == nil && browsing == nil }
    var dirty: Bool { draft != saved }
    var recent: URL? {
        preferences.url(forKey: "lastWorkspace").flatMap {
            FileManager.default.fileExists(atPath: $0.appendingPathComponent("manifest.json").path) ? $0 : nil
        }
    }
    var reports: [Report] { snapshot?.reports ?? [] }
    var counts: String {
        let slices = snapshot?.imageCount ?? 0
        return
            "\(reports.count) report\(reports.count == 1 ? "" : "s") · \(slices) slice\(slices == 1 ? "" : "s")"
    }
    var report: Report? { reports.first { $0.id == detail?.id } }
    var step: Step? { detail?.steps.first { $0.ref == ref } }
    var steps: [Step] {
        guard let detail else { return [] }
        let cited = detail.cited
        return detail.steps.filter {
            (!citedOnly || cited.contains($0.ref))
                && (filter.isEmpty
                    || "\($0.address) \($0.instruction) \($0.bytes) #\($0.ref)"
                        .localizedCaseInsensitiveContains(filter))
        }
    }
    var peers: [Report] {
        guard let report else { return [] }
        return snapshot?.comparisons(for: report) ?? []
    }

    var canShare: Bool { report != nil && pending == nil && !busy }

    func reveal(_ name: String? = nil) {
        guard let folder else { return }
        let url = name.map(folder.appendingPathComponent) ?? folder
        NSWorkspace.shared.activateFileViewerSelecting([url])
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

    func copy(_ text: String, as label: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        notify("\(label) copied")
    }

    func copyCitation() {
        if let report, let step { copy(report.citation(step), as: "Citation #\(step.ref)") }
    }

    /// Show a step beside the current view, keeping the finding that cites it in sight.
    func inspect(_ ref: Int) {
        self.ref = ref
        inspector = true
    }

    func showInEvidence(_ ref: Int) {
        self.ref = ref
        filter = ""
        if detail?.cited.contains(ref) != true { citedOnly = false }
        tab = .evidence
    }

    func find(_ field: Field) {
        if field == .reports { sidebar = .all } else { tab = .evidence }
        focus = field
    }

    func insertCitation() {
        guard canEditNote, let report, let step else { return }
        if !draft.isEmpty && !draft.hasSuffix("\n") { draft += "\n" }
        draft += "- \(report.citation(step))\n"
    }

    private static func confirmLeaving() -> LeaveChoice {
        let alert = NSAlert()
        alert.messageText = "Save your note before leaving this report?"
        alert.informativeText = "Your changes will be lost if you don’t save them."
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Don’t Save").hasDestructiveAction = true
        return switch alert.runModal() {
        case .alertFirstButtonReturn: .save
        case .alertThirdButtonReturn: .discard
        default: .cancel
        }
    }

    /// Run an action that replaces the current note. The answer is true once it is safe to go on.
    func leave(_ done: @escaping (Bool) -> Void) {
        guard dirty else { return done(true) }
        guard !busy else { return done(false) }
        switch ask() {
        case .save: saveNote(done)
        case .discard:
            draft = saved
            done(true)
        case .cancel: done(false)
        }
    }

    private func reject(_ message: String) {
        failureTitle = Model.checkChoice
        failure = message
    }

    private var activeTask: Task<Void, Never>?

    func cancelOperation() {
        activeTask?.cancel()
    }

    private func perform(
        _ activity: Activity, done: ((Bool) -> Void)? = nil,
        _ action: @escaping @MainActor () async throws -> Void
    ) {
        guard !busy else {
            done?(false)
            return
        }
        busy = true
        let delay = Task {
            try? await Task.sleep(for: .milliseconds(400))
            if !Task.isCancelled { progress = activity.progress }
        }
        activeTask = Task {
            var finished = true
            do { try await action() } catch {
                finished = false
                browsing = nil
                failureTitle = activity.failure
                failure = error.localizedDescription
            }
            delay.cancel()
            activeTask = nil
            progress = nil
            busy = false
            done?(finished)
            if finished { follow() }
        }
    }

    /// Requests made while the helper was busy wait here instead of being dropped.
    private func follow() {
        guard !busy, let folder else { return }
        if let id = browsing {
            guard id != detail?.id else {
                browsing = nil
                return follow()
            }
            perform(.report) { [self] in
                show(try await engine.run(Request("detail", folder, id)))
                if browsing == id { browsing = nil }
            }
        } else if tab == .compare, comparison == nil, !peer.isEmpty {
            compare()
        }
    }

    func receive(_ url: URL) {
        guard url.isFileURL, url.lastPathComponent == "manifest.json" else {
            return reject("Choose an investigation’s manifest.json.")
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
        guard exportPreview == nil else { return }
        if pending == nil, let folder, selection != Stamp(folder.appendingPathComponent("manifest.json")) {
            pending = folder
        }
        if let pending, !dirty, !handoff, crash == nil {
            open(pending, notice: folder == pending ? "Showing the new shared selection" : nil)
        }
    }

    func open(
        _ root: URL, binaries: [URL]? = nil, importing: [URL]? = nil, sample: Bool = false,
        notice: String? = nil
    ) {
        leave { [self] ready in
            if ready { load(root, binaries: binaries, importing: importing, sample: sample, notice: notice) }
        }
    }

    private func load(_ root: URL, binaries: [URL]?, importing: [URL]?, sample: Bool, notice: String?) {
        guard !busy else { return }
        pending = nil
        let op = binaries != nil ? "create" : importing != nil ? "import" : "open"
        perform(.open) { [self] in
            if sample { try FileManager.default.copyItem(at: engine.sample, to: root) }
            let file = root.appendingPathComponent("manifest.json")
            let stamp = Stamp(file)
            if folder == root { selection = stamp }
            let data: Snapshot = try await engine.run(Request(op, root, paths: importing, binaries: binaries))
            try await adopt(data, in: root, stamp: op == "open" ? stamp : Stamp(file))
            if let message = data.warning ?? notice { notify(message) }
        }
    }

    private func adopt(_ data: Snapshot, in root: URL, stamp: Stamp?) async throws {
        let id = data.selected ?? data.slices(matching: "").first?.reports.first?.id
        let view: Detail? = if let id { try await engine.run(Request("detail", root, id)) } else { nil }
        folder = root
        snapshot = data
        selection = stamp
        query = ""
        browsing = nil
        tab = .findings
        show(view)
        preferences.set(root, forKey: "lastWorkspace")
    }

    func explainCrash() {
        guard !busy, crash == nil else { return }
        crash = CrashForm(separate: folder == nil)
    }

    /// Save the crash in `root`. The sheet closes only after that worked.
    func importCrash(_ form: CrashForm, in root: URL) {
        guard let source = form.source, let program = form.executable else { return }
        let create = form.separate
        leave { [self] ready in
            guard ready else { return }
            form.problem = nil
            perform(.crash) { [self] in
                do {
                    let request =
                        switch source {
                        case .file(let url): Request("crash", root, binary: program, paths: [url], create: create)
                        case .text(let text): Request("crash", root, binary: program, text: text, create: create)
                        }
                    let data: Snapshot = try await engine.run(request)
                    try await adopt(data, in: root, stamp: Stamp(root.appendingPathComponent("manifest.json")))
                    crash = nil
                    notify(data.warning ?? "Crash report explained")
                } catch {
                    form.problem = error.localizedDescription
                }
            }
        }
    }

    private func show(_ view: Detail?) {
        detail = view
        ref = 1
        filter = ""
        saved = view?.note ?? ""
        draft = saved
        verification = nil
        checked = nil
        comparison = nil
        peer = peers.first?.id ?? ""
    }

    /// Keep the current tab, so the same view can be read across several reports.
    func browse(_ id: String) {
        guard folder != nil, id != browsing ?? detail?.id else { return }
        leave { [self] ready in
            guard ready else { return }
            browsing = id
            follow()
        }
    }

    func compare(save: Bool = false) {
        guard let folder, let report, !peer.isEmpty else { return }
        let other = peer
        perform(.compare) { [self] in
            let delta: Comparison = try await engine.run(
                Request("compare", folder, report.id, other: other, save: save))
            if peer == other { comparison = delta }
            if save { notify(delta.warning ?? "Saved in comparisons/") }
        }
    }

    func saveNote(_ done: ((Bool) -> Void)? = nil) {
        guard canEditNote, let folder, let report, dirty else {
            done?(!dirty)
            return
        }
        let text = draft
        perform(.save, done: done) { [self] in
            let _: Status = try await engine.run(
                Request("note", folder, report.id, note: text, previous: saved))
            saved = text
            if let index = reports.firstIndex(where: { $0.id == report.id }) {
                snapshot?.reports[index].hasNote = true
            }
            notify("Note saved")
        }
    }

    func share() {
        guard let folder, let report, canShare else { return }
        perform(.share) { [self] in
            let result: Status = try await engine.run(Request("select", folder, report.id))
            if let message = result.message { notify(message) }
            selection = Stamp(folder.appendingPathComponent("manifest.json"))
            snapshot?.selected = report.id
            handoff = true
        }
    }

    func exportHTML() {
        guard let folder else { return }
        perform(.export) { [self] in
            exportPreview = try await engine.run(Request("preview", folder))
        }
    }

    func approveHTML(_ preview: ExportPreview) {
        guard let folder, preview.id == exportPreview?.id else { return }
        exportPreview = nil
        perform(.export) { [self] in
            let _: Status = try await engine.run(Request("export", folder, previous: preview.digest))
            reveal("index.html")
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
        perform(.verify) { [self] in
            let result: Status = try await engine.run(Request("verify", folder, report.id, binary: file))
            checked = (file, start)
            verification = result
        }
    }

    func chooseCrashReport(_ form: CrashForm) {
        let picker = NSOpenPanel()
        picker.allowedContentTypes = [UTType(filenameExtension: "ips"), .plainText].compactMap { $0 }
        picker.directoryURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/DiagnosticReports")
        picker.message = "Choose a crash report. macOS saves them as .ips files."
        picker.prompt = "Choose"
        if picker.runModal() == .OK, let url = picker.url { form.source = .file(url) }
    }

    func chooseProgram(_ form: CrashForm) {
        let picker = NSOpenPanel()
        picker.directoryURL = URL(fileURLWithPath: "/Applications")
        picker.message = "Choose the app or executable that crashed. It must be the same build."
        picker.prompt = "Choose"
        if picker.runModal() == .OK, let url = picker.url { form.program = url }
    }

    func submitCrash(_ form: CrashForm) {
        guard form.ready else { return }
        if !form.separate, let folder { return importCrash(form, in: folder) }
        let name = form.program?.deletingPathExtension().lastPathComponent ?? "Crash"
        if let url = chooseNewFolder(named: "\(name) Crash") { importCrash(form, in: url) }
    }

    private func chooseNewFolder(named name: String) -> URL? {
        let save = NSSavePanel()
        save.message = "Choose a name for a new investigation folder."
        save.nameFieldStringValue = name
        save.prompt = "Create"
        guard save.runModal() == .OK, let url = save.url else { return nil }
        guard !FileManager.default.fileExists(atPath: url.path) else {
            if let crash { crash.problem = "Choose a new folder name." } else { reject("Choose a new folder name.") }
            return nil
        }
        return url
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
            reject("Choose manifest.json, or import a report into an existing workspace.")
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
        guard let url = chooseNewFolder(named: sample ? "StateUniversal" : "Investigation") else { return }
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
