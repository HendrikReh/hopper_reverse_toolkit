import Foundation

struct Snapshot: Decodable, Sendable {
    var selected: String?
    var reports: [Report]
    let imageCount: Int
    var warning: String?
    var generation: String?
    var disclosure: String?

    func comparisons(for report: Report) -> [Report] {
        let peers = reports.filter { $0.id != report.id && $0.kind == report.kind }
        return peers.filter { $0.arch != report.arch } + peers.filter { $0.arch == report.arch }
    }

    /// Group by slice in address order, so rows keep their place when the shared selection changes.
    func slices(matching query: String, additional: Set<String> = []) -> [Slice] {
        let archs = Dictionary(grouping: reports, by: \.arch).mapValues { Set($0.map(\.image)).count }
        return Dictionary(grouping: reports.filter { additional.contains($0.id) || $0.matches(query) }, by: \.image)
            .map { image, rows in
                let arch = rows[0].arch
                return Slice(
                    id: image,
                    title: archs[arch, default: 1] > 1 ? "\(arch) · \(image.prefix(8))" : arch,
                    reports: rows.sorted { ($0.offset, $0.id) < ($1.offset, $1.id) })
            }
            .sorted { ($0.title, $0.id) < ($1.title, $1.id) }
    }
}

struct Slice: Identifiable, Sendable {
    let id, title: String
    let reports: [Report]
}

struct Report: Decodable, Identifiable, Sendable {
    let id, title, headline, preview, site, kind, arch, image, keywords: String
    let count: Int
    var hasNote: Bool
    let searchTruncated: Bool?

    func matches(_ text: String) -> Bool {
        matches(text, in: [id, title, headline, preview, site, kind, arch, image, keywords])
    }

    /// A row can match through its evidence alone. Say so instead of looking unrelated.
    func matchesOnlyEvidence(_ text: String) -> Bool {
        matches(text) && !matches(text, in: [id, title, headline, preview, site, kind, arch, image])
    }

    private func matches(_ text: String, in fields: [String]) -> Bool {
        text.split(whereSeparator: \.isWhitespace).allSatisfy { term in
            if ["arm64", "arm64e"].contains(term.lowercased()) { return arch == term.lowercased() }
            return fields.contains { $0.localizedCaseInsensitiveContains(String(term)) }
        }
    }

    var isObject: Bool { kind == "object" }
    var isCrash: Bool { kind == "crash" }
    /// A crash report has no address when none of its frames are in the selected binary.
    var location: String { site.isEmpty ? "No address" : isObject ? "File +\(site)" : site }
    var offset: UInt64 { UInt64(site.dropFirst(2), radix: 16) ?? 0 }
    var label: String { "\(kind.capitalized) · \(location) · \(arch)" }
    /// The possible values, unless the headline already says the same.
    var result: String? { preview.isEmpty || preview == headline ? nil : preview }

    func citation(_ step: Step) -> String {
        let address = isObject ? "slice file offset \(step.address)" : step.address
        return
            "Hopper report \(id) · \(arch) \(location) · evidence #\(step.ref) · \(address) \(step.instruction) [\(step.bytes)]"
            + (step.evidence_id.map { " · evidence ID " + $0 } ?? "")
    }

    var prompt: String {
        let instruction =
            isObject
            ? "Cite slice file offsets. Treat unresolved relocations as unlinked references."
            : isCrash
                ? "Keep what macOS recorded apart from what the binary confirms. Do not present a cause as proven."
                : "Preserve joint outcomes."
        return """
            Use hrt_get_context to resume this investigation. Check for report \(id) \
            (\(arch), \(location)). Use hrt_inspect with that report_id and detail "evidence". \
            If it is missing, stop and check the workspace. Explain the findings and limitations. \
            \(instruction) Cite each claim with the report ID, evidence step and address. \
            Use hrt_get_evidence for supporting instructions. Stay within the authorized report scope. \
            Distinguish saved candidates from verified behavior.
            """
    }
}

struct Step: Decodable, Identifiable, Sendable {
    let ref: Int
    let address, bytes, instruction: String
    let evidence_id: String?
    var id: Int { ref }
}

/// A path depends on one bit of the value produced at `source`.
struct Guard: Decodable, Sendable {
    let source: String
    let bit, value: Int
    let label: String?

    enum CodingKeys: String, CodingKey {
        case source, bit, value
        case label = "candidate_label"
    }

    var text: String { "\(source) bit \(bit) = \(value)" }
    var explanation: String { "On this path, bit \(bit) of the value produced at \(source) is \(value)." }
}

struct Finding: Decodable, Sendable {
    let text, status: String
    let refs: [Int]
    let outputs: [String: Decimal]?
    let outcome: Bool?
    let guards: [Guard]?
}

enum Confidence: String, CaseIterable {
    case recorded, confirmed, candidate, inferred, unknown

    var title: String {
        switch self {
        case .recorded: "Recorded by macOS"
        case .confirmed: "Confirmed"
        case .candidate: "Candidates"
        case .inferred: "Inferred"
        case .unknown: "Unresolved"
        }
    }

    var meaning: String {
        switch self {
        case .recorded: "Written in the crash report. The binary cannot confirm it."
        case .confirmed: "Read directly from the saved bytes or records."
        case .candidate: "Possible from static evidence. Not observed at runtime."
        case .inferred: "Follows from the surrounding instructions."
        case .unknown: "The analysis could not establish a value or target."
        }
    }
}

/// What a crash report says, arranged for reading. macOS recorded all of it.
struct Crash: Decodable, Sendable {
    struct Frame: Decodable, Identifiable, Sendable {
        let index: Int
        let image, label: String
        let file: String?
        let system, lead, threw, interrupted: Bool
        /// Set when the selected binary confirms an instruction for this frame.
        let address, role: String?
        /// Why there is no instruction to cite.
        let reason: String?

        var id: Int { index }
        /// The bytes are real, but they do not fit a call. The frame itself is in doubt.
        var doubtful: Bool { role == "not a call" }
        var meaning: String? {
            switch role {
            case "pc": "The instruction at the recorded PC"
            case "call": "The call before the return address"
            case "not a call": "Not a call, although it comes before the return address. This frame may be wrong"
            default: nil
            }
        }
    }

    struct Backtrace: Decodable, Identifiable, Sendable {
        let name: String
        let frames: [Frame]

        var id: String { name }
        var title: String { name == "exception" ? "Exception" : "Crashed thread" }

        /// Long runs of system frames hide the few that matter, so they fold into one row.
        func rows(open: Set<Int> = []) -> [Row] {
            var rows: [Row] = []
            var run: [Frame] = []
            func close() {
                if run.count > 2, !open.contains(run[0].index) {
                    rows.append(.fold(run))
                } else {
                    rows += run.map(Row.frame)
                }
                run = []
            }
            for (place, frame) in frames.enumerated() {
                // Keep the system function that this program called.
                let called = place + 1 < frames.count && !frames[place + 1].system
                if frame.system && !frame.lead && !frame.threw && place > 0 && !called {
                    run.append(frame)
                } else {
                    close()
                    rows.append(.frame(frame))
                }
            }
            close()
            // Endless recursion fills a backtrace. Keep both ends and every frame that is worth reading.
            let start = max(30, 1 + (rows.lastIndex { $0.frames.contains { $0.lead || $0.threw } } ?? 0))
            let end = rows.count - 10
            guard end - start > 10 else { return rows }
            let middle = rows[start..<end].flatMap(\.frames)
            if !open.contains(middle[0].index) { rows.replaceSubrange(start..<end, with: [.fold(middle)]) }
            return rows
        }
    }

    enum Row: Identifiable, Sendable {
        case frame(Frame)
        case fold([Frame])

        var id: Int {
            switch self {
            case .frame(let frame): frame.index
            case .fold(let frames): -1 - frames[0].index
            }
        }
        var frames: [Frame] {
            switch self {
            case .frame(let frame): [frame]
            case .fold(let frames): frames
            }
        }
    }

    struct Register: Decodable, Identifiable, Sendable {
        let name, value: String
        let note: String?
        var id: String { name }
    }

    struct Message: Decodable, Sendable { let image, text: String }

    struct Build: Decodable, Sendable {
        let name: String
        let arch, uuid: String?
    }

    let matched: Bool
    let ran: Build?
    let process, exception: String
    let release, system, signal, subtype, queue, stopped: String?
    let thread: Int
    let messages: [Message]
    let backtraces: [Backtrace]
    let registers: [Register]

    var frames: [Frame] { backtraces.flatMap(\.frames) }
    var lead: Frame? { frames.first(where: \.lead) }
    var threw: Frame? { frames.first(where: \.threw) }

    /// The frames that cite one address, such as "Exception frame 3".
    func uses(of address: String) -> [String] {
        backtraces.flatMap { trace in
            trace.frames.filter { $0.address == address }.map { "\(trace.title) frame \($0.index)" }
        }
    }
}

struct Detail: Decodable, Sendable {
    let id, version, base, preferred, origin, note: String
    let noteWarning: String?
    let uuid: String?
    let steps: [Step]
    let findings: [Finding]
    let limitations: [String]
    let crash: Crash?

    /// Findings with register values, one per path. They stay in saved order.
    var paths: [Finding] { findings.filter { $0.outputs?.isEmpty == false } }
    var registers: [String] { Set(paths.flatMap { Array(($0.outputs ?? [:]).keys) }).sorted() }

    func observations(_ level: Confidence) -> [Finding] {
        findings.filter { $0.outputs?.isEmpty != false && $0.status == level.rawValue }
    }

    var cited: Set<Int> { Set(findings.flatMap(\.refs)) }

    /// Paths have letters because evidence steps already have numbers.
    static func pathName(_ index: Int) -> String {
        index < 26 ? String(UnicodeScalar(UInt8(65 + index))) : "\(index + 1)"
    }

    /// The rows in Findings that a step supports.
    func pathIndexes(citing ref: Int) -> [Int] {
        paths.indices.filter { paths[$0].refs.contains(ref) }
    }

    func paths(citing ref: Int) -> String? {
        let names = pathIndexes(citing: ref).map(Self.pathName)
        guard !names.isEmpty else { return nil }
        return (names.count == 1 ? "Path " : "Paths ") + names.joined(separator: ", ")
    }

    /// The step that a condition refers to, when the report includes it.
    func step(for item: Guard) -> Step? { steps.first { $0.address == item.source } }

    /// The step that cites the instruction of a frame.
    func step(for frame: Crash.Frame) -> Step? {
        frame.address.flatMap { address in steps.first { $0.address == address } }
    }
}

struct Difference: Decodable, Sendable {
    let title: String
    let details: [String]
}

struct Comparison: Decodable, Sendable {
    let before, after: String
    var warning: String?
    let changed, relocated, sameSlice: Bool
    let added, removed: [Difference]
    let ambiguous, shared, architectures: [String]

    enum CodingKeys: String, CodingKey {
        case before, after, warning, changed, relocated, added, removed, ambiguous, shared, architectures
        case sameSlice = "same_slice"
    }

    var verdict: String {
        guard changed else { return "No differences in the reported observations" }
        let count = added.count + removed.count
        if count == 0 { return "Some observations could not be matched" }
        return "\(count) observation\(count == 1 ? "" : "s") differ\(count == 1 ? "s" : "")"
    }

    func relation(crash: Bool = false) -> String {
        if sameSlice {
            if crash { return "Two crash reports for the same slice." }
            return relocated ? "Two addresses in the same slice." : "The same address in the same slice."
        }
        let slices =
            Set(architectures).count > 1
            ? "Different slices, \(architectures.joined(separator: " and "))"
            : "Two builds of \(architectures.first ?? "one architecture")"
        if crash { return slices + "." }
        return slices + (relocated ? ", at different addresses." : ", at the same address.")
    }
}

struct Status: Decodable, Sendable {
    let status: String
    let message: String?
}

struct Request: Encodable, Sendable {
    let operation, workspace: String
    let report, other, binary, note, previous, text: String?
    let save, create: Bool
    let paths, binaries, searchIDs: [String]?

    init(
        _ operation: String, _ folder: URL, _ report: String? = nil, other: String? = nil,
        save: Bool = false, binary: URL? = nil, note: String? = nil, previous: String? = nil,
        paths: [URL]? = nil, binaries: [URL]? = nil, text: String? = nil, create: Bool = false,
        searchIDs: [String]? = nil
    ) {
        self.operation = operation
        self.workspace = folder.path
        self.report = report
        self.other = other
        self.save = save
        self.binary = binary?.path
        self.note = note
        self.previous = previous
        self.paths = paths?.map(\.path)
        self.binaries = binaries?.map(\.path)
        self.text = text
        self.create = create
        self.searchIDs = searchIDs
    }
}

/// What this copy of the app is and which source it was built from.
struct AppInfo: Sendable {
    struct Row: Identifiable, Sendable {
        let id, value: String
        var short: String?
        var note: String?
        var code = false
    }

    let name, version, copyright, minimum, identifier: String
    let commit, date: String?
    let modified: Bool

    init(_ info: [String: Any]) {
        func text(_ key: String) -> String? { info[key] as? String }
        name = text("CFBundleName") ?? "Hopper Investigations"
        version = text("CFBundleShortVersionString") ?? "Unknown"
        copyright = text("NSHumanReadableCopyright") ?? ""
        minimum = text("LSMinimumSystemVersion") ?? "14.0"
        identifier = text("CFBundleIdentifier") ?? "Unknown"
        commit = text("SourceCommit")
        date = text("SourceCommitDate")
        modified = info["SourceModified"] as? Bool ?? false
    }

    func details(
        python: String, path: String?, system: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion
    ) -> [Row] {
        let patch = system.patchVersion == 0 ? "" : ".\(system.patchVersion)"
        let note = [date, modified ? "with uncommitted changes" : nil].compactMap { $0 }.joined(separator: ", ")
        return [
            Row(
                id: "Commit", value: commit ?? "Not recorded", short: commit.map { String($0.prefix(12)) },
                note: note.isEmpty ? nil : note, code: commit != nil),
            Row(
                id: "macOS", value: "\(system.majorVersion).\(system.minorVersion)\(patch)",
                note: "Requires \(minimum) or later"),
            Row(id: "Architecture", value: "Apple Silicon (arm64)"),
            Row(id: "Python", value: python, note: path),
            Row(id: "Bundle ID", value: identifier, code: true),
        ]
    }

    /// Plain text for a bug report, with the full commit ID.
    func text(_ details: [Row]) -> String {
        let rows = details.map { row in "\(row.id): \(row.value)" + (row.note.map { " (\($0))" } ?? "") }
        return (["\(name) \(version)"] + rows + [copyright]).joined(separator: "\n")
    }
}

struct EngineError: LocalizedError, Decodable {
    let error: String
    var errorDescription: String? { error }
}

func shellQuote(_ text: String) -> String {
    "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

// Serialize reads and writes off the main actor. Only the toolkit bundled with
// this app can be executed. Workspace contents are data on stdin.
actor Engine {
    let sample, home: URL
    let python: String?

    init(resources: URL) {
        sample = resources.appendingPathComponent("StateUniversal")
        home = resources.appendingPathComponent("Engine")
        let bins = [
            "/opt/homebrew/bin", "/usr/local/bin",
            "/Library/Frameworks/Python.framework/Versions/Current/bin",
        ]
        let names = ["python3.11", "python3.12", "python3.13", "python3.14", "python3.10", "python3"]
        python = bins.flatMap { bin in names.map { bin + "/" + $0 } }
            .first(where: FileManager.default.isExecutableFile)
    }

    func run<T: Decodable & Sendable>(_ request: Request) throws -> T {
        try Task.checkCancellation()
        guard let python else {
            throw EngineError(
                error: "Install Python 3.10 or later using Homebrew or python.org, then reopen the app.")
        }
        let input = try JSONEncoder().encode(request)
        guard input.count <= 1 << 20 else {
            throw EngineError(
                error: request.text == nil
                    ? "Select fewer files at once."
                    : "The pasted report is too long. Save it as a file and choose that instead.")
        }
        let process = Process()
        let stdin = Pipe()
        let stdout = Pipe()
        process.executableURL = URL(fileURLWithPath: python)
        process.currentDirectoryURL = home
        process.arguments = ["-I", "-B", "-S", home.appendingPathComponent("investigations.py").path]
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = FileHandle.nullDevice
        try process.run()
        try stdin.fileHandleForWriting.write(contentsOf: input)
        try stdin.fileHandleForWriting.close()
        // Drain stdout before waiting. A long evidence trace may exceed pipe capacity.
        let data = try stdout.fileHandleForReading.readToEnd() ?? Data()
        process.waitUntilExit()
        let decoder = JSONDecoder()
        if let failure = try? decoder.decode(EngineError.self, from: data) { throw failure }
        guard process.terminationStatus == 0 else {
            throw EngineError(error: "The local helper failed. Check Python 3.10+ and the app installation.")
        }
        return try decoder.decode(T.self, from: data)
    }

    /// Ask outside the actor, so a long analysis does not hold up the answer.
    nonisolated static func version(of python: String?) async -> String? {
        guard let python else { return nil }
        return await Task.detached {
            let process = Process()
            let stdout = Pipe()
            process.executableURL = URL(fileURLWithPath: python)
            process.arguments = ["-I", "-S", "--version"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = stdout
            process.standardError = FileHandle.nullDevice
            guard (try? process.run()) != nil else { return nil }
            let data = (try? stdout.fileHandleForReading.readToEnd()) ?? nil
            process.waitUntilExit()
            guard process.terminationStatus == 0, let data else { return nil }
            let words = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isWhitespace)
            return words.last.map(String.init)
        }.value
    }

    nonisolated func setup(for folder: URL, reportID: String, claude: Bool) -> String {
        guard let python else { return "Python 3.10 or later is required." }
        let env = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Hopper Investigations/mcp-env")
        let sdk = shellQuote(home.appendingPathComponent("requirements-mcp.txt").path)
        let server = shellQuote(home.appendingPathComponent("hopper_mcp.py").path)
        let py = shellQuote(env.appendingPathComponent("bin/python").path)
        let add = claude ? "claude mcp add --transport stdio --scope local" : "codex mcp add"
        return """
            \(shellQuote(python)) -m venv \(shellQuote(env.path)) &&
            \(py) -m pip install -r \(sdk) &&
            \(add) hopper-rt -- \(py) -E -s -B \(server) serve \(shellQuote(folder.path)) --report \(shellQuote(reportID))
            """
    }
}
