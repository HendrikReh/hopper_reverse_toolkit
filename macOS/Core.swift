import Foundation

struct Snapshot: Decodable, Sendable {
    var selected: String?
    var reports: [Report]
    let imageCount: Int

    func comparisons(for report: Report) -> [Report] {
        let peers = reports.filter { $0.id != report.id && $0.kind == report.kind }
        return peers.filter { $0.arch != report.arch } + peers.filter { $0.arch == report.arch }
    }

    /// Group by slice in address order, so rows keep their place when the shared selection changes.
    func slices(matching query: String) -> [Slice] {
        let archs = Dictionary(grouping: reports, by: \.arch).mapValues { Set($0.map(\.image)).count }
        return Dictionary(grouping: reports.filter { $0.matches(query) }, by: \.image)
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
    var location: String { isObject ? "File +\(site)" : site }
    var offset: UInt64 { UInt64(site.dropFirst(2), radix: 16) ?? 0 }
    var label: String { "\(kind.capitalized) · \(location) · \(arch)" }
    /// The possible values, unless the headline already says the same.
    var result: String? { preview.isEmpty || preview == headline ? nil : preview }

    func citation(_ step: Step) -> String {
        let address = isObject ? "slice file offset \(step.address)" : step.address
        return
            "Hopper report \(id) · \(arch) \(location) · evidence #\(step.ref) · \(address) \(step.instruction) [\(step.bytes)]"
    }

    var prompt: String {
        let instruction =
            isObject
            ? "Cite slice file offsets. Treat unresolved relocations as unlinked references."
            : "Preserve joint outcomes."
        return """
            Use hrt_get_context to resume this investigation. Check for report \(id) \
            (\(arch), \(location)). Use hrt_inspect with that report_id and detail "evidence". \
            If it is missing, stop and check the workspace. Explain the findings and limitations. \
            \(instruction) Cite each claim with the report ID, evidence step and address. \
            Use hrt_get_evidence and hrt_search for supporting instructions and related reports. \
            Distinguish saved candidates from verified behavior.
            """
    }
}

struct Step: Decodable, Identifiable, Sendable {
    let ref: Int
    let address, bytes, instruction: String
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
    case confirmed, candidate, inferred, unknown

    var title: String {
        switch self {
        case .confirmed: "Confirmed"
        case .candidate: "Candidates"
        case .inferred: "Inferred"
        case .unknown: "Unresolved"
        }
    }

    var meaning: String {
        switch self {
        case .confirmed: "Read directly from the saved bytes or records."
        case .candidate: "Possible from static evidence. Not observed at runtime."
        case .inferred: "Follows from the surrounding instructions."
        case .unknown: "The analysis could not establish a value or target."
        }
    }
}

struct Detail: Decodable, Sendable {
    let id, version, base, preferred, origin, note: String
    let uuid: String?
    let steps: [Step]
    let findings: [Finding]
    let limitations: [String]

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
}

struct Difference: Decodable, Sendable {
    let title: String
    let details: [String]
}

struct Comparison: Decodable, Sendable {
    let before, after: String
    let changed, relocated, sameSlice: Bool
    let added, removed: [Difference]
    let ambiguous, shared, architectures: [String]

    enum CodingKeys: String, CodingKey {
        case before, after, changed, relocated, added, removed, ambiguous, shared, architectures
        case sameSlice = "same_slice"
    }

    var verdict: String {
        guard changed else { return "No differences in the reported observations" }
        let count = added.count + removed.count
        if count == 0 { return "Some observations could not be matched" }
        return "\(count) observation\(count == 1 ? "" : "s") differ\(count == 1 ? "s" : "")"
    }

    var relation: String {
        if sameSlice {
            return relocated ? "Two addresses in the same slice." : "The same address in the same slice."
        }
        let slices =
            Set(architectures).count > 1
            ? "Different slices, \(architectures.joined(separator: " and "))"
            : "Two builds of \(architectures.first ?? "one architecture")"
        return slices + (relocated ? ", at different addresses." : ", at the same address.")
    }
}

struct Status: Decodable, Sendable {
    let status: String
    let message: String?
}

struct Request: Encodable, Sendable {
    let operation, workspace: String
    let report, other, binary, note, previous: String?
    let save: Bool
    let paths, binaries: [String]?

    init(
        _ operation: String, _ folder: URL, _ report: String? = nil, other: String? = nil,
        save: Bool = false, binary: URL? = nil, note: String? = nil, previous: String? = nil,
        paths: [URL]? = nil, binaries: [URL]? = nil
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
        guard let python else {
            throw EngineError(
                error: "Install Python 3.10 or later using Homebrew or python.org, then reopen the app.")
        }
        let input = try JSONEncoder().encode(request)
        guard input.count <= 1 << 20 else { throw EngineError(error: "Select fewer files at once.") }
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

    nonisolated func setup(for folder: URL, claude: Bool) -> String {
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
            \(add) hopper-rt -- \(py) -E -s -B \(server) serve \(shellQuote(folder.path)) --saved-only
            """
    }
}
