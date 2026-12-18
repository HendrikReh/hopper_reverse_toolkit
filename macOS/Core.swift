import Foundation

struct Snapshot: Decodable, Sendable {
    var selected: String?
    var reports: [Report]
    let imageCount: Int

    func comparisons(for report: Report) -> [Report] {
        let peers = reports.filter { $0.id != report.id && $0.kind == report.kind }
        return peers.filter { $0.arch != report.arch } + peers.filter { $0.arch == report.arch }
    }
}

struct Report: Decodable, Identifiable, Sendable {
    let id, title, site, kind, arch, image, keywords: String
    let count: Int
    var hasNote: Bool

    func matches(_ text: String) -> Bool {
        let fields = [id, title, site, kind, arch, image, keywords]
        return text.split(whereSeparator: \.isWhitespace).allSatisfy { term in
            if ["arm64", "arm64e"].contains(term.lowercased()) { return arch == term.lowercased() }
            return fields.contains { $0.localizedCaseInsensitiveContains(String(term)) }
        }
    }

    var isObject: Bool { kind == "object" }
    var location: String { isObject ? "File +\(site)" : site }
    var label: String { "\(kind.capitalized) · \(location) · \(arch)" }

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

struct Finding: Decodable, Sendable {
    let text, status: String
    let refs: [Int]
    let outputs: [String: Decimal]?
    let outcome: Bool?
}

struct Detail: Decodable, Sendable {
    let id, version, base, preferred, origin, note: String
    let uuid: String?
    let steps: [Step]
    let findings: [Finding]
    let limitations: [String]
}

struct Comparison: Decodable, Sendable {
    let before, after: String
    let changed, relocated: Bool
    let added, removed, ambiguous: [String]
    let architectures: [String]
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
