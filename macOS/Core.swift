import Foundation

struct Snapshot: Decodable, Sendable {
    var selected: String?
    var reports: [Report]
    let imageCount: Int
    var warning: String?
    var generation: String?
    var disclosure: String?
    let searchFolds: [Int: String]?

    // Python indexes casefolded text without normalization. Apply the same
    // scalar expansions and whitespace rules once per query, even on Macs
    // whose system Unicode tables differ from the selected interpreter.
    private func searchTerms(_ query: String) -> [Data]? {
        guard query.unicodeScalars.count <= 256 else { return nil }
        // Old snapshots and full supplements can lack the fold table.
        guard let searchFolds else {
            guard query.utf8.allSatisfy({ $0 < 128 }) else { return nil }
            return Data(query.lowercased().utf8).split { byte in
                (9...13).contains(byte) || (28...32).contains(byte)
            }
        }
        var folded = Data()
        for scalar in query.unicodeScalars {
            folded.append(contentsOf: (searchFolds[Int(scalar.value)] ?? String(scalar)).utf8)
        }
        return folded.split(separator: 0x20)
    }

    /// Search only the extra evidence from this local generation, off the UI actor.
    func searchEvidence(_ query: String) async throws -> (hits: Set<String>, missing: [String]) {
        var hits = Set<String>()
        var missing: [String] = []
        let terms = searchTerms(query)
        let arm64 = Data("arm64".utf8), arm64e = Data("arm64e".utf8)
        for row in reports where row.searchTruncated == true {
            try Task.checkCancellation()
            if let terms, let text = row.completeSearch {
                // Literal UTF-8 search preserves the helper's substring semantics
                // without a localized Unicode comparison over each long inventory.
                let bytes = Data(text.utf8)
                if terms.allSatisfy({ needle in
                    if needle == arm64 || needle == arm64e {
                        return needle.elementsEqual(row.arch.utf8)
                    }
                    return bytes.range(of: needle) != nil
                }) { hits.insert(row.id) }
            } else if !row.matches(query) {
                missing.append(row.id)
            }
        }
        return (hits, missing)
    }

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
    let completeSearch: String?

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

struct UnknownFinding: Decodable, Sendable {
    let reason, next_evidence: String
    let last_fact: String?
}

struct ExportPreview: Decodable, Identifiable, Sendable {
    let html, digest, generation: String
    var id: String { digest }
}

struct Finding: Decodable, Sendable {
    let origin: String?
    let assumptions: [String]?
    let unknown: UnknownFinding?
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
    let coverage: String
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
    struct Comparability: Decodable, Sendable {
        let differences, unknown: [String]
        let attribution: String
    }
    let comparability: Comparability
    let before, after: String
    var warning: String?
    let changed, relocated, sameSlice: Bool
    let added, removed: [Difference]
    let ambiguous, shared, architectures: [String]

    enum CodingKeys: String, CodingKey {
        case before, after, warning, comparability, changed, relocated, added, removed, ambiguous, shared, architectures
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
    let generation: String?

    init(
        _ operation: String, _ folder: URL, _ report: String? = nil, other: String? = nil,
        save: Bool = false, binary: URL? = nil, note: String? = nil, previous: String? = nil,
        paths: [URL]? = nil, binaries: [URL]? = nil, text: String? = nil, create: Bool = false,
        searchIDs: [String]? = nil, generation: String? = nil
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
        self.generation = generation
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

private struct Envelope: Encodable {
    let version = 1
    let id: String
    let deadline_ms: Int64
    let request: Request
}

private struct Response<T: Decodable>: Decodable {
    let version: Int
    let id: String
    let result: T?
    let error: String?
}

private struct Capabilities: Decodable {
    let versions: [Int]
    let requestBytes, responseBytes: Int
}

/// Cancellation and the deadline watchdog can interrupt a blocked pipe read.
private final class Helper: @unchecked Sendable {
    private let process = Process()
    private let lock = NSLock()
    private var stopped = false

    func stop() {
        lock.lock()
        defer { lock.unlock() }
        stopped = true
        if process.isRunning {
            process.terminate()
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(250)) { [self] in
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            }
        }
    }

    private func launch() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !stopped else { throw CancellationError() }
        try process.run()
    }

    func exchange(python: String, home: URL, input: Data, timeout: TimeInterval) throws -> Data {
        let stdin = Pipe()
        let stdout = Pipe()
        process.executableURL = URL(fileURLWithPath: python)
        process.currentDirectoryURL = home
        var arguments = ["-I", "-B", "-S", home.appendingPathComponent("investigations.py").path]
        if UserDefaults.standard.bool(forKey: "localDiagnostics") {
            let directory = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support/Hopper Investigations/Diagnostics")
            arguments += ["--diagnostics", directory.path]
        }
        process.arguments = arguments
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = FileHandle.nullDevice
        let watchdog = DispatchWorkItem { [weak self] in self?.stop() }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: watchdog)
        defer { watchdog.cancel() }
        try launch()
        defer {
            if process.isRunning { stop() }
            process.waitUntilExit()
        }
        try stdin.fileHandleForWriting.write(contentsOf: input)
        try stdin.fileHandleForWriting.close()
        var data = Data()
        while let block = try stdout.fileHandleForReading.read(upToCount: 65536), !block.isEmpty {
            guard data.count + block.count <= (32 << 20) + 1 else {
                throw EngineError(error: "The local helper exceeded the response limit.")
            }
            data.append(block)
        }
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw EngineError(error: "The helper stopped. Reopen the investigation before retrying a save.")
        }
        return data
    }
}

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

    private var active = false
    private var waiting = 0
    private var negotiated = false

    func run<T: Decodable & Sendable>(_ request: Request, timeout: TimeInterval = 45) async throws -> T {
        try Task.checkCancellation()
        guard let python else {
            throw EngineError(error: "Install Python 3.10 or later using Homebrew or python.org, then reopen the app.")
        }
        guard waiting < 8, timeout > 0, timeout <= 120 else {
            throw EngineError(error: "The helper queue is full or the deadline is invalid.")
        }
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        waiting += 1
        defer { waiting -= 1 }
        while active {
            guard ProcessInfo.processInfo.systemUptime < deadline else {
                throw EngineError(error: "The request expired while waiting. Retry when the helper is free.")
            }
            try await Task.sleep(for: .milliseconds(20))
        }
        try Task.checkCancellation()
        active = true
        defer { active = false }
        if !negotiated {
            let hello: Capabilities = try await send(Request("hello", home), python, deadline)
            guard hello.versions.contains(1), hello.requestBytes == 1 << 20, hello.responseBytes == 32 << 20 else {
                throw EngineError(error: "Install a matching version of the app and helper.")
            }
            negotiated = true
        }
        return try await send(request, python, deadline)
    }

    private func send<T: Decodable & Sendable>(_ request: Request, _ python: String, _ deadline: TimeInterval) async throws -> T {
        try Task.checkCancellation()
        let id = UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: "")
        let remaining = deadline - ProcessInfo.processInfo.systemUptime
        guard remaining > 0 else { throw EngineError(error: "The request expired. Reopen before retrying.") }
        let end = Int64((Date().timeIntervalSince1970 + remaining) * 1000)
        let input = try JSONEncoder().encode(Envelope(id: id, deadline_ms: end, request: request))
        guard input.count <= 1 << 20 else {
            throw EngineError(error: request.text == nil
                ? "Select fewer files at once."
                : "The pasted report is too long. Save it as a file and choose that instead.")
        }
        let helper = Helper()
        let directory = home
        let data: Data
        do {
            data = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    DispatchQueue.global(qos: .userInitiated).async {
                        continuation.resume(with: Result {
                            try helper.exchange(python: python, home: directory, input: input, timeout: remaining)
                        })
                    }
                }
            } onCancel: { helper.stop() }
        } catch {
            if ["import", "create", "select", "crash"].contains(request.operation) || request.save {
                if let receipt: Status = try? await outcome(for: request, id: id, python: python),
                   receipt.status == "committed" {
                    throw EngineError(error: "Saved. Reopen the investigation to refresh the view.")
                }
            }
            throw EngineError(error: "The helper stopped. Check the investigation and preserve any draft before retrying.")
        }
        guard let reply = try? JSONDecoder().decode(Response<T>.self, from: data),
              reply.id == id, reply.version == 1 else {
            throw EngineError(error: "Unexpected helper response. Reopen the investigation before retrying.")
        }
        if let message = reply.error { throw EngineError(error: message) }
        guard let result = reply.result else { throw EngineError(error: "The helper returned no result.") }
        return result
    }

    private func outcome(for request: Request, id: String, python: String) async throws -> Status {
        let check = Request("outcome", URL(fileURLWithPath: request.workspace), previous: id)
        return try await Task.detached {
            try await self.send(check, python, ProcessInfo.processInfo.systemUptime + 3)
        }.value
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
            \(add) hopper-rt -- \(py) -E -s -B \(server) serve \(shellQuote(folder.path)) --profile selection --report \(shellQuote(reportID))
            """
    }
}
