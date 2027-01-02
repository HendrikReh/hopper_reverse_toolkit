import SwiftUI

// Run against a private copy of the bundled example, never an analyst's workspace.
@main
struct InvestigationChecks {
    @MainActor
    static func idle(_ model: Model) async {
        while model.busy { try? await Task.sleep(for: .milliseconds(10)) }
        precondition(model.failure == nil, model.failure ?? "Helper error")
    }

    /// Requests made while another report loads must land on the last one chosen.
    @MainActor
    static func checkNavigation(_ model: Model, _ rows: [Report]) async {
        model.tab = .evidence
        for row in rows { model.browse(row.id) }
        precondition(model.browsing == rows.last?.id)
        await idle(model)
        precondition(model.report?.id == rows.last?.id && model.browsing == nil)
        precondition(model.tab == .evidence)
        model.browse(rows[1].id)
        model.tab = .compare
        await idle(model)
        precondition(model.report?.id == rows[1].id && model.comparison?.after == rows[2].site)
        model.citedOnly = true
        precondition(model.steps.count == model.detail?.cited.count)
        model.showInEvidence(33)
        precondition(model.tab == .evidence && !model.citedOnly && model.step?.ref == 33)
        model.inspector = false
        model.inspect(2)
        precondition(model.inspector && model.tab == .evidence)

        // Cancel keeps the draft, Save writes it before leaving and Discard drops it.
        model.insertCitation()
        let draft = model.draft
        precondition(draft.contains("evidence #2") && draft.contains(rows[1].id))
        model.ask = { .cancel }
        model.browse(rows[0].id)
        precondition(model.report?.id == rows[1].id && model.draft == draft && model.browsing == nil)
        model.ask = { .save }
        model.browse(rows[0].id)
        await idle(model)
        precondition(model.report?.id == rows[0].id && !model.dirty)
        model.draft = "Discard me"
        model.ask = { .discard }
        model.browse(rows[1].id)
        await idle(model)
        precondition(model.report?.id == rows[1].id && model.draft == draft)
        model.browse(rows[0].id)
        await idle(model)
        precondition(model.draft.isEmpty)
    }

    static func checkAbout(_ engine: Engine) async {
        let commit = "0123456789abcdef0123456789abcdef01234567"
        let info: [String: Any] = [
            "CFBundleShortVersionString": "9.8.7", "NSHumanReadableCopyright": "Copyright © Example",
            "SourceCommit": commit, "SourceCommitDate": "2026-01-02", "SourceModified": true,
        ]
        let system = OperatingSystemVersion(majorVersion: 14, minorVersion: 6, patchVersion: 1)
        let app = AppInfo(info)
        let rows = app.details(python: "3.12.1", path: "/python3", system: system)
        precondition(rows[0].short == "0123456789ab" && rows[0].note == "2026-01-02, with uncommitted changes")
        let text = app.text(rows)
        for part in ["9.8.7", commit, "macOS: 14.6.1", "Python: 3.12.1 (/python3)", "Copyright © Example"] {
            precondition(text.contains(part), part)
        }
        let archive = AppInfo([:]).details(python: "", path: nil, system: system)
        precondition(archive[0].value == "Not recorded" && archive[0].note == nil)
        let python = await Engine.version(of: engine.python)
        precondition(python?.hasPrefix("3.") == true)
        let missing = await Engine.version(of: nil)
        precondition(missing == nil)
    }

    /// Every help icon needs a tooltip that stands alone and terms that fit in a popover.
    static func checkGuidance() {
        precondition(Set(HelpTopic.allCases.map(\.title)).count == HelpTopic.allCases.count)
        for topic in HelpTopic.allCases {
            precondition(topic.summary.hasSuffix(".") && topic.summary.count <= 100, topic.title)
            precondition((3...12).contains(topic.items.count), topic.title)
            precondition(Set(topic.items.map(\.term)).count == topic.items.count, topic.title)
            for item in topic.items {
                precondition(!item.term.isEmpty && (4...260).contains(item.text.count), item.term)
                precondition(!item.text.contains("…."), item.term)
            }
        }
        precondition(HelpTopic.confidence.items.map(\.term) == Confidence.allCases.map(\.title))
        for (index, tab) in Section.allCases.enumerated() { precondition(tab.tip.hasSuffix("(⌘\(index + 1))")) }
        precondition([0, 1, 25, 26].map(Detail.pathName) == ["A", "B", "Z", "27"])
    }

    static func checkFolding() {
        func frame(_ index: Int, system: Bool = true, threw: Bool = false, lead: Bool = false) -> Crash.Frame {
            Crash.Frame(
                index: index, image: system ? "AppKit" : "Shop", label: "f\(index)", file: nil, system: system,
                lead: lead, threw: threw, interrupted: false, address: nil, role: nil, reason: nil)
        }
        let frames =
            [frame(0), frame(1), frame(2, threw: true)] + (3...8).map { frame($0) }
            + [frame(9, system: false, lead: true), frame(10), frame(11)]
        let trace = Crash.Backtrace(name: "exception", frames: frames)
        // Two frames stay. The thrower, the frame that this program called and its own frames never fold.
        precondition(trace.rows().map(\.id) == [0, 1, 2, -4, 8, 9, 10, 11])
        precondition(trace.rows(open: [3]).map(\.id) == Array(0...11))
        precondition(trace.rows().filter { if case .fold(let run) = $0 { run.count == 5 } else { false } }.count == 1)
        let deep = Crash.Backtrace(name: "thread", frames: (0..<500).map { frame($0, system: false, lead: $0 == 0) })
        precondition(deep.rows().map(\.id) == Array(0..<30) + [-31] + Array(490..<500))
        precondition(deep.rows(open: [30]).count == 500)
        // The frame to look at first stays visible, however deep it is.
        let late = Crash.Backtrace(name: "thread", frames: (0..<500).map { frame($0, system: false, lead: $0 == 200) })
        precondition(late.rows()[200].id == 200 && late.rows().count == 212)
    }

    /// Import a crash the way the sheet does, first with choices that do not fit.
    @MainActor
    static func checkCrash(_ engine: Engine, _ model: Model, _ folder: URL, _ report: URL, _ program: URL) async throws {
        let root = folder.appendingPathComponent("Crash Review")
        let home = model.folder!
        model.explainCrash()
        let form = model.crash!
        precondition(!form.separate && !form.ready && form.sourceName == nil)
        form.paste("  ")
        precondition(form.problem?.contains("clipboard") == true && form.source == nil)
        form.paste("not a crash report")
        precondition(form.problem == nil && form.sourceName?.hasPrefix("Pasted text") == true)
        form.program = program
        form.separate = true
        model.importCrash(form, in: root)
        await idle(model)
        precondition(form.problem?.contains("crash report") == true && model.crash != nil && model.failure == nil)
        precondition(model.folder == home && !FileManager.default.fileExists(atPath: root.path))
        form.source = .file(report)
        form.separate = false
        model.importCrash(form, in: home)
        await idle(model)
        precondition(form.problem?.contains("new investigation") == true && model.crash != nil)
        form.separate = true
        precondition(form.problem == nil)
        model.importCrash(form, in: root)
        await idle(model)
        precondition(model.crash == nil && model.folder == root && model.reports.count == 1)
        let saved = model.report!
        let detail = model.detail!
        let crash = detail.crash!
        precondition(saved.isCrash && saved.headline.contains("EXC_BAD_ACCESS") && saved.location == saved.site)
        precondition(saved.prompt.contains("what macOS recorded"))
        precondition(crash.matched && crash.stopped == nil && crash.backtraces.map(\.title) == ["Crashed thread"])
        let lead = crash.lead!
        precondition(lead.label == "read_node + 0" && lead.meaning == "The instruction at the recorded PC")
        precondition(detail.step(for: lead)?.ref == 1 && detail.step(for: crash.frames[2]) == nil)
        precondition(crash.frames[2].reason?.contains("shared cache") == true)
        precondition(crash.uses(of: lead.address!) == ["Crashed thread frame 0"] && !lead.doubtful)
        // The report places main after its first instruction, which is never a call.
        precondition(crash.frames[1].doubtful && detail.step(for: crash.frames[1]) != nil)
        precondition(!detail.observations(.recorded).isEmpty && !detail.observations(.confirmed).isEmpty)
        // Pasted text gives the same report. Another build keeps the facts and drops every address.
        let text = try String(contentsOf: report, encoding: .utf8)
        let again: Snapshot = try await engine.run(Request("crash", root, binary: program, text: text))
        precondition(again.reports.map(\.id) == [saved.id])
        let uuid = crash.ran!.uuid!
        let other = text.replacingOccurrences(of: uuid, with: UUID().uuidString)
        let both: Snapshot = try await engine.run(Request("crash", root, binary: program, text: other))
        let stranger = both.reports.first { $0.id == both.selected }!
        precondition(both.reports.count == 2 && stranger.site.isEmpty && stranger.location == "No address")
        let unmatched: Detail = try await engine.run(Request("detail", root, stranger.id))
        precondition(unmatched.crash?.matched == false && unmatched.steps.isEmpty)
        precondition(unmatched.crash!.frames.allSatisfy { $0.address == nil && $0.reason != nil })
        let checked: Status = try await engine.run(Request("verify", root, saved.id, binary: program))
        precondition(checked.status == "verified" && checked.message?.contains("were not checked") == true)
        let long = String(repeating: "x", count: 1 << 20)
        do {
            let _: Snapshot = try await engine.run(Request("crash", root, binary: program, text: long))
            fatalError("Oversized text accepted")
        } catch let error as EngineError {
            precondition(error.localizedDescription.contains("Save it as a file"))
        }
    }

    /// The report must stay beside the sidebar and below the toolbar while the helper works.
    @MainActor
    static func checkLayout(_ model: Model) async {
        let window = RootView.makeWindow(model)
        func tabs(_ view: NSView) -> NSSegmentedControl? {
            view as? NSSegmentedControl ?? view.subviews.lazy.compactMap(tabs).first
        }
        func place(busy: Bool) async -> NSRect? {
            model.busy = busy
            try? await Task.sleep(for: .milliseconds(200))
            window.layoutIfNeeded()
            return window.contentView.flatMap(tabs).map { $0.convert($0.bounds, to: nil) }
        }
        let idle = await place(busy: false)
        let busy = await place(busy: true)
        model.busy = false
        precondition(idle.map { $0.minX > 230 } == true, "No report beside the sidebar: \(String(describing: idle))")
        precondition(busy == idle, "The report moved while busy: \(String(describing: busy))")
    }

    static func checkDeadlines() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let home = root.appendingPathComponent("Engine")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fixture = """
        import json, sys, time
        from pathlib import Path
        wire = json.load(sys.stdin)
        op = wire['request']['operation']
        result = {'status': 'ready'}
        if op == 'hello':
            result = {'versions':[1], 'requestBytes':1<<20, 'responseBytes':32<<20}
        elif op == 'hung':
            Path('started').touch()
            time.sleep(20)
        elif op == 'queued':
            Path('unexpected').touch()
        print(json.dumps({'version':1, 'id':wire['id'], 'result':result}))
        """
        try fixture.write(to: home.appendingPathComponent("investigations.py"), atomically: true, encoding: .utf8)
        let engine = Engine(resources: root)
        let _: Status = try await engine.run(Request("ready", root))
        let active = Task<Status, Error> { try await engine.run(Request("hung", root), timeout: 5) }
        for _ in 0..<150 {
            if FileManager.default.fileExists(atPath: home.appendingPathComponent("started").path) { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        precondition(FileManager.default.fileExists(atPath: home.appendingPathComponent("started").path))
        let queued = Task<Status, Error> { try await engine.run(Request("queued", root)) }
        try await Task.sleep(for: .milliseconds(70))
        queued.cancel()
        active.cancel()
        do { _ = try await queued.value; fatalError("Cancelled request started") } catch {}
        do { _ = try await active.value; fatalError("Cancelled request completed") } catch {}
        precondition(!FileManager.default.fileExists(atPath: home.appendingPathComponent("unexpected").path))
        let start = ProcessInfo.processInfo.systemUptime
        do {
            let _: Status = try await engine.run(Request("hung", root), timeout: 0.4)
            fatalError("Hung helper completed")
        } catch {}
        precondition(ProcessInfo.processInfo.systemUptime - start < 5)
        let after: Status = try await engine.run(Request("ready", root))
        precondition(after.status == "ready")
    }

    @MainActor
    static func main() async throws {
        try await checkDeadlines()
        checkGuidance()
        checkFolding()
        let engine = Engine(resources: URL(fileURLWithPath: CommandLine.arguments[1]))
        await checkAbout(engine)
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.copyItem(at: engine.sample, to: folder)
        defer { try? FileManager.default.removeItem(at: folder) }
        let snapshot: Snapshot = try await engine.run(Request("open", folder))
        let report = snapshot.reports.first { $0.id == snapshot.selected }!
        let page: ExportPreview = try await engine.run(Request("preview", folder))
        precondition(page.generation == snapshot.generation && page.html.contains(report.id))
        let _: Status = try await engine.run(Request("export", folder, previous: page.digest))
        let exported = try String(contentsOf: folder.appendingPathComponent("index.html"), encoding: .utf8)
        precondition(exported == page.html)
        precondition(snapshot.imageCount == 2 && snapshot.reports.count == 6)
        precondition(report.matches("ARM64e 14cc") && report.matches("x1 = 9"))
        precondition(!report.matches("arm64e no_such_site") && !report.matches("arm64"))
        let detail: Detail = try await engine.run(Request("detail", folder, report.id))
        precondition(detail.steps.count == 33 && detail.steps[1].address == "0x1000014d0")
        precondition(detail.findings.map { $0.outputs?["x1"] } == [3, 9])
        precondition(detail.findings.map { $0.outcome } == [false, true])
        precondition(detail.paths.count == 2 && detail.registers == ["x0", "x1"])
        precondition(detail.paths.map { $0.guards?.first?.value } == [0, 1])
        precondition(detail.paths[0].guards?.first?.text == "0x100000c10 bit 0 = 0")
        precondition(detail.paths[0].guards?.first?.label == "--rush")
        precondition(detail.paths(citing: 1) == "Paths A, B" && detail.paths(citing: 31) == "Path A")
        precondition(detail.paths(citing: 4) == nil && detail.cited == [1, 2, 3, 31, 33])
        precondition(detail.pathIndexes(citing: 33) == [1] && detail.pathIndexes(citing: 4).isEmpty)
        let condition = detail.paths[1].guards![0]
        precondition(detail.step(for: condition)?.instruction == "bl 0x100001050")
        precondition(condition.explanation == "On this path, bit 0 of the value produced at 0x100000c10 is 1.")
        precondition(report.result == report.preview)
        precondition(report.preview == "(x0, x1) = (2, 3) or (7, 9)")
        precondition(!report.matchesOnlyEvidence("14cc") && report.matchesOnlyEvidence("movk"))
        let slices = snapshot.slices(matching: "")
        precondition(slices.map(\.title) == ["arm64", "arm64e"])
        precondition(
            slices[1].reports.map(\.site) == [
                "0x100000f28", "0x100000f30", "0x100000f38", "0x1000014c0", "0x1000014cc",
            ])
        precondition(snapshot.slices(matching: "no_such_site").isEmpty)
        let setup = engine.setup(for: folder, reportID: report.id, claude: false)
        precondition(setup.contains("--report") && setup.contains(report.id) && !setup.contains("--saved-only"))
        let cite = report.citation(detail.steps[1])
        precondition(cite.contains(detail.steps[1].evidence_id!))
        precondition(cite.contains(report.id) && cite.contains("#2") && cite.contains("0x1000014d0"))
        precondition(report.prompt.contains(report.id) && report.prompt.contains("hrt_get_context"))
        precondition(shellQuote("a b'c") == "'a b'\\''c'")
        let options = snapshot.comparisons(for: report)
        precondition(options.count == 1 && options[0].arch == "arm64")
        let delta: Comparison = try await engine.run(
            Request("compare", folder, report.id, other: options[0].id))
        precondition(delta.relocated && !delta.changed && !delta.sameSlice)
        precondition(delta.verdict.hasPrefix("No differences"))
        let stores = slices[1].reports.filter { $0.kind == "memory" }
        precondition(stores[0].headline != stores[1].headline)
        let fields: Comparison = try await engine.run(
            Request("compare", folder, stores[0].id, other: stores[1].id))
        precondition(fields.sameSlice && fields.verdict == "6 observations differ")
        precondition(fields.removed.map(\.title).contains("x0 = 2") && !fields.shared.isEmpty)
        let saved: Status = try await engine.run(Request("note", folder, report.id, note: "Δ", previous: ""))
        precondition(saved.status == "saved")
        let next: Detail = try await engine.run(Request("detail", folder, report.id))
        precondition(next.note == "Δ")
        do {
            let _: Status = try await engine.run(Request("select", folder, "../outside"))
            fatalError("Invalid report accepted")
        } catch let error as EngineError {
            precondition(error.localizedDescription.contains("SHA-256"))
        }
        // Exercise the state transitions behind the real window without a UI test host.
        let suite = "HopperChecks." + UUID().uuidString
        let preferences = UserDefaults(suiteName: suite)!
        defer { preferences.removePersistentDomain(forName: suite) }
        let model = Model(engine: engine, preferences: preferences)
        precondition(model.theme == .system && model.theme.appearance == nil)
        for theme in [Theme.dark, .light, .system] {
            model.theme = theme
            precondition(Model(engine: engine, preferences: preferences).theme == theme)
        }
        precondition(Theme.dark.appearance == .darkAqua && Theme.light.appearance == .aqua)
        precondition(Theme.system.toggled(systemDark: false) == .dark)
        precondition(Theme.system.toggled(systemDark: true) == .light)
        precondition(Theme.light.toggled(systemDark: true) == .dark)
        precondition(Theme.dark.toggled(systemDark: false) == .light)
        preferences.set("invalid", forKey: "theme")
        precondition(Model(engine: engine, preferences: preferences).theme == .system)
        let noteURL = folder.appendingPathComponent("notes").appendingPathComponent(report.id + ".md")
        for raw in [Data(repeating: 65, count: 65537), Data([255])] {
            try raw.write(to: noteURL)
            let resumed = Model(engine: engine, preferences: preferences)
            resumed.receive(folder.appendingPathComponent("manifest.json"))
            await idle(resumed)
            precondition(resumed.report?.id == report.id && !resumed.canEditNote)
            precondition(resumed.detail?.noteWarning != nil)
            resumed.insertCitation()
            precondition(resumed.draft.isEmpty)
            resumed.browse(options[0].id)
            await idle(resumed)
            precondition(resumed.canEditNote)
            let preserved = try Data(contentsOf: noteURL)
            precondition(preserved == raw)
        }
        try Data("Δ".utf8).write(to: noteURL)
        model.receive(folder.appendingPathComponent("manifest.json"))
        await idle(model)
        precondition(model.report?.id == report.id && model.draft == "Δ")
        model.browse(options[0].id)
        await idle(model)
        precondition(model.report?.arch == "arm64" && model.snapshot?.selected == report.id)
        model.draft = "Do not replace an unsaved draft"
        let _: Status = try await engine.run(Request("select", folder, report.id))
        model.tick()
        precondition(model.pending != nil && model.report?.arch == "arm64" && model.dirty)
        model.saveNote()
        await idle(model)
        model.tick()
        await idle(model)
        precondition(model.report?.id == report.id && model.draft == "Δ" && model.pending == nil)
        let beforeSave = model.snapshot?.generation
        model.compare(save: true)
        await idle(model)
        precondition(model.comparison?.changed == false)
        // Saving publishes a new manifest. Consume its refresh before the
        // layout fixture starts its timer and simulates a busy model.
        model.tick()
        await idle(model)
        precondition(model.snapshot?.generation != beforeSave)
        precondition(model.report?.id == report.id && model.pending == nil)
        let other: Detail = try await engine.run(Request("detail", folder, options[0].id))
        precondition(other.note == "Do not replace an unsaved draft")
        await checkNavigation(model, slices[1].reports)
        await checkLayout(model)
        precondition(model.canShare, "Sharing unavailable after refresh and navigation")
        model.share()
        await idle(model)
        precondition(model.handoff)
        let object = URL(fileURLWithPath: CommandLine.arguments[2])
        let objectFolder = folder.appendingPathComponent("Object Review")
        let objects: Snapshot = try await engine.run(Request("create", objectFolder, binaries: [object]))
        let imported = objects.reports[0]
        precondition(imported.isObject && imported.matches("_add") && imported.prompt.contains("file offsets"))
        let inventory: Detail = try await engine.run(Request("detail", objectFolder, imported.id))
        precondition(inventory.steps[0].instruction.contains("BRANCH26 (undefined)"))
        precondition(imported.citation(inventory.steps[0]).contains("slice file offset"))
        let result: Status = try await engine.run(Request("verify", objectFolder, imported.id, binary: object))
        precondition(result.status == "verified")
        let search = Model(engine: engine, preferences: preferences)
        search.receive(objectFolder.appendingPathComponent("manifest.json"))
        await idle(search)
        let late = inventory.steps.first { $0.instruction.contains("_example_symbol_1499") }!
        precondition(imported.searchTruncated == true && !imported.matches("_example_symbol_1499"))
        let complete = try await objects.searchEvidence("_EXAMPLE_symbol_1499 arm64")
        precondition(complete.hits == [imported.id] && complete.missing.isEmpty)
        let otherSlice = try await objects.searchEvidence("_example_symbol_1499 arm64e")
        precondition(otherSlice.hits.isEmpty && otherSlice.missing.isEmpty)
        let unicode = "_example_ſymbol_1499"
        for term in [unicode, "\(unicode)\u{a0}ARM64", "\(unicode)\u{1c}arm64",
                     "\(unicode) arm64e", "\(unicode) ß", "é_no_such_symbol"] {
            let plan = try await objects.searchEvidence(term)
            let expected: [String] = try await engine.run(
                Request("search", objectFolder, text: term, searchIDs: [imported.id],
                        generation: objects.generation))
            precondition(plan.missing.isEmpty && plan.hits == Set(expected))
        }
        let folded = try await objects.searchEvidence(unicode)
        precondition(folded.hits == [imported.id] && folded.missing.isEmpty)
        let legacy = Snapshot(reports: [imported], imageCount: 1, searchFolds: nil)
        let fallback = try await legacy.searchEvidence(unicode)
        let ascii = try await legacy.searchEvidence("_example_symbol_1499\tARM64")
        precondition(fallback.missing == [imported.id] && ascii.hits == [imported.id])
        let limit = String(repeating: "ſ", count: 256)
        let within = try await objects.searchEvidence(limit)
        let over = try await objects.searchEvidence(limit + "ſ")
        precondition(within.missing.isEmpty && over.missing == [imported.id])
        search.query = "unknown_stale_query"
        search.query = "_example_symbol_1499"
        while search.searchingEvidence { try await Task.sleep(for: .milliseconds(10)) }
        precondition(search.searchHits == [imported.id] && search.searchWarning == nil)
        for term in ["_example_symbol_1499", unicode, late.address] {
            search.query = term
            search.filter = term
            while search.searchingEvidence { try await Task.sleep(for: .milliseconds(10)) }
            let slices = objects.slices(matching: term, additional: search.searchHits)
            precondition(slices.first?.reports.first?.id == imported.id)
            precondition(search.steps.contains { $0.ref == late.ref })
        }
        search.query = ""
        precondition(search.searchHits.isEmpty)
        model.handoff = false
        try await checkCrash(
            engine, model, folder, URL(fileURLWithPath: CommandLine.arguments[3]),
            URL(fileURLWithPath: CommandLine.arguments[4]))
        print(
            "Native checks passed for \(report.site), \(detail.steps.count) steps, two slices, a private note and a crash."
        )
    }
}
