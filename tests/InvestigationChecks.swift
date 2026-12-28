import Foundation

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

    @MainActor
    static func main() async throws {
        checkGuidance()
        let engine = Engine(resources: URL(fileURLWithPath: CommandLine.arguments[1]))
        await checkAbout(engine)
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.copyItem(at: engine.sample, to: folder)
        defer { try? FileManager.default.removeItem(at: folder) }
        let snapshot: Snapshot = try await engine.run(Request("open", folder))
        let report = snapshot.reports.first { $0.id == snapshot.selected }!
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
        let cite = report.citation(detail.steps[1])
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
        model.compare(save: true)
        await idle(model)
        precondition(model.comparison?.changed == false)
        let other: Detail = try await engine.run(Request("detail", folder, options[0].id))
        precondition(other.note == "Do not replace an unsaved draft")
        await checkNavigation(model, slices[1].reports)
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
        print(
            "Native checks passed for \(report.site), \(detail.steps.count) steps, two slices and a private note."
        )
    }
}
