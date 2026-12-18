import Foundation

// Run against a private copy of the bundled example, never an analyst's workspace.
@main
struct InvestigationChecks {
    @MainActor
    static func idle(_ model: Model) async {
        while model.busy { try? await Task.sleep(for: .milliseconds(10)) }
        precondition(model.failure == nil, model.failure ?? "Helper error")
    }

    @MainActor
    static func main() async throws {
        let engine = Engine(resources: URL(fileURLWithPath: CommandLine.arguments[1]))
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
        let cite = report.citation(detail.steps[1])
        precondition(cite.contains(report.id) && cite.contains("#2") && cite.contains("0x1000014d0"))
        precondition(report.prompt.contains(report.id) && report.prompt.contains("hrt_get_context"))
        precondition(shellQuote("a b'c") == "'a b'\\''c'")
        let options = snapshot.comparisons(for: report)
        precondition(options.count == 1 && options[0].arch == "arm64")
        let delta: Comparison = try await engine.run(
            Request("compare", folder, report.id, other: options[0].id))
        precondition(delta.relocated && !delta.changed)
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
