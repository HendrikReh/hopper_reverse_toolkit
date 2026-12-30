import SwiftUI

extension Report {
    var unit: String { isObject ? "records" : "steps" }
}

struct Review: View {
    @EnvironmentObject var model: Model
    let report: Report
    let detail: Detail

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let pending = model.pending, model.dirty { PendingBanner(folder: pending) }
            header.padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 14)
                .background(LinearGradient(colors: [.lime.opacity(0.16), .clear], startPoint: .top, endPoint: .bottom))
                .background(Color.card)
            Divider()
            switch model.tab {
            case .findings: Findings(report: report, detail: detail).id(report.id)
            case .evidence: Evidence(report: report, detail: detail).id(report.id)
            case .compare: CompareView(report: report)
            case .notes: Notes()
            }
        }.frame(minWidth: 460, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(Color.page)
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 12) {
                KindTile(report: report, size: 44).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(report.kind.capitalized).fontWeight(.semibold).help(report.purpose)
                        Text("\(report.location) · \(report.arch)").monospaced().foregroundStyle(.secondary)
                            .textSelection(.enabled).layoutPriority(1)
                        if report.id == model.snapshot?.selected { SharedBadge() }
                        Spacer(minLength: 8)
                        VerificationButton()
                    }.lineLimit(1)
                    Text(report.headline).font(.system(size: 21, weight: .semibold, design: .monospaced))
                        .lineLimit(2).textSelection(.enabled).help(report.headline)
                }
            }
            Tabs(selection: $model.tab, titles: Section.allCases.map(title)).fixedSize()
        }
    }

    private func title(_ tab: Section) -> String {
        switch tab {
        case .evidence: "Evidence (\(detail.steps.count))"
        case .notes: model.dirty ? "Notes (unsaved)" : tab.rawValue
        default: tab.rawValue
        }
    }
}

/// The native control, because SwiftUI's segmented picker has no tooltip for each segment.
private struct Tabs: NSViewRepresentable {
    @Binding var selection: Section
    let titles: [String]

    @MainActor
    final class Coordinator: NSObject {
        var tabs: Tabs
        init(_ tabs: Tabs) { self.tabs = tabs }
        @objc func choose(_ sender: NSSegmentedControl) { tabs.selection = Section.allCases[sender.selectedSegment] }
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSSegmentedControl {
        let view = NSSegmentedControl(
            labels: titles, trackingMode: .selectOne, target: context.coordinator,
            action: #selector(Coordinator.choose))
        view.setAccessibilityLabel("Report view")
        for (index, tab) in Section.allCases.enumerated() {
            view.setImage(NSImage(systemSymbolName: tab.icon, accessibilityDescription: nil), forSegment: index)
            view.setToolTip(tab.tip, forSegment: index)
        }
        return view
    }

    func updateNSView(_ view: NSSegmentedControl, context: Context) {
        context.coordinator.tabs = self
        for (index, title) in titles.enumerated() where view.label(forSegment: index) != title {
            view.setLabel(title, forSegment: index)
            view.invalidateIntrinsicContentSize()
        }
        view.selectedSegment = Section.allCases.firstIndex(of: selection) ?? 0
    }
}

extension Status {
    var title: String {
        switch status {
        case "verified": "Verified"
        case "changed": "Findings changed"
        case "different build": "Different build"
        default: "Can’t confirm"
        }
    }
    var icon: String { status == "verified" ? "checkmark.seal.fill" : "exclamationmark.triangle.fill" }
    var color: Color { status == "verified" ? .green : .orange }
}

/// Whether the saved evidence was checked matters for every finding, so it stays in the header.
private struct VerificationButton: View {
    @EnvironmentObject var model: Model

    var body: some View {
        if model.detail?.crash?.matched == false {
            // Verifying needs bytes, and a different build has none to offer.
            Button(action: model.explainCrash) {
                ViewThatFits(in: .horizontal) {
                    Label("Different build", systemImage: "exclamationmark.triangle.fill")
                    Image(systemName: "exclamationmark.triangle.fill")
                }.foregroundStyle(.orange)
            }.controlSize(.small).accessibilityLabel("Different build, explain with another program")
                .help("There is nothing to verify.\nClick to explain the crash with the build that crashed.")
        } else {
            verify
        }
    }

    private var verify: some View {
        Button(action: model.verify) {
            // A narrow window drops the call to action first, then the words. The inspector repeats both.
            if let check = model.verification {
                ViewThatFits(in: .horizontal) {
                    Label(check.title, systemImage: check.icon)
                    Image(systemName: check.icon)
                }.foregroundStyle(check.color)
            } else {
                ViewThatFits(in: .horizontal) {
                    Label("Not verified · Verify…", systemImage: "seal")
                    Label("Not verified", systemImage: "seal")
                    Image(systemName: "seal")
                }.foregroundStyle(.secondary)
            }
        }
        .controlSize(.small).accessibilityLabel((model.verification?.title ?? "Not verified") + ", verify against a binary")
        .help(
            (model.verification?.message ?? "These findings come from the saved report.")
                + "\nClick to check them against the original binary (⇧⌘B).")
    }
}

extension Confidence {
    /// Crash findings also draw on what macOS recorded, not only on the code.
    func meaning(in report: Report) -> String {
        guard report.isCrash else { return meaning }
        return switch self {
        case .recorded: meaning
        case .confirmed: "The instruction and its bytes are in this binary."
        case .candidate: "One possible reading of the crash."
        case .inferred: "Follows from recorded facts, confirmed instructions or both."
        case .unknown: "The crash report does not say."
        }
    }

    var icon: String {
        switch self {
        case .recorded: "doc.plaintext"
        case .confirmed: "checkmark.circle.fill"
        case .candidate: "circle.dotted"
        case .inferred: "arrow.triangle.turn.up.right.circle"
        case .unknown: "circle.slash"
        }
    }
    var color: Color { self == .confirmed ? .green : .secondary }
}

private struct Findings: View {
    @EnvironmentObject var model: Model
    @Environment(\.accessibilityReduceMotion) var still
    let report: Report
    let detail: Detail

    // An object's findings are its first records, which are listed below.
    private var levels: [Confidence] {
        report.isObject ? [] : Confidence.allCases.filter { !detail.observations($0).isEmpty }
    }

    var body: some View {
        ScrollViewReader { reader in
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    Text("Coverage · " + detail.coverage + "    Binary verification · " + (model.verification?.status ?? "unchecked"))
                        .font(.callout).foregroundStyle(.secondary)
                    overview { part in
                        withAnimation(still ? nil : .default) { reader.scrollTo(part, anchor: .top) }
                    }
                    if let crash = detail.crash {
                        CrashSummary(crash: crash, detail: detail)
                        Backtraces(crash: crash, detail: detail).id(report.id)
                    }
                    if !detail.paths.isEmpty {
                        Paths(report: report, detail: detail).id("paths")
                    }
                    ForEach(levels, id: \.self) { level in observations(level).id(level.rawValue) }
                    let assumptions = Array(Set(detail.findings.flatMap { $0.assumptions ?? [] })).sorted()
                    if !assumptions.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Assumptions").font(.headline)
                            ForEach(assumptions, id: \.self) { Text($0).textSelection(.enabled) }
                        }
                    }
                    if let crash = detail.crash, !crash.registers.isEmpty { Registers(crash: crash) }
                    if report.isObject { cited }
                    if !detail.limitations.isEmpty { limits.id("limits") }
                    if !report.isObject && !detail.steps.isEmpty { cited }
                }.frame(maxWidth: 820, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(20)
            }
        }
    }

    /// Says what is on the page, because uncertain findings and limits often start below the fold.
    @ViewBuilder private func overview(_ show: @escaping (String) -> Void) -> some View {
        let paths = detail.paths.count
        let limits = detail.limitations.count
        // A crash report has more kinds of findings than fit in a narrow window as words.
        let pills = { (short: Bool) in
            HStack(spacing: 8) {
                if paths > 0 {
                    pill(paths, "possible result\(paths == 1 ? "" : "s")", short, "arrow.triangle.branch", .secondary,
                        HelpTopic.results.summary) { show("paths") }
                }
                ForEach(levels, id: \.self) { level in
                    pill(detail.observations(level).count, level == .recorded ? "recorded" : level.title.lowercased(),
                        short, level.icon, level.color, level.meaning(in: report)) { show(level.rawValue) }
                }
                if limits > 0 {
                    pill(limits, "limit\(limits == 1 ? "" : "s")", short, "exclamationmark.triangle", .orange,
                        HelpTopic.limits.summary) { show("limits") }
                }
            }.lineLimit(1).fixedSize()
        }
        if (paths > 0 ? 1 : 0) + levels.count + (limits > 0 ? 1 : 0) > 1 {
            ViewThatFits(in: .horizontal) {
                pills(false)
                pills(true)
            }
        }
    }

    private func pill(
        _ count: Int, _ name: String, _ short: Bool, _ icon: String, _ color: Color, _ tip: String,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: icon).foregroundStyle(color)
                Text(short ? "\(count)" : "\(count) \(name)")
            }.font(.callout).padding(.horizontal, 10).padding(.vertical, 5)
                .background(Color.card, in: Capsule())
                .overlay { Capsule().strokeBorder(Color.primary.opacity(0.12)) }.contentShape(Capsule())
        }.buttonStyle(.plain).help("\(count) \(name). \(tip)\nClick to go there.")
            .accessibilityLabel("\(count) \(name)")
    }

    private func observations(_ level: Confidence) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            heading(level.title, level.meaning(in: report), icon: level.icon, color: level.color, help: .confidence)
            VStack(alignment: .leading, spacing: 10) {
                ForEach(Array(detail.observations(level).enumerated()), id: \.offset) { index, finding in
                    if index > 0 { Divider() }
                    HStack(alignment: .firstTextBaseline, spacing: 16) {
                        Text(finding.text).font(.body.monospaced()).textSelection(.enabled)
                            .foregroundStyle(level == .unknown ? .secondary : .primary)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 0)
                        Citations(refs: finding.refs)
                    }
                    if let unknown = finding.unknown {
                        Text(unknown.reason.replacingOccurrences(of: "_", with: " ") + " · " + unknown.next_evidence)
                            .font(.callout).foregroundStyle(.secondary)
                        if let fact = unknown.last_fact { Text("Last fact · " + fact).font(.caption.monospaced()) }
                    }
                }
            }.card(padding: 14)
        }
    }

    private var limits: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                Text("Limits of this analysis").accessibilityAddTraits(.isHeader)
                HelpButton(.limits)
            }.font(.headline)
            ForEach(detail.limitations, id: \.self) { limit in
                Text(limit).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
        }.card(tint: .orange, padding: 14)
    }

    @ViewBuilder private var cited: some View {
        let refs = detail.cited
        let rows = Array(detail.steps.filter { refs.contains($0.ref) }.prefix(12))
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                heading(
                    report.isObject ? "Object records" : "Cited instructions",
                    report.isObject ? nil : "The instructions these findings rest on. Click one to inspect it.",
                    help: .evidence)
                Spacer()
                Button("Show all \(detail.steps.count) \(report.unit)") {
                    model.citedOnly = false
                    model.showInEvidence(model.ref)
                }.buttonStyle(.link).help("Open the complete list in Evidence (⌘2)")
            }
            VStack(spacing: 1) {
                ForEach(rows) { step in
                    CitedRow(selected: model.ref == step.ref) {
                        model.inspect(step.ref)
                    } label: {
                        StepRow(step: step, paths: detail.pathIndexes(citing: step.ref))
                    }.contextMenu { StepMenu(report: report, step: step) }
                }
            }.card(padding: 6)
        }
    }
}

struct CitedRow<Content: View>: View {
    @StateObject private var hover = Flag()
    let selected: Bool
    let action: () -> Void
    @ViewBuilder let label: Content

    var body: some View {
        Button(action: action) {
            label.padding(.vertical, 6).padding(.horizontal, 8)
                .background(
                    selected ? Color.accentColor.opacity(0.14) : hover.on ? Color.primary.opacity(0.05) : .clear,
                    in: RoundedRectangle(cornerRadius: 7)
                ).contentShape(Rectangle())
        }.buttonStyle(.plain).onHover { hover.on = $0 }
            .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

@ViewBuilder func heading(
    _ title: String, _ detail: String? = nil, icon: String? = nil, color: Color = .secondary,
    help topic: HelpTopic? = nil
) -> some View {
    VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
            if let icon { Image(systemName: icon).foregroundStyle(color).accessibilityHidden(true) }
            Text(title).accessibilityAddTraits(.isHeader)
            if let topic { HelpButton(topic) }
        }.font(.headline)
        if let detail {
            Text(detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Where the lines of the path diagram start and end. The key -1 is the selected instruction.
private struct Nodes: PreferenceKey {
    static let origin = -1
    static var defaultValue: [Int: Anchor<CGPoint>] { [:] }
    static func reduce(value: inout [Int: Anchor<CGPoint>], nextValue: () -> [Int: Anchor<CGPoint>]) {
        value.merge(nextValue()) { $1 }
    }
}

/// One row per path. Conditions, values and evidence belong together.
private struct Paths: View {
    @EnvironmentObject var model: Model
    let report: Report
    let detail: Detail

    private var paths: [Finding] { detail.paths }
    private var registers: [String] { detail.registers }

    var body: some View {
        let status = Set(paths.map(\.status))
        VStack(alignment: .leading, spacing: 10) {
            heading(
                paths.count == 1 ? "Possible result" : "Possible results",
                (status == ["candidate"] ? Confidence.candidate.meaning + " " : "")
                    + (registers.count > 1 && paths.count > 1
                        ? "Each row is one path. Do not combine values from different rows." : ""),
                icon: "arrow.triangle.branch", help: .results)
            ViewThatFits(in: .horizontal) {
                table(status, wide: true)
                table(status, wide: false)
                ScrollView(.horizontal) { table(status, wide: false) }
            }.card(padding: 0)
        }
    }

    /// The narrow table moves evidence below each condition instead of cutting it off.
    private func table(_ status: Set<String>, wide: Bool) -> some View {
        let outcomes = paths.contains { $0.outcome != nil }
        let mixed = status != ["candidate"]
        let fork = paths.count > 1
        return Grid(alignment: .topLeading, horizontalSpacing: wide ? 26 : 18, verticalSpacing: 12) {
            GridRow {
                HStack(spacing: 10) {
                    if fork {
                        Circle().fill(Color.secondary).frame(width: 8, height: 8).frame(width: 12)
                            .anchorPreference(key: Nodes.self, value: .center) { [Nodes.origin: $0] }
                            .help("\(report.headline)\nleads to \(paths.count) possible paths")
                    }
                    Text("Path").help("One way through the code. Its letter is the same in every view.")
                }
                ForEach(registers, id: \.self) { name in
                    Text(name).monospaced().help("The value of register \(name) on each path")
                }
                if outcomes { Text("Condition").help("Whether the selected condition holds on this path") }
                if mixed { Text("Status").help(HelpTopic.confidence.summary) }
                Text(wide ? "When" : "When, evidence").help("What this path requires")
                if wide { Text("Evidence").help("The steps that support this path. Click one to inspect it.") }
            }.font(.callout).foregroundStyle(.secondary)
            ForEach(Array(paths.enumerated()), id: \.offset) { index, path in
                // The lines of the diagram run through the first column, so the divider starts after it.
                GridRow {
                    if fork { Color.clear.frame(width: 0, height: 0) }
                    Divider().gridCellColumns(
                        registers.count + 1 + (outcomes ? 1 : 0) + (mixed ? 1 : 0) + (wide ? 1 : 0) + (fork ? 0 : 1)
                    ).gridCellUnsizedAxes(.horizontal)
                }
                GridRow(alignment: .firstTextBaseline) {
                    PathBadge(index: index, size: 22)
                        .anchorPreference(key: Nodes.self, value: .leading) { [index: $0] }
                        .padding(.leading, fork ? 26 : 0)
                    ForEach(registers, id: \.self) { name in
                        Text(path.outputs?[name]?.description ?? "—")
                            .font(.title2.monospaced().weight(.semibold)).textSelection(.enabled)
                            .accessibilityLabel("\(name) = \(path.outputs?[name]?.description ?? "no value")")
                    }
                    if outcomes { Text(path.outcome.map { $0 ? "True" : "False" } ?? "—") }
                    if mixed { Text(path.status.capitalized).help(Confidence(rawValue: path.status)?.meaning ?? "") }
                    VStack(alignment: .leading, spacing: 3) {
                        conditions(path)
                        if !wide { Citations(refs: path.refs).padding(.top, 3) }
                    }
                    if wide { Citations(refs: path.refs) }
                }
            }
        }
        .fixedSize(horizontal: true, vertical: false).padding(16)
        .backgroundPreferenceValue(Nodes.self) { nodes in
            GeometryReader { area in
                if let origin = nodes[Nodes.origin].map({ area[$0] }) {
                    ForEach(paths.indices.reversed(), id: \.self) { index in
                        if let end = nodes[index].map({ area[$0] }) {
                            branch(from: origin, to: end).stroke(PathBadge.color(index), lineWidth: 2)
                        }
                    }
                }
            }.accessibilityHidden(true)
        }
    }

    private func branch(from start: CGPoint, to end: CGPoint) -> Path {
        Path { line in
            let bend = min(10, end.x - start.x, end.y - start.y)
            line.move(to: start)
            line.addLine(to: CGPoint(x: start.x, y: end.y - bend))
            line.addQuadCurve(
                to: CGPoint(x: start.x + bend, y: end.y), control: CGPoint(x: start.x, y: end.y))
            line.addLine(to: end)
        }
    }

    @ViewBuilder private func conditions(_ path: Finding) -> some View {
        let guards = path.guards ?? []
        if guards.isEmpty {
            Text("No condition recorded").font(.callout).foregroundStyle(.secondary)
        }
        ForEach(Array(guards.enumerated()), id: \.offset) { _, item in
            if let step = detail.step(for: item) {
                Button {
                    model.inspect(step.ref)
                } label: {
                    Text(item.text).font(.callout.monospaced())
                }.buttonStyle(.link).help("\(item.explanation)\nClick to inspect the instruction, step #\(step.ref).")
            } else {
                Text(item.text).font(.callout.monospaced()).textSelection(.enabled).help(item.explanation)
            }
            if let label = item.label {
                Text("possibly \(label)").font(.callout).foregroundStyle(.secondary)
                    .help("A nearby string that may name this condition. Treat it as a hint.")
            }
        }
    }
}

struct Citations: View {
    @EnvironmentObject var model: Model
    let refs: [Int]

    var body: some View {
        HStack(spacing: 4) {
            ForEach(refs, id: \.self) { ref in
                Button {
                    model.inspect(ref)
                } label: {
                    Text("#\(ref)").font(.callout.monospacedDigit()).padding(.horizontal, 6).padding(.vertical, 2)
                        .foregroundStyle(Color.accentColor)
                        .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 5))
                        .overlay {
                            if model.ref == ref {
                                RoundedRectangle(cornerRadius: 5).strokeBorder(Color.accentColor, lineWidth: 1.5)
                            }
                        }.contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityLabel("Evidence step \(ref)")
                .help(
                    model.detail?.steps.first { $0.ref == ref }.map {
                        "\($0.address)  \($0.instruction)\nClick to inspect this step."
                    } ?? "")
            }
        }.fixedSize()
    }
}

private struct StepRow: View {
    @EnvironmentObject var model: Model
    let step: Step
    let paths: [Int]

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("#\(step.ref)").foregroundStyle(.secondary).frame(minWidth: 34, alignment: .trailing)
            Text(step.address).foregroundStyle(.secondary)
            Text(step.instruction).frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            if !paths.isEmpty { PathBadges(indexes: paths) }
            if !model.related(to: step).isEmpty {
                Image(systemName: "doc.text").foregroundStyle(.secondary)
                    .help("Another saved report covers this address. Open it from the inspector.")
                    .accessibilityLabel("Has a related report")
            }
        }.font(.body.monospaced()).frame(minHeight: 17)
    }
}

private struct StepMenu: View {
    @EnvironmentObject var model: Model
    let report: Report
    let step: Step

    var body: some View {
        Button("Copy Citation") { model.copy(report.citation(step), as: "Citation #\(step.ref)") }
        Button("Copy Address") { model.copy(step.address, as: "Address") }
        ForEach(model.related(to: step)) { target in
            Button("Open \(target.kind.capitalized) Report") { model.browse(target.id) }
        }
    }
}

private struct Evidence: View {
    @EnvironmentObject var model: Model
    @FocusState private var filtering: Bool
    let report: Report
    let detail: Detail

    var body: some View {
        let rows = model.steps
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                SearchField(
                    prompt: report.isObject
                        ? "Filter by symbol, section or relocation" : "Filter by instruction, address or bytes",
                    text: $model.filter
                ).focused($filtering).help("Try a mnemonic, an address, bytes or a step such as #31 (⌥⌘F)")
                Toggle("Cited only", isOn: $model.citedOnly).toggleStyle(.checkbox)
                    .help("Show only the steps that a finding cites")
                Text(
                    rows.count == detail.steps.count
                        ? "\(rows.count) \(report.unit)" : "\(rows.count) of \(detail.steps.count)"
                ).monospacedDigit().foregroundStyle(.secondary)
                HelpButton(.evidence)
            }.padding(.horizontal, 20).padding(.top, 14).padding(.bottom, 6)
            if !report.isObject && !detail.steps.isEmpty {
                Text(
                    report.isCrash
                        ? "The instruction to look at first, then those of the other frames in this binary."
                        : "The selected instruction and its effects come first, then the instructions behind them.")
                    .font(.callout).foregroundStyle(.secondary).padding(.horizontal, 20).padding(.bottom, 4)
            }
            ScrollViewReader { reader in
                List(
                    rows,
                    selection: Binding<Int?>(get: { model.ref }, set: { if let ref = $0 { model.ref = ref } })
                ) { step in
                    StepRow(step: step, paths: detail.pathIndexes(citing: step.ref)).padding(.vertical, 3)
                        .tag(step.ref).contextMenu { StepMenu(report: report, step: step) }
                }
                .listStyle(.inset).scrollContentBackground(.hidden)
                .onAppear { reader.scrollTo(model.ref, anchor: .center) }
                .overlay {
                    if detail.steps.isEmpty {
                        ContentUnavailableView(
                            "No instructions to cite", systemImage: "circle.dashed",
                            description: Text(
                                detail.crash?.matched == false
                                    ? "The crash comes from a different build than this binary."
                                    : "No frame of this crash is in the selected binary."))
                    } else if rows.isEmpty {
                        ContentUnavailableView {
                            Label("No matching \(report.unit)", systemImage: "line.3.horizontal.decrease")
                        } actions: {
                            Button("Clear Filters") {
                                model.filter = ""
                                model.citedOnly = false
                            }
                        }
                    }
                }
            }
        }
        .onChange(of: model.focus, initial: true) { _, field in
            guard field == .evidence else { return }
            filtering = true
            model.focus = nil
        }
    }
}

private struct CompareView: View {
    @EnvironmentObject var model: Model
    let report: Report

    var body: some View {
        if model.peers.isEmpty {
            ContentUnavailableView {
                Label("Nothing to compare yet", systemImage: "rectangle.split.2x1")
            } description: {
                Text(
                    "Add another \(report.kind) report from a different slice, build or address to this investigation.")
            } actions: {
                Button("Import Saved Reports…", action: model.addReports)
                    .help("Add toolkit reports saved from a registered build (⌘I)")
            }
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    HStack(alignment: .firstTextBaseline) {
                        heading("Compare reports", HelpTopic.compare.summary, help: .compare)
                        Spacer()
                        if model.peers.count > 1 {
                            Picker("Compare with", selection: $model.peer) {
                                ForEach(model.peers) { Text(name($0)).tag($0.id) }
                            }.frame(maxWidth: 380).help("Choose another \(report.kind) report")
                        }
                    }
                    HStack(alignment: .top, spacing: 12) {
                        side("This report", report)
                        if let peer = model.peers.first(where: { $0.id == model.peer }) {
                            side("Compared with", peer)
                        }
                    }.fixedSize(horizontal: false, vertical: true)
                    if let delta = model.comparison { result(delta) }
                }.frame(maxWidth: 820, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(20)
            }
        }
    }

    private func name(_ peer: Report) -> String {
        let text = "\(peer.arch) · \(peer.location) · \(peer.headline)"
        let same = model.peers.filter { $0.arch == peer.arch && $0.site == peer.site }.count > 1
        return same ? "\(text) · \(peer.id.prefix(8))" : text
    }

    private func side(_ label: String, _ item: Report) -> some View {
        HStack(alignment: .top, spacing: 12) {
            KindTile(report: item, size: 32)
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Text(label).font(.callout).foregroundStyle(.secondary)
                    Spacer()
                    if item.id != report.id {
                        Button("Open") { model.browse(item.id) }.buttonStyle(.link)
                            .help("Leave this report and read the other one")
                    }
                }
                Text("\(item.location) · \(item.arch)").monospaced().fontWeight(.semibold)
                Text(item.headline).font(.callout.monospaced()).lineLimit(2).help(item.headline)
                if let preview = item.result {
                    Text(preview).font(.callout.monospaced()).foregroundStyle(.secondary).lineLimit(2)
                        .help(preview)
                }
            }
        }
        .textSelection(.enabled).frame(maxHeight: .infinity, alignment: .topLeading).card(padding: 14)
    }

    @ViewBuilder private func result(_ delta: Comparison) -> some View {
        HStack(spacing: 12) {
            Image(systemName: delta.changed ? "plusminus.circle.fill" : "equal.circle.fill").font(.title)
                .foregroundStyle(delta.changed ? Color.orange : Color.green).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(delta.verdict).font(.title3.weight(.semibold))
                Text(delta.relation(crash: report.isCrash)).foregroundStyle(.secondary)
                Text("Attribution · " + delta.comparability.attribution.replacingOccurrences(of: "_", with: " "))
                if !delta.comparability.unknown.isEmpty {
                    Text("Unknown inputs · " + delta.comparability.unknown.joined(separator: ", ")).font(.caption)
                }
                if !delta.comparability.differences.isEmpty {
                    Text("Different inputs · " + delta.comparability.differences.joined(separator: ", ")).font(.caption)
                }
            }
            Spacer()
            Button("Save Comparison") { model.compare(save: true) }
                .help("Write this comparison to the comparisons folder")
        }.card(tint: delta.changed ? .orange : .green, padding: 14)
        differences("Only in this report", delta.before, delta.removed)
        differences("Only in the other report", delta.after, delta.added)
        if !delta.ambiguous.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                heading(
                    "Could not be matched", "Review these by hand before relying on the differences above.",
                    icon: "questionmark.diamond", color: .orange)
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(delta.ambiguous, id: \.self) { Text($0).font(.callout.monospaced()) }
                }.card(padding: 14)
            }.textSelection(.enabled)
        }
        if !delta.shared.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                heading("True of every path above")
                ForEach(delta.shared, id: \.self) { Text($0).font(.callout).foregroundStyle(.secondary) }
            }.textSelection(.enabled)
        }
    }

    @ViewBuilder private func differences(_ label: String, _ site: String, _ rows: [Difference]) -> some View {
        if !rows.isEmpty {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline) {
                    heading(label)
                    Text(site).font(.callout.monospaced()).foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                        if index > 0 { Divider() }
                        VStack(alignment: .leading, spacing: 3) {
                            Text(row.title).font(.body.monospaced().weight(.medium))
                            ForEach(Array(row.details.enumerated()), id: \.offset) { _, text in
                                Text(text).font(.callout).foregroundStyle(.secondary)
                            }
                        }.fixedSize(horizontal: false, vertical: true)
                    }
                }.card(padding: 14)
            }.textSelection(.enabled)
        }
    }
}

private struct Notes: View {
    @EnvironmentObject var model: Model
    private let limit = 65_536

    var body: some View {
        let size = model.draft.utf8.count
        VStack(alignment: .leading, spacing: 12) {
            heading(
                "Analyst note", "Private to this workspace. Left out of the HTML review and MCP tools.",
                icon: "lock", help: .notes)
            if let warning = model.detail?.noteWarning {
                Label(warning, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary).textSelection(.enabled)
            }
            TextEditor(text: $model.draft).font(.body).scrollContentBackground(.hidden)
                .frame(maxHeight: .infinity)
                .overlay(alignment: .topLeading) {
                    if model.canEditNote && model.draft.isEmpty {
                        Text("Record what you concluded and what is still open.").foregroundStyle(.tertiary)
                            .padding(.horizontal, 5).allowsHitTesting(false)
                    }
                }
                .disabled(!model.canEditNote).accessibilityLabel("Analyst note").card(padding: 10)
                .help("Markdown. Saved with ⌘S as a separate file in the notes folder")
            HStack {
                if let step = model.step {
                    Button("Insert Citation #\(step.ref)", action: model.insertCitation)
                        .disabled(!model.canEditNote).help("Add the selected evidence step to this note")
                }
                Spacer()
                if size > limit * 9 / 10 {
                    Text("\(size.formatted()) of \(limit.formatted()) bytes").monospacedDigit()
                        .foregroundStyle(size > limit ? Color.red : Color.secondary)
                } else if model.dirty {
                    Text("Unsaved changes").foregroundStyle(.secondary)
                }
                Button("Save Note") { model.saveNote() }.disabled(!model.canEditNote || !model.dirty || size > limit)
                    .buttonStyle(.borderedProminent).help("Save this note (⌘S)")
            }
        }.padding(20)
    }
}
