import SwiftUI

extension Report {
    var unit: String { isObject ? "records" : "steps" }

    var icon: String {
        switch kind {
        case "decision", "branch": "arrow.triangle.branch"
        case "object": "shippingbox"
        case "memory": "memorychip"
        case "call": "arrow.turn.down.right"
        case "authentication": "signature"
        default: "doc.text.magnifyingglass"
        }
    }
}

struct Review: View {
    @EnvironmentObject var model: Model
    let report: Report
    let detail: Detail

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let pending = model.pending, model.dirty { PendingBanner(folder: pending) }
            header.padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 14)
            Divider()
            switch model.tab {
            case .findings: ScrollView { Findings(report: report, detail: detail).padding(20) }.id(report.id)
            case .evidence: Evidence(report: report, detail: detail).id(report.id)
            case .compare: CompareView(report: report)
            case .notes: Notes()
            }
        }.frame(minWidth: 460, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(.background)
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Label(report.kind.capitalized, systemImage: report.icon).fontWeight(.semibold)
                Text("\(report.location) · \(report.arch)").monospaced().foregroundStyle(.secondary)
                    .textSelection(.enabled).layoutPriority(1)
                if report.id == model.snapshot?.selected { SharedBadge() }
                Spacer(minLength: 8)
                VerificationButton()
            }.lineLimit(1)
            Text(report.headline).font(.system(size: 21, weight: .semibold, design: .monospaced))
                .lineLimit(2).textSelection(.enabled).help(report.headline)
            Picker("View", selection: $model.tab) {
                ForEach(Section.allCases, id: \.self) { tab in Text(title(tab)) }
            }.pickerStyle(.segmented).labelsHidden().fixedSize()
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

extension Status {
    var title: String {
        switch status {
        case "verified": "Verified"
        case "changed": "Findings changed"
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
        Button(action: model.verify) {
            if let check = model.verification {
                Label(check.title, systemImage: check.icon).foregroundStyle(check.color)
            } else {
                Label("Not verified", systemImage: "seal").foregroundStyle(.secondary)
            }
        }
        .controlSize(.small)
        .help(
            (model.verification?.message ?? "These findings come from the saved report.")
                + "\nClick to check them against the original binary (⇧⌘B).")
    }
}

private struct Findings: View {
    @EnvironmentObject var model: Model
    let report: Report
    let detail: Detail

    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            if !detail.paths.isEmpty { Paths(paths: detail.paths, registers: detail.registers) }
            // An object's findings are its first records, which are listed below.
            ForEach(report.isObject ? [] : Confidence.allCases, id: \.self) { level in
                let rows = detail.observations(level)
                if !rows.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        heading(level.title, level.meaning)
                        ForEach(Array(rows.enumerated()), id: \.offset) { _, finding in
                            HStack(alignment: .firstTextBaseline, spacing: 16) {
                                Text(finding.text).font(.body.monospaced()).textSelection(.enabled)
                                    .foregroundStyle(level == .unknown ? .secondary : .primary)
                                    .fixedSize(horizontal: false, vertical: true)
                                Spacer(minLength: 0)
                                Citations(refs: finding.refs)
                            }
                        }
                    }
                }
            }
            if report.isObject { cited }
            if !detail.limitations.isEmpty { limits }
            if !report.isObject { cited }
        }.frame(maxWidth: 820, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
    }

    private var limits: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("Limits of this analysis", systemImage: "exclamationmark.triangle").font(.headline)
            ForEach(detail.limitations, id: \.self) { limit in
                Text(limit).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(14)
        .background(.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
    }

    @ViewBuilder private var cited: some View {
        let refs = detail.cited
        let rows = Array(detail.steps.filter { refs.contains($0.ref) }.prefix(12))
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                heading(report.isObject ? "Object records" : "Cited instructions", nil)
                Spacer()
                Button("Show all \(detail.steps.count) \(report.unit)") {
                    model.citedOnly = false
                    model.showInEvidence(model.ref)
                }.buttonStyle(.link)
            }
            VStack(spacing: 1) {
                ForEach(rows) { step in
                    Button {
                        model.inspect(step.ref)
                    } label: {
                        StepRow(step: step, paths: detail.paths(citing: step.ref))
                            .padding(.vertical, 6).padding(.horizontal, 8)
                            .background(
                                model.ref == step.ref ? Color.accentColor.opacity(0.14) : .clear,
                                in: RoundedRectangle(cornerRadius: 6)
                            ).contentShape(Rectangle())
                    }.buttonStyle(.plain).contextMenu { StepMenu(report: report, step: step) }
                }
            }
        }
    }
}

@ViewBuilder private func heading(_ title: String, _ detail: String?) -> some View {
    VStack(alignment: .leading, spacing: 2) {
        Text(title).font(.headline).accessibilityAddTraits(.isHeader)
        if let detail {
            Text(detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// One row per path. Conditions, values and evidence belong together.
private struct Paths: View {
    let paths: [Finding]
    let registers: [String]

    var body: some View {
        let status = Set(paths.map(\.status))
        VStack(alignment: .leading, spacing: 10) {
            heading(
                paths.count == 1 ? "Possible result" : "Possible results",
                (status == ["candidate"] ? Confidence.candidate.meaning + " " : "")
                    + (registers.count > 1 && paths.count > 1
                        ? "Read each row as one path. Mixing values from different rows is not supported." : ""))
            ViewThatFits(in: .horizontal) {
                table(status, wide: true).frame(maxWidth: .infinity, alignment: .leading)
                table(status, wide: false).frame(maxWidth: .infinity, alignment: .leading)
                ScrollView(.horizontal) { table(status, wide: false) }
            }
            .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10))
        }
    }

    /// The narrow table moves evidence below each condition instead of cutting it off.
    private func table(_ status: Set<String>, wide: Bool) -> some View {
        let outcomes = paths.contains { $0.outcome != nil }
        let mixed = status != ["candidate"]
        return Grid(alignment: .topLeading, horizontalSpacing: wide ? 26 : 18, verticalSpacing: 10) {
            GridRow {
                Text("Path")
                ForEach(registers, id: \.self) { Text($0).monospaced() }
                if outcomes { Text("Condition") }
                if mixed { Text("Status") }
                Text(wide ? "When" : "When, evidence")
                if wide { Text("Evidence") }
            }.font(.callout).foregroundStyle(.secondary)
            ForEach(Array(paths.enumerated()), id: \.offset) { index, path in
                Divider().gridCellUnsizedAxes(.horizontal)
                GridRow(alignment: .firstTextBaseline) {
                    Text("\(index + 1)").foregroundStyle(.secondary)
                    ForEach(registers, id: \.self) { name in
                        Text(path.outputs?[name]?.description ?? "—")
                            .font(.title3.monospaced().weight(.semibold)).textSelection(.enabled)
                    }
                    if outcomes { Text(path.outcome.map { $0 ? "True" : "False" } ?? "—") }
                    if mixed { Text(path.status.capitalized) }
                    VStack(alignment: .leading, spacing: 3) {
                        conditions(path)
                        if !wide { Citations(refs: path.refs).padding(.top, 3) }
                    }
                    if wide { Citations(refs: path.refs) }
                }
            }
        }.fixedSize(horizontal: true, vertical: false).padding(16)
    }

    @ViewBuilder private func conditions(_ path: Finding) -> some View {
        let guards = path.guards ?? []
        if guards.isEmpty {
            Text("No condition recorded").font(.callout).foregroundStyle(.secondary)
        }
        ForEach(Array(guards.enumerated()), id: \.offset) { _, item in
            Text(item.text).font(.callout.monospaced()).textSelection(.enabled)
            if let label = item.label {
                Text("possibly \(label)").font(.callout).foregroundStyle(.secondary)
                    .help("A nearby string that may name this condition")
            }
        }
    }
}

private struct Citations: View {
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
                .help(model.detail?.steps.first { $0.ref == ref }.map { "\($0.address)  \($0.instruction)" } ?? "")
            }
        }.fixedSize()
    }
}

private struct StepRow: View {
    @EnvironmentObject var model: Model
    let step: Step
    let paths: String?

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("#\(step.ref)").foregroundStyle(.secondary).frame(minWidth: 34, alignment: .trailing)
            Text(step.address).foregroundStyle(.secondary)
            Text(step.instruction).frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            if let paths {
                Text(paths).font(.caption).foregroundStyle(.secondary).help("Cited by these paths in Findings")
            }
            if !model.related(to: step).isEmpty {
                Image(systemName: "doc.text").foregroundStyle(.secondary)
                    .help("Another saved report covers this address. Open it from the inspector.")
                    .accessibilityLabel("Has a related report")
            }
        }.font(.body.monospaced())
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
                ).focused($filtering)
                Toggle("Cited only", isOn: $model.citedOnly).toggleStyle(.checkbox)
                    .help("Show only the steps that a finding cites")
                Text(
                    rows.count == detail.steps.count
                        ? "\(rows.count) \(report.unit)" : "\(rows.count) of \(detail.steps.count)"
                ).monospacedDigit().foregroundStyle(.secondary)
            }.padding(.horizontal, 20).padding(.top, 12).padding(.bottom, 6)
            if !report.isObject {
                Text("The selected instruction and its effects come first, then the instructions behind them.")
                    .font(.callout).foregroundStyle(.secondary).padding(.horizontal, 20).padding(.bottom, 4)
            }
            ScrollViewReader { reader in
                List(
                    rows,
                    selection: Binding<Int?>(get: { model.ref }, set: { if let ref = $0 { model.ref = ref } })
                ) { step in
                    StepRow(step: step, paths: detail.paths(citing: step.ref)).padding(.vertical, 3)
                        .tag(step.ref).contextMenu { StepMenu(report: report, step: step) }
                }
                .listStyle(.inset)
                .onAppear { reader.scrollTo(model.ref, anchor: .center) }
                .overlay {
                    if rows.isEmpty {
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
            ContentUnavailableView(
                "Nothing to compare yet", systemImage: "rectangle.split.2x1",
                description: Text(
                    "Add another \(report.kind) report from a different slice, build or address to this investigation."
                )
            )
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    HStack(alignment: .top, spacing: 12) {
                        side("This report", report)
                        if let peer = model.peers.first(where: { $0.id == model.peer }) {
                            side("Compared with", peer)
                        }
                    }.fixedSize(horizontal: false, vertical: true)
                    if model.peers.count > 1 {
                        Picker("Compare with", selection: $model.peer) {
                            ForEach(model.peers) { Text(name($0)).tag($0.id) }
                        }.fixedSize()
                    }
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
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(label).font(.callout).foregroundStyle(.secondary)
                Spacer()
                if item.id != report.id { Button("Open") { model.browse(item.id) }.buttonStyle(.link) }
            }
            Text("\(item.location) · \(item.arch)").monospaced().fontWeight(.semibold)
            Text(item.headline).font(.callout.monospaced()).lineLimit(2)
            if !item.preview.isEmpty {
                Text(item.preview).font(.callout.monospaced()).foregroundStyle(.secondary).lineLimit(2)
            }
        }
        .textSelection(.enabled).padding(14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10))
    }

    @ViewBuilder private func result(_ delta: Comparison) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: delta.changed ? "plusminus" : "equal").font(.title3.weight(.semibold))
                .foregroundStyle(delta.changed ? Color.orange : Color.green)
            VStack(alignment: .leading, spacing: 2) {
                Text(delta.verdict).font(.title3.weight(.semibold))
                Text(delta.relation).foregroundStyle(.secondary)
            }
            Spacer()
            Button("Save Comparison") { model.compare(save: true) }
                .help("Write this comparison to the comparisons folder")
        }
        differences("Only in this report", delta.before, delta.removed)
        differences("Only in the other report", delta.after, delta.added)
        if !delta.ambiguous.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                heading("Could not be matched", "Review these by hand before relying on the differences above.")
                ForEach(delta.ambiguous, id: \.self) { Text($0).font(.callout.monospaced()) }
            }.textSelection(.enabled)
        }
        if !delta.shared.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                heading("True of every path above", nil)
                ForEach(delta.shared, id: \.self) { Text($0).font(.callout).foregroundStyle(.secondary) }
            }.textSelection(.enabled)
        }
    }

    @ViewBuilder private func differences(_ label: String, _ site: String, _ rows: [Difference]) -> some View {
        if !rows.isEmpty {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline) {
                    heading(label, nil)
                    Text(site).font(.callout.monospaced()).foregroundStyle(.secondary)
                }
                ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(row.title).font(.body.monospaced().weight(.medium))
                        ForEach(Array(row.details.enumerated()), id: \.offset) { _, text in
                            Text(text).font(.callout).foregroundStyle(.secondary)
                        }
                    }.fixedSize(horizontal: false, vertical: true)
                }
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
            heading("Analyst note", "Private to this workspace. Left out of the HTML review and MCP tools.")
            TextEditor(text: $model.draft).font(.body).scrollContentBackground(.hidden).padding(8)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
                .overlay(alignment: .topLeading) {
                    if model.draft.isEmpty {
                        Text("Record what you concluded and what is still open.").foregroundStyle(.tertiary)
                            .padding(.horizontal, 13).padding(.vertical, 8).allowsHitTesting(false)
                    }
                }
                .disabled(model.browsing != nil).accessibilityLabel("Analyst note")
            HStack {
                if let step = model.step {
                    Button("Insert Citation #\(step.ref)", action: model.insertCitation)
                        .help("Add the selected evidence step to this note")
                }
                Spacer()
                if size > limit * 9 / 10 {
                    Text("\(size.formatted()) of \(limit.formatted()) bytes").monospacedDigit()
                        .foregroundStyle(size > limit ? Color.red : Color.secondary)
                } else if model.dirty {
                    Text("Unsaved changes").foregroundStyle(.secondary)
                }
                Button("Save Note") { model.saveNote() }.disabled(!model.dirty || size > limit)
                    .buttonStyle(.borderedProminent).help("Save this note (⌘S)")
            }
        }.padding(20)
    }
}
