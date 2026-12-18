import SwiftUI

struct Review: View {
    @EnvironmentObject var model: Model
    let report: Report
    let detail: Detail

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label(report.kind.capitalized, systemImage: icon)
                        .font(.headline).foregroundStyle(Color.accentColor)
                    Text(report.location).monospaced().textSelection(.enabled)
                    Spacer()
                    Text(report.arch).monospaced().foregroundStyle(.secondary)
                }
                Text(report.title).font(.system(size: 23, weight: .semibold, design: .monospaced))
                    .lineLimit(2).textSelection(.enabled).help(report.title)
                Picker("View", selection: $model.tab) {
                    ForEach(Section.allCases, id: \.self) { tab in
                        Text(tab == .notes && model.dirty ? "Notes •" : tab.rawValue)
                    }
                }.pickerStyle(.segmented).labelsHidden().padding(.top, 4)
            }.padding(20)
            switch model.tab {
            case .findings:
                ScrollView {
                    VStack(alignment: .leading, spacing: 15) {
                        Findings(detail: detail)
                        Divider()
                        HStack {
                            Text(report.isObject ? "Object records" : "Supporting instructions").font(.headline)
                            Spacer()
                            Button("All \(detail.steps.count) steps") {
                                model.filter = ""
                                model.tab = .evidence
                            }.buttonStyle(.link)
                        }
                        Steps(rows: Array(detail.steps.prefix(6)))
                    }.padding(.horizontal, 20).padding(.bottom, 20)
                }.id(report.id)
            case .evidence:
                TextField(
                    report.isObject
                        ? "Filter by symbol, section or relocation" : "Filter by instruction, address or bytes",
                    text: $model.filter
                )
                .textFieldStyle(.roundedBorder).padding(.horizontal, 20).padding(.bottom, 12)
                ScrollViewReader { reader in
                    ScrollView {
                        let matches = detail.steps.filter {
                            model.filter.isEmpty
                                || "\($0.address) \($0.instruction) \($0.bytes) #\($0.ref)"
                                    .localizedCaseInsensitiveContains(model.filter)
                        }
                        if matches.isEmpty { Text("No matching instructions").foregroundStyle(.secondary) }
                        Steps(rows: matches).padding(.horizontal, 20).padding(.bottom, 20)
                    }.onAppear { reader.scrollTo(model.ref, anchor: .center) }
                }
            case .compare: CompareView(report: report)
            case .notes: Notes()
            }
        }.frame(maxHeight: .infinity, alignment: .topLeading).background(.background)
    }

    private var icon: String {
        switch report.kind {
        case "decision", "branch": "arrow.triangle.branch"
        case "object": "shippingbox"
        case "memory": "memorychip"
        case "call": "arrow.turn.down.right"
        default: "doc.text.magnifyingglass"
        }
    }
}

private struct Findings: View {
    @EnvironmentObject var model: Model
    let detail: Detail

    var body: some View {
        let paths = detail.findings.filter { $0.outputs?.isEmpty == false }
        let registers = Set(paths.flatMap { $0.outputs?.keys.map { $0 } ?? [] }).sorted()
        let joint = registers.count > 1
        HStack {
            Text(joint ? "Joint outcomes" : "Findings").font(.headline)
            Spacer()
            Text("\(detail.steps.count) evidence step\(detail.steps.count == 1 ? "" : "s")").font(.callout)
                .foregroundStyle(.secondary)
        }
        if !paths.isEmpty {
            ScrollView(.horizontal) {
                Grid(alignment: .leading, horizontalSpacing: 30, verticalSpacing: 9) {
                    GridRow {
                        Text("Path")
                        if paths.contains(where: { $0.outcome != nil }) { Text("Condition") }
                        ForEach(registers, id: \.self) { Text($0) }
                        Text("Status")
                    }.foregroundStyle(.secondary)
                    Divider()
                    ForEach(Array(paths.enumerated()), id: \.offset) { index, path in
                        GridRow {
                            Text("\(index + 1)")
                            if paths.contains(where: { $0.outcome != nil }) {
                                Text(path.outcome.map { $0 ? "True" : "False" } ?? "—")
                            }
                            ForEach(registers, id: \.self) { reg in
                                Text(path.outputs?[reg]?.description ?? "—").bold().foregroundStyle(
                                    Color.accentColor)
                            }
                            Text(path.status.capitalized)
                        }
                    }
                }.monospacedDigit().textSelection(.enabled)
            }.padding(14).background(Color.accentColor.opacity(0.065), in: RoundedRectangle(cornerRadius: 10))
        }
        ForEach(Array(detail.findings.enumerated()), id: \.offset) { _, finding in
            VStack(alignment: .leading, spacing: 7) {
                Text(finding.text).font(.body.monospaced()).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 6) {
                    if finding.outputs == nil { Text(finding.status.capitalized).foregroundStyle(.secondary) }
                    ForEach(finding.refs, id: \.self) { ref in
                        Button("#\(ref)") {
                            model.ref = ref
                            model.filter = ""
                            model.tab = .evidence
                        }.controlSize(.small).help("Show evidence step \(ref)")
                    }
                }
            }
        }
        ForEach(Array(detail.limitations.enumerated()), id: \.offset) { _, limit in
            Label(limit, systemImage: "exclamationmark.triangle")
                .foregroundStyle(.secondary).font(.callout).fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct Steps: View {
    @EnvironmentObject var model: Model
    let rows: [Step]

    var body: some View {
        LazyVStack(spacing: 2) {
            ForEach(rows) { step in
                Button {
                    model.ref = step.ref
                } label: {
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text("#\(step.ref)").foregroundStyle(.secondary).frame(
                            minWidth: 29, alignment: .trailing)
                        Text(step.address).foregroundStyle(Color.accentColor)
                        Text(step.instruction).frame(maxWidth: .infinity, alignment: .leading)
                            .fixedSize(horizontal: false, vertical: true)
                        if !model.related(to: step).isEmpty {
                            Image(systemName: "doc.text").foregroundStyle(.secondary)
                                .help("Select this step to find a related report in the inspector")
                        }
                    }.font(.body.monospaced()).padding(.vertical, 7).padding(.horizontal, 4)
                        .background(
                            model.ref == step.ref ? Color.accentColor.opacity(0.13) : Color.clear,
                            in: RoundedRectangle(cornerRadius: 6)
                        ).contentShape(Rectangle())
                }.buttonStyle(.plain).id(step.ref)
            }
        }
    }
}

struct Inspector: View {
    @EnvironmentObject var model: Model
    let report: Report
    let detail: Detail
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 15) {
                if let step = model.step {
                    HStack {
                        Text("Evidence #\(step.ref)").font(.headline)
                        Spacer()
                        Button {
                            model.copy(report.citation(step))
                        } label: {
                            Image(systemName: "doc.on.doc")
                        }.buttonStyle(.borderless).help("Copy citation")
                    }
                    if report.isObject { Text("Slice file offset").font(.caption).foregroundStyle(.secondary) }
                    Text(step.address).font(.title3.monospaced().bold()).foregroundStyle(Color.accentColor)
                    Text(step.instruction).monospaced()
                    field(report.isObject ? "Record bytes" : "Instruction bytes", step.bytes)
                    Button("Copy Citation") { model.copy(report.citation(step)) }.controlSize(.small)
                    ForEach(model.related(to: step)) { target in
                        Button("Open \(target.kind) report ↗") { model.browse(target.id) }.buttonStyle(.link)
                    }
                    Divider()
                }
                Text("Verification").font(.headline)
                if let check = model.verification {
                    Label(
                        check.status.capitalized,
                        systemImage: check.status == "verified"
                            ? "checkmark.circle.fill" : "exclamationmark.triangle.fill"
                    )
                    .foregroundStyle(check.status == "verified" ? Color.green : Color.orange)
                    Text(check.message ?? "").font(.callout)
                } else {
                    Label("Saved evidence", systemImage: "archivebox")
                    Text("The original binary has not been checked.").font(.callout).foregroundStyle(.secondary)
                }
                Button("Verify Binary…", action: model.verify)
                Divider()
                Text("Report identity").font(.headline)
                field("Report ID", report.id, short: true)
                field("Slice SHA-256", report.image, short: true)
                if let uuid = detail.uuid { field("UUID", uuid) }
                if !report.isObject { field("Image base", detail.base) }
                if detail.preferred != detail.base { field("Preferred base", detail.preferred) }
                Text("Toolkit \(detail.version) · \(detail.origin)").font(.caption).foregroundStyle(.secondary)
            }.frame(maxWidth: .infinity, alignment: .leading).padding(18).textSelection(.enabled)
        }.background(.thinMaterial)
    }

    private func field(_ label: String, _ value: String, short: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).foregroundStyle(.secondary).font(.callout)
            HStack {
                Text(value).font(.callout.monospaced()).lineLimit(short ? 1 : nil).truncationMode(.middle).help(
                    value)
                Spacer(minLength: 0)
                Button {
                    model.copy(value)
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless).help("Copy \(label)")
            }
        }
    }
}

private struct CompareView: View {
    @EnvironmentObject var model: Model
    let report: Report

    var body: some View {
        if model.peers.isEmpty {
            ContentUnavailableView(
                "No matching reports", systemImage: "rectangle.split.2x1",
                description: Text("Import a second \(report.kind) report from another slice, build or address.")
            )
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Compare saved reports").font(.headline)
                    Text(report.label).monospaced()
                    Picker("With", selection: $model.peer) {
                        ForEach(model.peers) { peer in Text("\(peer.label) · \(peer.id.prefix(8))").tag(peer.id)
                        }
                    }.onChange(of: model.peer, initial: true) { _, _ in model.compare() }
                    if let delta = model.comparison {
                        VStack(alignment: .leading, spacing: 12) {
                            Label(
                                delta.changed ? "Review differences" : "Same reported observations",
                                systemImage: delta.changed ? "magnifyingglass" : "equal.circle"
                            )
                            .font(.title3.weight(.semibold))
                            Text(delta.architectures.joined(separator: " → ")).monospaced()
                            Text("\(delta.before) → \(delta.after)").monospaced()
                            if report.isObject {
                                Text(
                                    delta.relocated
                                        ? "Different slice file offsets." : "Same slice file offset.")
                            } else {
                                Text(delta.relocated ? "The instruction moved." : "Same instruction address.")
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading).padding()
                            .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
                        differences("Ambiguous", delta.ambiguous)
                        differences("Removed", delta.removed)
                        differences("Added", delta.added)
                        Button("Save Comparison") { model.compare(save: true) }
                    }
                }.padding(.horizontal, 20).padding(.bottom, 20)
            }
        }
    }

    @ViewBuilder private func differences(_ label: String, _ rows: [String]) -> some View {
        if !rows.isEmpty {
            Text(label).font(.headline)
            ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                Text(row).font(.callout.monospaced()).textSelection(.enabled)
            }
        }
    }
}

private struct Notes: View {
    @EnvironmentObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Analyst note").font(.headline)
            Text("Saved separately in notes/. Excluded from the HTML review and MCP tools.")
                .foregroundStyle(.secondary)
            TextEditor(text: $model.draft).font(.body).padding(8)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.quaternary))
            HStack {
                Text("\(model.draft.utf8.count) / 65,536 bytes").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Save Note", action: model.saveNote).disabled(!model.dirty).buttonStyle(
                    .borderedProminent)
            }
        }.padding([.horizontal, .bottom], 20)
    }
}
