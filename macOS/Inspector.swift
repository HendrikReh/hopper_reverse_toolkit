import SwiftUI

struct Inspector: View {
    @EnvironmentObject var model: Model
    let report: Report
    let detail: Detail

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let step = model.step {
                    evidence(step)
                    Divider()
                }
                verification
                Divider()
                DisclosureGroup(isExpanded: $model.details) {
                    VStack(alignment: .leading, spacing: 12) {
                        field("Report ID", report.id, short: true)
                        field("Slice SHA-256", report.image, short: true)
                        if let uuid = detail.uuid { field("UUID", uuid) }
                        if !report.isObject { field("Image base", detail.base) }
                        if detail.preferred != detail.base { field("Preferred base", detail.preferred) }
                        Text("Toolkit \(detail.version) · \(detail.origin)").font(.callout)
                            .foregroundStyle(.secondary)
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(.top, 10)
                } label: {
                    Text("Report identity").font(.headline)
                }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(16)
        }
    }

    @ViewBuilder private func evidence(_ step: Step) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Evidence #\(step.ref)").font(.headline)
            VStack(alignment: .leading, spacing: 4) {
                Text(step.instruction).font(.title3.monospaced().weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                if let paths = detail.paths(citing: step.ref) {
                    Text("Cited by \(paths.lowercased())").font(.callout).foregroundStyle(.secondary)
                }
            }.textSelection(.enabled)
            field(report.isObject ? "Slice file offset" : "Address", step.address)
            field(report.isObject ? "Record bytes" : "Instruction bytes", step.bytes)
            Button {
                model.copyCitation()
            } label: {
                Label("Copy Citation", systemImage: "quote.opening")
            }.help("Copy the report, step, address and bytes (⇧⌘C)")
            if model.tab != .evidence {
                Button("Show in Evidence") { model.showInEvidence(step.ref) }.buttonStyle(.link)
            }
            ForEach(model.related(to: step)) { target in
                Button("Open \(target.kind) report at this address") { model.browse(target.id) }
                    .buttonStyle(.link).help(target.headline)
            }
        }
    }

    private var verification: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Verification").font(.headline)
            if let check = model.verification {
                Label(check.title, systemImage: check.icon).foregroundStyle(check.color)
                Text(check.message ?? "").font(.callout).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("The saved report is intact, but it has not been checked against the original binary.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Button(model.verification == nil ? "Verify Binary…" : "Verify Again…", action: model.verify)
        }
    }

    private func field(_ label: String, _ value: String, short: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).foregroundStyle(.secondary).font(.callout)
            HStack {
                Text(value).font(.callout.monospaced()).lineLimit(short ? 1 : nil).truncationMode(.middle)
                    .textSelection(.enabled).help(value)
                Spacer(minLength: 0)
                Button {
                    model.copy(value, as: label)
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless).help("Copy \(label)").accessibilityLabel("Copy \(label)")
            }
        }
    }
}
