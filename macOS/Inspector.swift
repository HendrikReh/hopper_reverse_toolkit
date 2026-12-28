import SwiftUI

struct Inspector: View {
    @EnvironmentObject var model: Model
    let report: Report
    let detail: Detail

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let step = model.step { evidence(step) }
                verification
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
                    title("Report identity", .identity)
                }.padding(.horizontal, 4)
            }.frame(maxWidth: .infinity, alignment: .leading).padding(12)
        }.background(Color.page)
    }

    @ViewBuilder private func evidence(_ step: Step) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            title("Evidence #\(step.ref)", .evidence)
            Text(step.instruction).font(.title3.monospaced().weight(.semibold)).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if let paths = detail.paths(citing: step.ref) {
                HStack(spacing: 6) {
                    PathBadges(indexes: detail.pathIndexes(citing: step.ref)).accessibilityHidden(true)
                    Text("Cited by \(paths.prefix(1).lowercased() + paths.dropFirst())").font(.callout)
                        .foregroundStyle(.secondary)
                }.accessibilityElement(children: .combine)
            }
            if let uses = detail.crash?.uses(of: step.address), !uses.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    if let meaning = detail.crash?.frames.first(where: { $0.address == step.address })?.meaning {
                        Text(meaning)
                    }
                    Text(uses.joined(separator: ", ")).foregroundStyle(.secondary)
                }.font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            field(report.isObject ? "Slice file offset" : "Address", step.address)
            field(report.isObject ? "Record bytes" : "Instruction bytes", step.bytes)
            Button {
                model.copyCitation()
            } label: {
                Label("Copy Citation", systemImage: "quote.opening")
            }.help("Copy the report, step, address and bytes (⇧⌘C)")
            if model.tab != .evidence {
                Button("Show in Evidence") { model.showInEvidence(step.ref) }.buttonStyle(.link)
                    .help("See this step in the full list")
            }
            ForEach(model.related(to: step)) { target in
                Button("Open \(target.kind) report at this address") { model.browse(target.id) }
                    .buttonStyle(.link).help(target.headline)
            }
        }.card(padding: 14)
    }

    private var verification: some View {
        VStack(alignment: .leading, spacing: 8) {
            title("Verification", .verification)
            if detail.crash?.matched == false {
                Text("This crash comes from a different build, so there is nothing to verify.").font(.callout)
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else if let check = model.verification {
                Label(check.title, systemImage: check.icon).foregroundStyle(check.color)
                Text(check.message ?? "").font(.callout).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text(
                    report.isCrash
                        ? "The saved report is intact. Verify checks the cited instructions again, not what macOS recorded."
                        : "The saved report is intact, but it has not been checked against the original binary.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if detail.crash?.matched == false {
                Button("Use Another Build…", action: model.explainCrash)
                    .help("Explain the crash report again with the program that crashed")
            } else {
                Button(model.verification == nil ? "Verify Binary…" : "Verify Again…", action: model.verify)
                    .help("Choose the original file and compare it with this report (⇧⌘B)")
            }
        }.card(tint: model.verification?.color, padding: 14)
    }

    private func title(_ text: String, _ topic: HelpTopic) -> some View {
        HStack(spacing: 6) {
            Text(text).font(.headline).accessibilityAddTraits(.isHeader)
            HelpButton(topic)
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
