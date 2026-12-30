import SwiftUI

/// Asks for the two files an explanation needs. It stays open when one of them does not fit.
struct CrashSheet: View {
    @EnvironmentObject var model: Model
    @ObservedObject var form: CrashForm

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("Explain a Crash Report").font(.title2.bold()).accessibilityAddTraits(.isHeader)
                    HelpButton(.crash)
                }
                Text("See where a program was when it crashed and which of its instructions led there.")
                    .foregroundStyle(.secondary)
            }
            step(1, "Crash report", "Choose an .ips file, or copy the complete report from the crash dialog and paste it.") {
                HStack {
                    Button("Choose File…") { model.chooseCrashReport(form) }
                        .help("Opens the folder where macOS keeps your crash reports")
                    Button("Paste") { form.paste(NSPasteboard.general.string(forType: .string)) }
                        .help("Use the report on the clipboard. It has to include the Full Report section.")
                    choice(form.sourceName, "doc.plaintext")
                }
            }
            step(2, "Program that crashed", "Select the app or executable. Only the same build has matching addresses.") {
                HStack {
                    Button("Choose Program…") { model.chooseProgram(form) }
                        .help("The program is read, never run or copied")
                    choice(form.program?.lastPathComponent, "app")
                }
            }
            if let folder = model.folder {
                step(3, "Save in", nil) {
                    Picker("Save in", selection: $form.separate) {
                        Text("\(folder.lastPathComponent), the open investigation").tag(false)
                            .help("Works if this program is registered there")
                        Text("New investigation").tag(true).help("Choose a folder in the next step")
                    }.pickerStyle(.radioGroup).labelsHidden()
                }
            }
            if let problem = form.problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill").symbolRenderingMode(.multicolor)
                    .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    .card(tint: .orange, padding: 12)
            }
            Label(
                "Analysis runs locally. Paths, names, thread and queue labels, messages, symbols and register data can remain. Review saved reports before exporting or connecting an assistant.",
                systemImage: "lock"
            ).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                if model.busy { ProgressView().controlSize(.small).accessibilityLabel("Explaining the crash report") }
                Spacer()
                Button("Cancel") { model.crash = nil }.keyboardShortcut(.cancelAction)
                    .help("Close without saving a report (Esc)")
                Button(form.separate ? "Explain…" : "Explain") { model.submitCrash(form) }
                    .keyboardShortcut(.defaultAction).disabled(!form.ready)
                    .help(form.ready ? "Match the report to the program and save the result (Return)" : "Choose a crash report and a program first")
            }.disabled(model.busy)
        }.padding(24).frame(width: 570)
    }

    private func step<Content: View>(
        _ number: Int, _ title: String, _ text: String?, @ViewBuilder content: () -> Content
    ) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Tile(size: 24) { Text("\(number)") }.accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).fontWeight(.semibold)
                    if let text {
                        Text(text).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                content()
            }
        }
    }

    @ViewBuilder private func choice(_ name: String?, _ icon: String) -> some View {
        if let name {
            Label(name, systemImage: icon).lineLimit(1).truncationMode(.middle).help(name)
        } else {
            Text("Nothing chosen").foregroundStyle(.secondary)
        }
    }
}

/// The first thing to read: which frame matters and what the crash address does not say.
struct CrashSummary: View {
    let crash: Crash
    let detail: Detail

    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            if !crash.matched { mismatch }
            VStack(alignment: .leading, spacing: 8) {
                heading(
                    "Where to look first", "A place to start. A backtrace does not prove the cause.", icon: "scope",
                    help: .crash)
                VStack(alignment: .leading, spacing: 14) {
                    if let lead = crash.lead { place(lead) } else { nowhere }
                    ForEach(Array(crash.messages.enumerated()), id: \.offset) { _, message in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Image(systemName: "text.quote").foregroundStyle(.secondary).accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(message.text).font(.body.monospaced())
                                Text("Message from \(message.image), recorded by macOS").font(.callout)
                                    .foregroundStyle(.secondary)
                            }.textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if let stopped = crash.stopped { stop(stopped) }
                    Divider()
                    facts
                }.card()
            }
        }
    }

    private var mismatch: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("Different build", systemImage: "exclamationmark.triangle.fill").font(.headline)
                .symbolRenderingMode(.multicolor)
            Text(
                "This crash comes from another build than the program you chose, so no addresses are shown. What macOS recorded is still here."
            ).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 4) {
                if let ran = crash.ran {
                    GridRow {
                        Text("Crashed").foregroundStyle(.secondary)
                        Text("\(ran.name) · \(ran.arch ?? "unknown") · \(ran.uuid ?? "no build ID")")
                    }
                }
                GridRow {
                    Text("Chosen").foregroundStyle(.secondary)
                    Text(detail.uuid ?? "no build ID")
                }
            }.font(.callout.monospaced()).textSelection(.enabled)
        }.card(tint: .orange, padding: 14)
    }

    private func place(_ lead: Crash.Frame) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(lead.label).font(.title3.monospaced().weight(.semibold)).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Text(reach(lead)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let step = detail.step(for: lead), let meaning = lead.meaning {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Citations(refs: [step.ref])
                    Text("\(step.address)  \(step.instruction)").font(.body.monospaced()).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }.padding(.top, 4)
                Text(lead.doubtful ? meaning + "." : meaning + ", confirmed in this binary.").font(.callout)
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func reach(_ lead: Crash.Frame) -> String {
        let file = lead.file.map { ", \($0)" } ?? ""
        let name = "In \(lead.image)\(file)."
        if let threw = crash.threw {
            return threw.id == lead.id
                ? "\(name) The exception was thrown here."
                : "\(name) An exception was thrown further on, in \(threw.label) (\(threw.image))."
        }
        if lead.interrupted { return "\(name) A signal interrupted the thread here." }
        if lead.role == "pc" { return "\(name) The thread stopped here." }
        return "\(name) This is its last call before the thread stopped."
    }

    private var nowhere: some View {
        Text("No frame outside macOS can be identified here. Start with the exception and its messages.")
            .fixedSize(horizontal: false, vertical: true)
    }

    private func stop(_ name: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: "hand.raised").foregroundStyle(.orange).accessibilityHidden(true)
            Text(
                "The process was stopped on purpose in \(name). The crash address shows that stop, not the problem behind it."
            ).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
    }

    private var facts: some View {
        let kind = [crash.exception, crash.signal].compactMap { $0 }.joined(separator: " · ")
        let program = [crash.process, crash.release].compactMap { $0 }.joined(separator: " ")
        let thread = "Thread \(crash.thread)" + (crash.queue.map { " · \($0)" } ?? "")
        return LazyVGrid(
            columns: [GridItem(.adaptive(minimum: 230), spacing: 20, alignment: .topLeading)], alignment: .leading,
            spacing: 10
        ) {
            fact("Exception", kind, crash.subtype)
            fact("Crashed thread", thread)
            fact("Program", program)
            if let system = crash.system { fact("System", system) }
        }
    }

    private func fact(_ name: String, _ value: String, _ more: String? = nil) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(name).foregroundStyle(.secondary)
            Text(value).textSelection(.enabled)
            if let more { Text(more).textSelection(.enabled) }
        }.font(.callout).fixedSize(horizontal: false, vertical: true).accessibilityElement(children: .combine)
    }
}

private final class TraceState: ObservableObject {
    @Published var name: String?
    @Published var open: Set<Int> = []
}

/// Every frame, with a check mark where the binary confirms it. Long system runs are folded.
struct Backtraces: View {
    @EnvironmentObject var model: Model
    @StateObject private var state = TraceState()
    let crash: Crash
    let detail: Detail

    var body: some View {
        if let trace = crash.backtraces.first(where: { $0.name == state.name }) ?? crash.backtraces.first {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .bottom) {
                    heading("Backtrace", "Newest call first.", icon: "square.stack.3d.up", help: .crash)
                    Spacer()
                    if crash.backtraces.count > 1 {
                        Picker(
                            "Backtrace",
                            selection: Binding(
                                get: { trace.name },
                                set: { name in
                                    state.name = name
                                    state.open = []
                                })
                        ) {
                            ForEach(crash.backtraces) { Text($0.title).tag($0.name) }
                        }.pickerStyle(.segmented).labelsHidden().fixedSize()
                            .help("Exception shows where it was thrown. Crashed thread shows where the process stopped.")
                    }
                }
                VStack(alignment: .leading, spacing: 1) {
                    ForEach(trace.rows(open: state.open)) { row in
                        switch row {
                        case .frame(let frame): FrameRow(frame: frame, step: detail.step(for: frame))
                        case .fold(let frames): fold(frames)
                        }
                    }
                }.card(padding: 6)
                HStack(spacing: 16) {
                    if trace.frames.contains(where: { $0.address != nil && !$0.doubtful }) {
                        legend("Confirmed in this binary", "checkmark.circle.fill", .green)
                    }
                    if trace.frames.contains(where: { $0.address == nil }) {
                        legend("Recorded only, no bytes to cite", "circle.dashed", .secondary)
                    }
                    if trace.frames.contains(where: \.doubtful) {
                        legend("May be wrong", "questionmark.circle.fill", .orange)
                    }
                }.font(.callout).foregroundStyle(.secondary).accessibilityHidden(true)
            }
        }
    }

    private func legend(_ text: String, _ icon: String, _ color: Color) -> some View {
        Label { Text(text) } icon: { Image(systemName: icon).foregroundStyle(color) }
    }

    private func fold(_ frames: [Crash.Frame]) -> some View {
        var images: [String] = []
        let kind = frames.allSatisfy(\.system) ? "system" : "more"
        for frame in frames where !images.contains(frame.image) { images.append(frame.image) }
        let names = images.prefix(4).joined(separator: ", ") + (images.count > 4 ? " and \(images.count - 4) more" : "")
        return CitedRow(selected: false) {
            state.open.insert(frames[0].index)
        } label: {
            HStack(spacing: 10) {
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).frame(width: 16)
                Text("\(frames.count) \(kind) frames").fontWeight(.medium)
                Text(names).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
                Spacer(minLength: 0)
            }.font(.callout)
        }.help("Show frames \(frames[0].index) to \(frames[frames.count - 1].index)")
    }
}

private struct FrameRow: View {
    @EnvironmentObject var model: Model
    let frame: Crash.Frame
    let step: Step?

    var body: some View {
        if let step {
            CitedRow(selected: model.ref == step.ref) { model.inspect(step.ref) } label: { content }
                .help("\(frame.meaning ?? "Instruction")\n\(step.address)  \(step.instruction)\nClick to inspect step #\(step.ref).")
                .contextMenu {
                    Button("Copy Function") { model.copy(frame.label, as: "Function") }
                    Button("Copy Address") { model.copy(step.address, as: "Address") }
                }
        } else {
            content.padding(.vertical, 6).padding(.horizontal, 8).help(frame.reason ?? "")
                .contextMenu { Button("Copy Function") { model.copy(frame.label, as: "Function") } }
        }
    }

    private var content: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: step == nil ? "circle.dashed" : frame.doubtful ? "questionmark.circle.fill" : "checkmark.circle.fill")
                .foregroundStyle(step == nil ? Color.secondary : frame.doubtful ? .orange : .green).frame(width: 16)
                .accessibilityLabel(step == nil ? "Recorded only" : frame.doubtful ? "May be wrong" : "Confirmed")
            Text("\(frame.index)").foregroundStyle(.secondary).monospacedDigit().frame(minWidth: 26, alignment: .trailing)
            VStack(alignment: .leading, spacing: 2) {
                Text(frame.label).font(.body.monospaced()).fontWeight(frame.lead ? .semibold : .regular)
                    .foregroundStyle(frame.system && !frame.threw ? .secondary : .primary).lineLimit(2)
                    .truncationMode(.middle)
                Text([frame.image, frame.file].compactMap { $0 }.joined(separator: " · ")).font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            if frame.threw { badge("Threw", "The exception was thrown in this function.", .orange) }
            if frame.lead { badge("Look here first", HelpTopic.crash.items[0].text, .accentColor) }
            if let step {
                Text("#\(step.ref)").font(.callout.monospacedDigit()).foregroundStyle(Color.accentColor)
                    .accessibilityLabel("Evidence step \(step.ref)")
            }
        }
    }

    private func badge(_ text: String, _ tip: String, _ color: Color) -> some View {
        Text(text).font(.caption.weight(.semibold)).padding(.horizontal, 7).padding(.vertical, 2).fixedSize()
            .background(color.opacity(0.16), in: Capsule()).help(tip)
    }
}

/// Useful to an expert and noise to everyone else, so they start closed.
struct Registers: View {
    @StateObject private var shown = Flag()
    let crash: Crash

    var body: some View {
        DisclosureGroup(isExpanded: $shown.on) {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 240), alignment: .topLeading)], alignment: .leading, spacing: 8) {
                ForEach(crash.registers) { register in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text(register.name).foregroundStyle(.secondary).frame(width: 34, alignment: .trailing)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(register.value)
                            if let note = register.note {
                                Text(note).font(.callout).foregroundStyle(.secondary).lineLimit(2).help(note)
                            }
                        }
                    }.font(.body.monospaced()).textSelection(.enabled)
                }
            }.padding(.top, 10)
        } label: {
            Text("Registers of the crashed thread").font(.headline).accessibilityAddTraits(.isHeader)
        }.card(padding: 14).help(shown.on ? "" : "Show the values that macOS recorded when the thread stopped")
    }
}
