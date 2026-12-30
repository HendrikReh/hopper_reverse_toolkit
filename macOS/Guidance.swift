import Foundation

/// The words behind every help icon. The popovers and the guide window share this text.
enum HelpTopic: String, CaseIterable, Identifiable, Sendable {
    case start, reports, results, confidence, limits
    case evidence, crash, compare, notes, verification, ask, identity, shortcuts

    struct Item: Sendable {
        let term, text: String

        init(_ term: String, _ text: String) {
            self.term = term
            self.text = text
        }
    }

    var id: String { rawValue }

    var title: String {
        switch self {
        case .start: "Getting started"
        case .reports: "Reports and slices"
        case .results: "Possible results"
        case .confidence: "Confidence of a finding"
        case .limits: "Limits of the analysis"
        case .evidence: "Evidence steps"
        case .crash: "Crash reports"
        case .compare: "Compare"
        case .notes: "Notes"
        case .verification: "Verification"
        case .ask: "Ask About This"
        case .identity: "Report identity"
        case .shortcuts: "Keyboard shortcuts"
        }
    }

    var icon: String {
        switch self {
        case .start: "flag"
        case .reports: "sidebar.leading"
        case .results: "arrow.triangle.branch"
        case .confidence: "gauge.with.dots.needle.50percent"
        case .limits: "exclamationmark.triangle"
        case .evidence: "list.number"
        case .crash: "burst"
        case .compare: "rectangle.split.2x1"
        case .notes: "note.text"
        case .verification: "checkmark.seal"
        case .ask: "bubble.left.and.text.bubble.right"
        case .identity: "number"
        case .shortcuts: "keyboard"
        }
    }

    /// Also the tooltip of the help icon, so it has to answer the first question by itself.
    var summary: String {
        switch self {
        case .start: "Open a saved report, follow its evidence and check it against the original binary."
        case .reports: "Each row is one saved report about one place in a binary, grouped by slice."
        case .results: "Each row is one path through the code and the register values it produces."
        case .confidence: "Every finding says how well the evidence supports it."
        case .limits: "What could make the findings of this report wrong or incomplete."
        case .evidence: "The instructions or records that the findings rest on, numbered so you can cite them."
        case .crash: "Shows where a program was when it crashed and which of its instructions led there."
        case .compare: "Shows where two reports of the same kind agree and where they differ."
        case .notes: "Your own conclusions about this report. They stay in the workspace folder."
        case .verification: "Checks the saved evidence against the original binary."
        case .ask: "Shares the current report and prepares a prompt for your assistant."
        case .identity: "Which report this is and which exact code it describes."
        case .shortcuts: "Everything you do often works from the keyboard."
        }
    }

    var items: [Item] {
        switch self {
        case .start:
            [
                Item(
                    "Share an instruction",
                    "In Hopper, select an instruction. Under Scripts → Hopper Toolkit → More…, choose Ask About This… and select the manifest.json of your investigation. To look around first, create the StateUniversal example."
                ),
                Item(
                    "Read the findings",
                    "Findings lists the possible results, what was inferred and what stayed unresolved."),
                Item(
                    "Follow the evidence",
                    "Click a number such as #2 to see the instruction, address and bytes behind a finding."),
                Item(
                    "Verify the report",
                    "Choose Verify Binary… to check the evidence against the original file before you rely on it."),
                Item(
                    "Keep or share the answer",
                    "Write a note, copy a citation, export an HTML review or choose Ask About This… for your assistant."),
            ]
        case .reports:
            [
                Item("Row", "The address, the selected instruction and its possible values."),
                Item(
                    "Slice",
                    "The code for one architecture inside a Mach-O file. arm64e is arm64 with pointer authentication."),
                Item(
                    "Shared",
                    "The report that Hopper and connected assistants start from. Browsing another report does not change it."
                ),
                Item(
                    "Search",
                    "Finds addresses, results, instructions, slices and report IDs. Match in evidence means that only a supporting step matched."
                ),
            ]
        case .results:
            [
                Item(
                    "Path A, B, …",
                    "The values in one row belong together. Do not combine values from different rows."),
                Item("Condition", "Whether the selected condition is true or false on this path."),
                Item(
                    "When",
                    "What this path requires. 0x100000c10 bit 0 = 1 means that bit 0 of the value produced at that address is 1."
                ),
                Item("possibly …", "A nearby string that may name the condition. Treat it as a hint."),
                Item("#1, #2, …", "Evidence steps. Click one to see it in the inspector."),
            ]
        case .confidence:
            Confidence.allCases.map { Item($0.title, $0.meaning) }
        case .limits:
            [
                Item(
                    "Static analysis",
                    "The toolkit reads instructions and does not run the binary. A possible result may never occur."),
                Item("Opaque call", "A call whose effects the analysis could not follow."),
                Item("Alias", "A second pointer to the same memory. Writing through it can change a stored value."),
                Item(
                    "Incomplete analysis",
                    "If Hopper was still analyzing when you shared the report, share the instruction again."),
            ]
        case .evidence:
            [
                Item(
                    "Order",
                    "The selected instruction and its effects come first, then the instructions behind them."),
                Item("#1, #2, …", "Citations and connected assistants use the same numbers."),
                Item("A, B, …", "The paths in Findings that cite this step."),
                Item("Cited only", "Hides every step that no finding cites."),
                Item("Bytes", "The original instruction bytes in file order."),
                Item(
                    "Copy Citation",
                    "Copies the report ID, slice, step, address and bytes so someone else can check the claim."),
            ]
        case .crash:
            [
                Item(
                    "Where to look first",
                    "The frame closest to the crash or the exception in the program you chose. A place to start, not a proven cause."
                ),
                Item(
                    "Recorded by macOS",
                    "Backtraces, registers and messages come from the crash report. The binary cannot confirm them."),
                Item("Confirmed", "The instruction for this frame is in the program you chose. Click its number to inspect it."),
                Item(
                    "Can’t be checked",
                    "The frame is in another file or a system library, so there are no bytes to cite."),
                Item(
                    "Stopped on purpose",
                    "After an exception or a failed check, macOS ends the process. The crash address then shows the stop, not the problem."
                ),
                Item(
                    "Call before the return address",
                    "Every frame but the top one stores where to continue. The call just before it is the one that was running. If there is no call, the frame may be wrong."
                ),
                Item(
                    "Different build",
                    "The build ID in the crash report does not match the program you chose, so no addresses are shown."),
                Item(
                    "Before you share it",
                    "Messages, symbol names and register values can contain data from the app. Device and user identifiers are left out."
                ),
            ]
        case .compare:
            [
                Item("When to use it", "Compare the same code in two slices, in two builds or at two addresses."),
                Item(
                    "No differences",
                    "The reported observations match. This does not prove that the code behaves the same."),
                Item(
                    "Could not be matched",
                    "More than one source fits. Review these before you rely on the other differences."),
                Item("Save Comparison", "Writes the result to the comparisons folder of the workspace."),
            ]
        case .notes:
            [
                Item(
                    "Private",
                    "The HTML review and the MCP tools leave your notes out. Sending the whole folder includes them."
                ),
                Item("Insert Citation", "Adds the selected evidence step, so the note says what it is based on."),
                Item("Format", "One Markdown file of up to 64 KiB for each report."),
            ]
        case .verification:
            [
                Item("Not verified", "The saved report is intact, but it was not compared with the binary since you opened it."),
                Item(
                    "Verified",
                    "The slice, the bytes and the findings were reproduced. What macOS recorded in a crash report is not part of this."
                ),
                Item("Findings changed", "This is the right slice, but its saved evidence could not be reproduced."),
                Item("Can’t confirm", "The file is a different build, lacks the slice or changed after the check."),
                Item(
                    "Good to know",
                    "Verification never changes the saved evidence. The result lasts until you open another report."),
            ]
        case .ask:
            [
                Item("What it does", "Makes the current report the shared selection. The app itself sends nothing."),
                Item("Prompt", "Names this report, so it still works after the shared selection changes."),
                Item(
                    "What an assistant can read",
                    "New setup pins this report. Existing saved-only connections can read all reports in the workspace. Notes stay private."
                ),
                Item("First time", "Use the setup commands in the sheet. Review the report ID before registering a connection."),
            ]
        case .identity:
            [
                Item("Report ID", "A SHA-256 digest of the report. Any edit to the report changes it."),
                Item("Slice SHA-256", "Identifies the exact code that was analyzed."),
                Item("UUID", "The build identifier that the linker stored in the file."),
                Item("Image base", "Where the image started when the report was made."),
                Item("Preferred base", "Where the file asks to be loaded. Shown when the two differ."),
            ]
        case .shortcuts:
            [
                Item("⌘1 – ⌘4", "Findings, Evidence, Compare and Notes"),
                Item("↑ ↓", "Move through reports or evidence steps"),
                Item("⌘F", "Search reports"),
                Item("⌥⌘F", "Filter evidence"),
                Item("⇧⌘C", "Copy the citation of the selected step"),
                Item("⇧⌘B", "Verify against a binary"),
                Item("⇧⌘A", "Ask About This…"),
                Item("⌘S", "Save the note"),
                Item("⌘R", "Return to the shared selection"),
                Item("⌃⌘S", "Show or hide the sidebar"),
                Item("⌥⌘I", "Show or hide the inspector"),
                Item("⌘?", "Open this guide"),
            ]
        }
    }
}

extension Section {
    var icon: String {
        switch self {
        case .findings: "checklist"
        case .evidence: "list.number"
        case .compare: "rectangle.split.2x1"
        case .notes: "note.text"
        }
    }

    var tip: String {
        switch self {
        case .findings: "What the report found and how sure it is (⌘1)"
        case .evidence: "Every instruction or record behind the findings (⌘2)"
        case .compare: "Differences from another report of the same kind (⌘3)"
        case .notes: "Your private notes on this report (⌘4)"
        }
    }
}

extension Report {
    var icon: String {
        switch kind {
        case "decision", "branch": "arrow.triangle.branch"
        case "object": "shippingbox"
        case "crash": "burst"
        case "memory": "memorychip"
        case "call": "arrow.turn.down.right"
        case "authentication": "signature"
        case "function": "function"
        case "value": "arrow.left.to.line"
        default: "doc.text.magnifyingglass"
        }
    }

    /// What this kind of report answers.
    var purpose: String {
        switch kind {
        case "decision": "Which values does this comparison choose between?"
        case "branch": "What decides where this branch goes?"
        case "object": "Which sections, symbols and relocations does this object file contain?"
        case "crash": "Where was this program when it crashed, and what led there?"
        case "memory": "Which field or address does this load or store use?"
        case "call": "What does this call do and what can it return?"
        case "authentication": "How is this pointer signed or authenticated?"
        case "function": "What does this function call and return?"
        case "value": "Where does the value in this register come from?"
        default: "What did the toolkit find at this address?"
        }
    }
}
