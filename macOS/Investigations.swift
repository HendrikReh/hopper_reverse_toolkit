import SwiftUI

@main
@MainActor
final class Investigations: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuItemValidation {
    private let model = Model()
    private var window: NSWindow!
    private var aboutWindow: NSWindow?
    private let help = Guide()
    private var guideWindow: NSWindow?

    static func main() {
        let delegate = Investigations()
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.mainMenu = makeMenu()
        model.openGuide = { [weak self] topic in self?.showGuide(topic) }
        NSApp.appearance = model.theme.appearance.flatMap(NSAppearance.init(named:))
        window = RootView.makeWindow(model)
        window.center()
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.setFrameAutosaveName("Investigation")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
        if let file = CommandLine.arguments.dropFirst().first, file.hasPrefix("/") {
            model.receive(URL(fileURLWithPath: file))
        }
    }

    private func makeMenu() -> NSMenu {
        let menu = NSMenu()
        func submenu(_ title: String, in parent: NSMenu? = nil) -> NSMenu {
            let item = (parent ?? menu).addItem(withTitle: title, action: nil, keyEquivalent: "")
            item.submenu = NSMenu(title: title)
            return item.submenu!
        }
        func add(
            _ title: String, _ action: Selector, _ key: String = "",
            _ modifiers: NSEvent.ModifierFlags = .command, to menu: NSMenu
        ) {
            let item = menu.addItem(withTitle: title, action: action, keyEquivalent: key)
            item.keyEquivalentModifierMask = modifiers
            item.target = self
        }

        let app = submenu("Hopper Investigations")
        add("About Hopper Investigations", #selector(about), to: app)
        add("Record Local Diagnostics", #selector(toggleDiagnostics), to: app)
        app.addItem(.separator())
        app.addItem(
            withTitle: "Hide Hopper Investigations", action: #selector(NSApp.hide(_:)), keyEquivalent: "h")
        app.addItem(
            withTitle: "Quit Hopper Investigations", action: #selector(NSApp.terminate(_:)), keyEquivalent: "q")

        let file = submenu("File")
        add("New Investigation…", #selector(newCase), "n", to: file)
        add("Open Investigation…", #selector(openCase), "o", to: file)
        add("Create StateUniversal Example…", #selector(example), to: file)
        file.addItem(.separator())
        add("Import Reports…", #selector(addReports), "i", to: file)
        add("Import Object Files…", #selector(objects), to: file)
        add("Explain Crash Report…", #selector(explainCrash), to: file)
        file.addItem(.separator())
        add("Reload Shared Selection", #selector(reload), "r", to: file)
        add("Save Note", #selector(save), "s", to: file)
        add("Export HTML Review", #selector(export), "e", to: file)
        add("Show in Finder", #selector(reveal), to: file)
        file.addItem(.separator())
        file.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")

        let edit = submenu("Edit")
        for (name, key) in [
            ("Undo", "z"), ("Redo", "Z"), ("Cut", "x"), ("Copy", "c"), ("Paste", "v"), ("Select All", "a"),
        ] {
            let selector = name == "Select All" ? "selectAll:" : name.lowercased() + ":"
            edit.addItem(withTitle: name, action: NSSelectorFromString(selector), keyEquivalent: key)
        }
        edit.addItem(.separator())
        add("Find Report", #selector(findReport), "f", to: edit)
        add("Filter Evidence", #selector(findEvidence), "f", [.command, .option], to: edit)

        let report = submenu("Report")
        for (index, tab) in Section.allCases.enumerated() {
            add(tab.rawValue, #selector(showTab), "\(index + 1)", to: report)
            report.items.last?.representedObject = tab.rawValue
        }
        report.addItem(.separator())
        add("Copy Citation", #selector(copyCitation), "c", [.command, .shift], to: report)
        add("Verify Binary…", #selector(verify), "b", [.command, .shift], to: report)
        add("Ask About This…", #selector(share), "a", [.command, .shift], to: report)

        let view = submenu("View")
        add("Show Sidebar", #selector(toggleReports), "s", [.command, .control], to: view)
        add("Show Inspector", #selector(toggleInspector), "i", [.command, .option], to: view)
        view.addItem(.separator())
        let appearance = submenu("Appearance", in: view)
        for theme in Theme.allCases {
            let title = theme == .system ? "Follow System Appearance" : theme.rawValue
            add(title, #selector(setTheme), to: appearance)
            appearance.items.last?.representedObject = theme.rawValue
        }

        let windows = submenu("Window")
        windows.addItem(
            withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windows.addItem(withTitle: "Zoom", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        NSApp.windowsMenu = windows

        let help = submenu("Help")
        add("Hopper Investigations Guide", #selector(openGuide), "?", to: help)
        for topic in [HelpTopic.start, .results, .shortcuts] {
            add(topic.title.capitalized, #selector(openTopic), to: help)
            help.items.last?.representedObject = topic.rawValue
        }
        help.addItem(.separator())
        add("Online Documentation", #selector(openDocumentation), to: help)
        NSApp.helpMenu = help
        return menu
    }

    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        let report = model.report != nil
        switch item.action {
        case #selector(about), #selector(openGuide), #selector(openTopic), #selector(openDocumentation): return true
        case #selector(toggleDiagnostics):
            item.state = UserDefaults.standard.bool(forKey: "localDiagnostics") ? .on : .off
            return true
        case #selector(setTheme):
            item.state = item.representedObject as? String == model.theme.rawValue ? .on : .off
            return true
        case #selector(showTab):
            item.state = report && item.representedObject as? String == model.tab.rawValue ? .on : .off
            return report
        case #selector(toggleReports):
            item.title = model.sidebar == .detailOnly ? "Show Sidebar" : "Hide Sidebar"
            return model.folder != nil
        case #selector(toggleInspector):
            item.title = model.inspector ? "Hide Inspector" : "Show Inspector"
            return report
        case #selector(findEvidence): return report
        case #selector(copyCitation): return model.step != nil
        case #selector(findReport), #selector(reveal): return model.folder != nil
        case #selector(save): return model.dirty && !model.busy
        case #selector(verify): return report && !model.busy
        case #selector(share): return model.canShare
        case #selector(addReports), #selector(reload), #selector(export):
            return model.folder != nil && !model.busy
        default: return !model.busy
        }
    }

    @objc func about() {
        if aboutWindow == nil {
            aboutWindow = About.makeWindow(python: model.engine.python)
            aboutWindow?.center()
        }
        aboutWindow?.makeKeyAndOrderFront(nil)
    }
    @objc func openGuide() { showGuide(help.topic) }
    @objc func openTopic(_ item: NSMenuItem) {
        if let topic = (item.representedObject as? String).flatMap(HelpTopic.init(rawValue:)) { showGuide(topic) }
    }
    @objc func openDocumentation() { NSWorkspace.shared.open(Guide.documentation) }
    private func showGuide(_ topic: HelpTopic) {
        help.topic = topic
        if guideWindow == nil {
            guideWindow = help.makeWindow()
            guideWindow?.center()
        }
        guideWindow?.makeKeyAndOrderFront(nil)
    }
    @objc func newCase() { model.create() }
    @objc func openCase() { model.chooseWorkspace() }
    @objc func example() { model.create(sample: true) }
    @objc func objects() { model.create(objectsOnly: true) }
    @objc func addReports() { model.addReports() }
    @objc func explainCrash() { model.explainCrash() }
    @objc func reload() { if let folder = model.folder { model.open(folder) } }
    @objc func save() { model.saveNote() }
    @objc func export() { model.exportHTML() }
    @objc func reveal() { model.reveal() }
    @objc func findReport() { model.find(.reports) }
    @objc func findEvidence() { model.find(.evidence) }
    @objc func copyCitation() { model.copyCitation() }
    @objc func verify() { model.verify() }
    @objc func share() { model.share() }
    @objc func toggleReports() { model.sidebar = model.sidebar == .detailOnly ? .all : .detailOnly }
    @objc func toggleDiagnostics() {
        let enabled = !UserDefaults.standard.bool(forKey: "localDiagnostics")
        UserDefaults.standard.set(enabled, forKey: "localDiagnostics")
        model.notify(enabled ? "Saving operation counts and timings locally" : "Local diagnostics stopped")
    }

    @objc func toggleInspector() { model.inspector.toggle() }
    @objc func showTab(_ item: NSMenuItem) {
        if let tab = (item.representedObject as? String).flatMap(Section.init(rawValue:)) { model.tab = tab }
    }
    @objc func setTheme(_ item: NSMenuItem) {
        if let theme = (item.representedObject as? String).flatMap(Theme.init(rawValue:)) { model.theme = theme }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if let file = urls.last { model.receive(file) }
        window?.makeKeyAndOrderFront(nil)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard !model.busy else { return .terminateCancel }
        // Saving finishes later. Leaving a clean or discarded draft answers at once.
        var answer: Bool?
        var waiting = false
        model.leave { ready in
            if waiting { sender.reply(toApplicationShouldTerminate: ready) } else { answer = ready }
        }
        if let answer { return answer ? .terminateNow : .terminateCancel }
        waiting = true
        return .terminateLater
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        NSApp.terminate(nil)
        return false
    }
}
