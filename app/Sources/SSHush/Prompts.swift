// Small modal dialogs. Call on the main thread.

import AppKit

enum Prompts {
    static func message(title: String, message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }

    typealias Command = (label: String, command: String)

    /// A message with shell commands to run: each in its own selectable
    /// monospaced box, with a "Copy" button per command. `setup`: earlier
    /// steps some people need, shown first but collapsed behind a disclosure
    /// triangle. `icon`: an SF Symbol name to show instead of the app icon.
    static func instructions(title: String, message: String, commands: [Command],
                             setup: (title: String, intro: String?, commands: [Command])? = nil,
                             footnote: String? = nil, icon: String? = nil, startExpanded: Bool = false) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        if let icon, let image = NSImage(systemSymbolName: icon, accessibilityDescription: nil) {
            alert.icon = image.withSymbolConfiguration(.init(pointSize: 48, weight: .regular))
        }
        let copier = CommandCopier()
        let mono = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)

        // Label + command box + Copy, for each command; spacing between commands.
        func rows(_ list: [Command]) -> NSStackView {
            var views: [NSView] = []
            for item in list {
                let label = NSTextField(wrappingLabelWithString: item.label)
                label.font = .systemFont(ofSize: NSFont.smallSystemFontSize, weight: .medium)
                // One line: wrapping would break flags at their hyphens.
                let text = NSTextField(labelWithString: item.command)
                text.font = mono
                text.lineBreakMode = .byTruncatingMiddle
                text.isSelectable = true
                text.drawsBackground = true
                text.backgroundColor = .textBackgroundColor
                text.isBezeled = true
                text.bezelStyle = .roundedBezel
                let copy = NSButton(title: "Copy", target: copier, action: #selector(CommandCopier.copy(_:)))
                copy.tag = copier.commands.count
                copier.commands.append(item.command)
                copy.controlSize = .small
                copy.setContentHuggingPriority(.required, for: .horizontal)
                let row = NSStackView(views: [text, copy])
                row.alignment = .centerY
                row.spacing = 6
                let block = NSStackView(views: [label, row])
                block.orientation = .vertical
                block.alignment = .leading
                block.spacing = 4
                label.widthAnchor.constraint(equalTo: block.widthAnchor).isActive = true
                row.widthAnchor.constraint(equalTo: block.widthAnchor).isActive = true
                views.append(block)
            }
            let stack = NSStackView(views: views)
            stack.orientation = .vertical
            stack.alignment = .leading
            stack.spacing = 12
            for v in views { v.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true }
            return stack
        }

        var views: [NSView] = []
        let toggle = DisclosureToggle()
        if let setup {
            let triangle = NSButton(title: "", target: toggle, action: #selector(DisclosureToggle.toggled(_:)))
            triangle.bezelStyle = .disclosure
            triangle.setButtonType(.pushOnPushOff)
            triangle.state = startExpanded ? .on : .off
            let heading = NSButton(title: setup.title, target: toggle, action: #selector(DisclosureToggle.clickedTitle(_:)))
            heading.isBordered = false
            heading.font = .systemFont(ofSize: NSFont.systemFontSize, weight: .medium)
            let header = NSStackView(views: [triangle, heading])
            header.spacing = 4
            var inner: [NSView] = []
            if let intro = setup.intro {
                let text = NSTextField(wrappingLabelWithString: intro)
                text.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
                text.textColor = .secondaryLabelColor
                inner.append(text)
            }
            inner.append(rows(setup.commands))
            let body = NSStackView(views: inner)
            body.orientation = .vertical
            body.alignment = .leading
            body.spacing = 10
            body.edgeInsets = NSEdgeInsets(top: 2, left: 18, bottom: 6, right: 0)
            for v in inner { v.widthAnchor.constraint(equalTo: body.widthAnchor, constant: -18).isActive = true }
            body.isHidden = !startExpanded
            toggle.triangle = triangle
            toggle.body = body
            views += [header, body]
        }
        views.append(rows(commands))
        if let footnote {
            let note = NSTextField(wrappingLabelWithString: footnote)
            note.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
            note.textColor = .secondaryLabelColor
            views.append(note)
        }
        let stack = NSStackView(views: views)
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        let all = commands + (setup?.commands ?? [])
        let widest = all.map { ($0.command as NSString).size(withAttributes: [.font: mono]).width }.max() ?? 0
        let width = min(max(380, widest + 110), 640)
        stack.widthAnchor.constraint(equalToConstant: width).isActive = true
        // Everything full width but the disclosure header (index 0 with `setup`).
        for (i, v) in views.enumerated() where !(setup != nil && i == 0) {
            v.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        }

        func fit() {
            stack.translatesAutoresizingMaskIntoConstraints = false
            stack.layoutSubtreeIfNeeded()
            stack.frame = NSRect(origin: .zero, size: stack.fittingSize)
            stack.translatesAutoresizingMaskIntoConstraints = true
        }
        fit()
        alert.accessoryView = stack
        toggle.onChange = {
            fit()
            alert.layout()
        }
        NSApp.activate(ignoringOtherApps: true)
        withExtendedLifetime((copier, toggle)) { _ = alert.runModal() }
    }

    static func confirm(title: String, message: String, confirm: String, destructive: Bool = false) -> Bool {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        let button = alert.addButton(withTitle: confirm)
        button.hasDestructiveAction = destructive
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal() == .alertFirstButtonReturn
    }

    /// The user pressed Cancel in `waiting`.
    struct Cancelled: Error {}

    /// Runs `work` off the main thread behind a small window with a
    /// spinner, so network steps don't freeze the app. Throws `Cancelled` if
    /// the user gives up (the work still finishes in the background, unused).
    static func waiting<T>(_ title: String, _ message: String = "", _ work: @escaping () throws -> T) throws -> T {
        let box = WaitingBox<T>()
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "Cancel")
        let spinner = NSProgressIndicator(frame: NSRect(x: 0, y: 0, width: 260, height: 20))
        spinner.style = .bar
        spinner.isIndeterminate = true
        spinner.startAnimation(nil)
        alert.accessoryView = spinner
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = Result { try work() }
            // Runs inside the modal loop below: the main thread is in runModal until then.
            RunLoop.main.perform(inModes: [.modalPanel, .default]) {
                box.outcome = outcome
                NSApp.stopModal(withCode: .OK)
            }
        }
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .OK, let outcome = box.outcome else { throw Cancelled() }
        return try outcome.get()
    }

    /// Returns nil if cancelled; empty input uses the placeholder.
    static func text(title: String, message: String, placeholder: String, confirm: String) -> String? {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: confirm)
        alert.addButton(withTitle: "Cancel")
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = placeholder
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        let value = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        return value.isEmpty ? placeholder : value
    }

    /// Returns nil if cancelled. With `confirmTwice`, asks for the text twice
    /// and requires a match (for new passphrases).
    static func secureText(title: String, message: String, confirm: String, confirmTwice: Bool = false,
                           placeholder: String = "Passphrase") -> String? {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: confirm)
        alert.addButton(withTitle: "Cancel")

        let first = NSSecureTextField(frame: NSRect(x: 0, y: confirmTwice ? 30 : 0, width: 260, height: 24))
        first.placeholderString = placeholder
        let second = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        second.placeholderString = "Repeat \(placeholder.lowercased())"
        let stack = NSView(frame: NSRect(x: 0, y: 0, width: 260, height: confirmTwice ? 54 : 24))
        stack.addSubview(first)
        if confirmTwice { stack.addSubview(second) }
        alert.accessoryView = stack
        alert.window.initialFirstResponder = first

        NSApp.activate(ignoringOtherApps: true)
        while alert.runModal() == .alertFirstButtonReturn {
            let value = first.stringValue
            if value.isEmpty { continue }
            if confirmTwice && value != second.stringValue {
                alert.informativeText = "The passphrases didn't match. " + message
                second.stringValue = ""
                continue
            }
            return value
        }
        return nil
    }

    /// A YubiKey PIN, optionally with a "Save the PIN on this Mac" checkbox
    /// (`save`: its title and initial state) and a note under it that
    /// follows the checkbox (`note(checked)`). Nil if cancelled.
    static func pin(title: String, message: String, confirm: String,
                    save: (title: String, on: Bool)? = nil,
                    note: ((Bool) -> String)? = nil) -> (pin: String, save: Bool)? {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: confirm)
        alert.addButton(withTitle: "Cancel")

        let field = NSSecureTextField()
        field.placeholderString = "YubiKey PIN"
        var views: [NSView] = [field]
        let box = save.map { NSButton(checkboxWithTitle: $0.title, target: nil, action: nil) }
        let noteLabel = NSTextField(wrappingLabelWithString: "")
        noteLabel.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        noteLabel.textColor = .secondaryLabelColor
        let toggle = CheckboxObserver()
        if let box, let save {
            box.state = save.on ? .on : .off
            box.target = toggle
            box.action = #selector(CheckboxObserver.changed(_:))
            views.append(box)
        }
        if let note {
            noteLabel.stringValue = note(box?.state == .on)
            toggle.onChange = { noteLabel.stringValue = note(box?.state == .on) }
            views.append(noteLabel)
        }
        let stack = NSStackView(views: views)
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            stack.widthAnchor.constraint(equalToConstant: 300),
            field.widthAnchor.constraint(equalTo: stack.widthAnchor),
        ])
        // Only when it's in the stack: a constraint between views with no
        // common ancestor throws.
        if note != nil {
            noteLabel.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        }
        stack.layoutSubtreeIfNeeded()
        stack.frame = NSRect(origin: .zero, size: stack.fittingSize)
        stack.translatesAutoresizingMaskIntoConstraints = true
        alert.accessoryView = stack
        alert.window.initialFirstResponder = field

        NSApp.activate(ignoringOtherApps: true)
        return withExtendedLifetime(toggle) {
            while alert.runModal() == .alertFirstButtonReturn {
                let value = field.stringValue
                if value.isEmpty { continue }
                return (value, box?.state == .on)
            }
            return nil
        }
    }

    struct NewKey {
        enum Kind: Equatable {
            /// Ed25519, encrypted to this Mac; can be exported.
            case portable
            /// P-256 in the Secure Enclave; can never leave this Mac.
            case secureEnclave(everySignature: Bool)
            /// P-256 in Google Cloud KMS (software or HSM); never leaves Google.
            case googleCloud
        }
        var name: String
        var kind: Kind
    }

    /// "New SSH key": a name, and portable vs hardware-bound. Nil if cancelled.
    static func newKey() -> NewKey? {
        let alert = NSAlert()
        alert.messageText = "New SSH key"
        alert.informativeText = "A name to recognise it by, e.g. where you'll use it."
        alert.addButton(withTitle: "Create")
        alert.addButton(withTitle: "Cancel")

        let field = NSTextField()
        field.placeholderString = "Work laptop"
        let choice = RadioChoice()
        let portable = NSButton(radioButtonWithTitle: "Ed25519 (portable, can be exported)",
                                target: choice, action: #selector(RadioChoice.picked(_:)))
        let hardware = NSButton(radioButtonWithTitle: "Hardware-bound P-256 (can never leave this Mac)",
                                target: choice, action: #selector(RadioChoice.picked(_:)))
        let cloud = NSButton(radioButtonWithTitle: "Google Cloud KMS P-256 (software or HSM, in your project)",
                             target: choice, action: #selector(RadioChoice.picked(_:)))
        portable.state = .on
        let every = NSButton(checkboxWithTitle: "Ask for Touch ID on every signature", target: nil, action: nil)
        every.isEnabled = false
        let note = NSTextField(wrappingLabelWithString: """
            Ed25519 works everywhere and can be exported or backed up.
            A hardware-bound key is made in this Mac's Secure Enclave: nothing can copy it, but it can't be backed up \
            or moved, only replaced. Add a second key to important servers in case this Mac is lost.
            A Cloud KMS key is made in your Google Cloud project and never leaves Google; SSHush keeps a Google \
            sign-in to use it. It costs a little each month.
            """)
        note.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        note.textColor = .secondaryLabelColor
        choice.onChange = { every.isEnabled = hardware.state == .on }

        let indented = NSStackView(views: [every])
        indented.edgeInsets = NSEdgeInsets(top: 0, left: 18, bottom: 0, right: 0)
        let stack = NSStackView(views: [field, portable, hardware, indented, cloud, note])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 6
        stack.setCustomSpacing(10, after: field)
        stack.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            stack.widthAnchor.constraint(equalToConstant: 320),
            field.widthAnchor.constraint(equalTo: stack.widthAnchor),
            note.widthAnchor.constraint(equalTo: stack.widthAnchor),
        ])
        stack.layoutSubtreeIfNeeded()
        stack.frame = NSRect(origin: .zero, size: stack.fittingSize)
        stack.translatesAutoresizingMaskIntoConstraints = true
        alert.accessoryView = stack
        alert.window.initialFirstResponder = field

        NSApp.activate(ignoringOtherApps: true)
        // The buttons only hold their target weakly.
        let answer = withExtendedLifetime(choice) { alert.runModal() }
        guard answer == .alertFirstButtonReturn else { return nil }
        let typed = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = typed.isEmpty ? field.placeholderString ?? "SSH key" : typed
        let kind: NewKey.Kind = hardware.state == .on ? .secureEnclave(everySignature: every.state == .on)
            : cloud.state == .on ? .googleCloud : .portable
        return NewKey(name: name, kind: kind)
    }

    enum ImportSource { case file, copied, cancel }

    /// First step of "Import from Another Mac": this Mac's code to paste on
    /// the other Mac (with Copy), then where the file is.
    static func importFromMac(code: String, hasCopiedFile: Bool) -> ImportSource {
        let alert = NSAlert()
        alert.messageText = "Import from Another Mac"
        alert.informativeText = "On the other Mac, open SSHush → Keys → Move to Another Mac…, choose the keys, and paste this Mac's code. Only this Mac can open the file it makes.\n\nThen bring the file here, or copy its text (Universal Clipboard works)."
        let field = NSTextField(labelWithString: code)
        field.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        field.lineBreakMode = .byTruncatingMiddle
        field.isSelectable = true
        field.drawsBackground = true
        field.backgroundColor = .textBackgroundColor
        field.isBezeled = true
        field.bezelStyle = .roundedBezel
        let copier = CommandCopier()
        copier.commands = [code]
        let copy = NSButton(title: "Copy Code", target: copier, action: #selector(CommandCopier.copy(_:)))
        copy.controlSize = .small
        copy.setContentHuggingPriority(.required, for: .horizontal)
        let row = NSStackView(views: [field, copy])
        row.alignment = .centerY
        row.spacing = 6
        row.frame = NSRect(x: 0, y: 0, width: 360, height: 24)
        alert.accessoryView = row
        alert.addButton(withTitle: "Choose File…")
        if hasCopiedFile { alert.addButton(withTitle: "Use Copied Text") }
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        let response = withExtendedLifetime(copier) { alert.runModal() }
        switch response {
        case .alertFirstButtonReturn: return .file
        case .alertSecondButtonReturn: return hasCopiedFile ? .copied : .cancel
        default: return .cancel
        }
    }

    /// A pop-up menu of `options`; returns the chosen index, or nil if cancelled.
    static func choose(title: String, message: String, options: [String], confirm: String) -> Int? {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: confirm)
        alert.addButton(withTitle: "Cancel")
        let popup = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 320, height: 26), pullsDown: false)
        popup.addItems(withTitles: options)
        alert.accessoryView = popup
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        return popup.indexOfSelectedItem
    }
}

/// Copies `commands[sender.tag]` to the clipboard.
private final class CommandCopier: NSObject {
    var commands: [String] = []
    @objc func copy(_ sender: NSButton) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(commands[sender.tag], forType: .string)
        sender.title = "Copied"
    }
}

/// Shows or hides a collapsible section (triangle or its title).
private final class DisclosureToggle: NSObject {
    weak var triangle: NSButton?
    weak var body: NSView?
    var onChange: () -> Void = {}
    @objc func toggled(_ sender: NSButton) {
        body?.isHidden = sender.state == .off
        onChange()
    }
    @objc func clickedTitle(_: NSButton) {
        guard let triangle else { return }
        triangle.state = triangle.state == .on ? .off : .on
        toggled(triangle)
    }
}

/// Reports a checkbox change (buttons hold their target weakly).
private final class CheckboxObserver: NSObject {
    var onChange: () -> Void = {}
    @objc func changed(_: NSButton) { onChange() }
}

/// Groups radio buttons (same superview + same action) and reports changes.
/// Carries `Prompts.waiting`'s result from the worker into the modal loop.
private final class WaitingBox<T> {
    var outcome: Result<T, Error>?
}

private final class RadioChoice: NSObject {
    var onChange: () -> Void = {}
    @objc func picked(_: NSButton) { onChange() }
}
