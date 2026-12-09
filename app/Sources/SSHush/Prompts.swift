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
    static func secureText(title: String, message: String, confirm: String, confirmTwice: Bool = false) -> String? {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: confirm)
        alert.addButton(withTitle: "Cancel")

        let first = NSSecureTextField(frame: NSRect(x: 0, y: confirmTwice ? 30 : 0, width: 260, height: 24))
        first.placeholderString = "Passphrase"
        let second = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        second.placeholderString = "Repeat passphrase"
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

    struct NewKey {
        enum Kind: Equatable {
            /// Ed25519, encrypted to this Mac; can be exported.
            case portable
            /// P-256 in the Secure Enclave; can never leave this Mac.
            case secureEnclave(everySignature: Bool)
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
        portable.state = .on
        let every = NSButton(checkboxWithTitle: "Ask for Touch ID on every signature", target: nil, action: nil)
        every.isEnabled = false
        let note = NSTextField(wrappingLabelWithString: """
            Ed25519 works everywhere and can be exported or backed up.
            A hardware-bound key is made in this Mac's Secure Enclave: nothing can copy it, but it can't be backed up \
            or moved, only replaced. Add a second key to important servers in case this Mac is lost.
            """)
        note.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        note.textColor = .secondaryLabelColor
        choice.onChange = { every.isEnabled = hardware.state == .on }

        let indented = NSStackView(views: [every])
        indented.edgeInsets = NSEdgeInsets(top: 0, left: 18, bottom: 0, right: 0)
        let stack = NSStackView(views: [field, portable, hardware, indented, note])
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
        let kind: NewKey.Kind = hardware.state == .on ? .secureEnclave(everySignature: every.state == .on) : .portable
        return NewKey(name: name, kind: kind)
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

/// Groups radio buttons (same superview + same action) and reports changes.
private final class RadioChoice: NSObject {
    var onChange: () -> Void = {}
    @objc func picked(_: NSButton) { onChange() }
}
