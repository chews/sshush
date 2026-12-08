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
}
