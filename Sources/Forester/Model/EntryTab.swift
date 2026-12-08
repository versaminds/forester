// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// Copyright © 2026 VersaMinds

import AppKit
import LDAPKit
import Observation

/// One entry open in the detail column, beside others: what it shows and
/// where Back and Forward go from it.
@MainActor @Observable
final class EntryTab: Identifiable {
    let id = UUID()
    let inspector = InspectorModel()
    var selectedDN: String?
    var backStack: [String] = []
    var forwardStack: [String] = []

    /// The tab's name: the entry's, or its DN's while it loads.
    var title: String {
        if let entry = inspector.entry {
            if entry.dn.isEmpty { return "Root DSE" }
            return entry.string("displayName") ?? entry.string("cn") ?? DN.displayName(entry.dn)
        }
        guard let dn = selectedDN else { return "No Entry" }
        return dn.isEmpty ? "Root DSE" : DN.displayName(dn)
    }

    /// The click being handled was made with ⌘ held: a link then opens in a
    /// new tab. Only a click: a key or a change finishing later never does.
    static func commandClick() -> Bool {
        guard let event = NSApp.currentEvent,
              [.leftMouseDown, .leftMouseUp, .otherMouseDown, .otherMouseUp].contains(event.type) else { return false }
        return event.modifierFlags.contains(.command) || event.type == .otherMouseUp || event.type == .otherMouseDown
    }
}
