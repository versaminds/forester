// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// Copyright © 2026 VersaMinds

#if DEBUG
import AppKit
import LDAPKit

/// Entries open in tabs side by side, and a window that never grows past
/// the screen, against the test directory of TestDirectory/start.sh.
///   FORESTER_AUTOMATION_ONLY=tabs
@MainActor
enum TabChecks {
    static func run(_ model: AppModel, output: URL) async throws {
        let session = try await Automation.connectCorp(model)
        let window = try Automation.require(Automation.mainWindow())
        func expect(_ what: String, _ condition: Bool) throws {
            guard condition else { throw Automation.AutomationError("check failed (tabs): \(what)") }
            Automation.log("verified (tabs): \(what)")
        }
        func shows(_ dn: String) -> Bool { session.inspector.entry.map { DN.isSame($0.dn, dn) } == true }
        func waitShows(_ dn: String) async throws {
            try await Automation.waitFor("\(DN.displayName(dn)) shown") { shows(dn) && !session.inspector.loading }
        }
        let base = Automation.base
        // Any person still there: the parts before this one rename and delete.
        let people = try await session.run {
            try await $0.search(LDAPSearchRequest(base: "OU=Users,OU=Corp,\(base)", scope: .subtree,
                                                  filter: try LDAPFilter.parse("(objectClass=person)"), attributes: ["1.1"]))
        }
        let first = try Automation.require(people.entries.first?.dn)
        let second = "OU=Users,OU=Corp,\(base)"
        let third = "OU=Corp,\(base)"

        while session.tabs.count > 1 { session.closeTab() }
        session.open(first)
        try await waitShows(first)
        try await Automation.settle()
        try expect("with one entry open there is one tab and no tab bar",
                   session.tabs.count == 1 && !Automation.allViews(window).contains { $0.accessibilityLabel() == "New Tab" })

        session.openInNewTab(second)
        try await waitShows(second)
        let firstTab = session.tabs[0].id, secondTab = session.tabs[1].id
        try expect("Open in New Tab adds a tab after the current one and shows it",
                   session.tabs.count == 2 && session.currentTabID == secondTab && session.selectedDN.map { DN.isSame($0, second) } == true)
        try expect("the first tab still holds its own entry", session.tabs[0].inspector.entry.map { DN.isSame($0.dn, first) } == true)
        try expect("a new tab starts with no history of its own", !session.canGoBack && !session.canGoForward)

        session.open(third)
        try await waitShows(third)
        try expect("an entry opened in a tab is added to that tab's history", session.canGoBack)
        try await Automation.settle()
        try Automation.snapshot("tabs-01-two-tabs", output)

        let firstBack = session.tabs[0].backStack.last
        session.showTab(firstTab)
        try await Automation.settle(0.4)
        try expect("switching tabs shows that tab's entry", shows(first))
        if let firstBack {
            session.goBack()
            try await Automation.waitFor("first tab's back") { session.selectedDN == firstBack && !session.inspector.loading }
            try expect("Back in the first tab goes to its own last entry, not the other tab's", session.selectedDN == firstBack)
            session.goForward()
            try await waitShows(first)
        }
        try expect("switching tabs highlights its entry in the tree, when the tree has it",
                   session.tree.node(DN.normalized(first)) == nil || session.tree.selection == DN.normalized(first))

        session.showTab(offset: 1)
        try expect("the next tab is the second", session.currentTabID == secondTab && shows(third))
        session.goBack()
        try await waitShows(second)
        try expect("Back in the second tab goes to its own last entry", shows(second))

        session.newTab()
        try await waitShows(second)
        try expect("New Tab opens the same entry beside it", session.tabs.count == 3 && session.tabs[2].id == session.currentTabID)

        // A window with tabs and every inspector view must keep to the screen:
        // a column asking for more height than it has made the window taller
        // than the screen, with every column's top out of reach.
        window.setFrame(NSRect(x: 80, y: 80, width: 1440, height: 700), display: true)
        for tab in InspectorModel.Tab.allCases where tab != .permissions && tab != .replication {
            session.inspector.tab = tab
            try await Automation.settle(0.6)
            let screen = window.screen?.visibleFrame.height ?? 900
            try expect("the \(tab.label) view keeps the window \(Int(window.frame.height)) points tall, inside the screen (\(Int(screen))), and asks for no more than 400",
                       abs(window.frame.height - 700) < 1 && window.contentMinSize.height < 400 && window.minSize.height < 400)
        }
        session.inspector.tab = .overview

        session.closeTab()
        try expect("closing a tab shows the one beside it", session.tabs.count == 2 && session.currentTabID == secondTab)
        session.closeOtherTabs(firstTab)
        try await Automation.settle(0.4)
        try expect("Close Other Tabs leaves only the one chosen, shown", session.tabs.count == 1 && shows(first))
        session.closeTab()
        try expect("the last tab is never closed", session.tabs.count == 1)
        window.setFrame(NSRect(x: 80, y: 80, width: 1440, height: 880), display: true)
        try await Automation.settle()
    }
}
#endif
