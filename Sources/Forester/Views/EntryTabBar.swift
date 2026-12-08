// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// Copyright © 2026 VersaMinds

import LDAPKit
import SwiftUI

/// The entries open side by side, above the one shown. Shown once there are
/// two: ⌘T, ⌘-clicking a link, or Open in New Tab in a list makes another.
struct EntryTabBar: View {
    let session: DirectorySession

    var body: some View {
        HStack(spacing: 0) {
            ForEach(session.tabs) { tab in
                EntryTabButton(session: session, tab: tab, isCurrent: tab.id == session.currentTabID)
                if tab.id != session.tabs.last?.id { Divider().frame(height: 16) }
            }
            Button { session.newTab() } label: {
                Image(systemName: "plus").frame(width: 26, height: 26).contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .help("New tab on this entry (⌘T)")
            .accessibilityLabel("New Tab")
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 3)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.bar)
        .overlay(alignment: .bottom) { Divider() }
    }
}

private struct EntryTabButton: View {
    let session: DirectorySession
    let tab: EntryTab
    let isCurrent: Bool
    @State private var hovering = false

    var body: some View {
        HStack(spacing: 5) {
            Button { session.closeTab(tab.id) } label: {
                Image(systemName: "xmark").font(.system(size: 9, weight: .semibold)).frame(width: 16, height: 16)
            }
            .buttonStyle(.borderless)
            .opacity(hovering || isCurrent ? 1 : 0)
            .help("Close tab (⇧⌘W)")
            .accessibilityLabel("Close \(tab.title)")
            Button { session.showTab(tab.id) } label: {
                HStack(spacing: 5) {
                    if let entry = tab.inspector.entry {
                        EntryIcon(kind: tab.inspector.kind, disabled: isDisabled(entry), size: 12)
                    }
                    Text(VisibleText.reveal(tab.title))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .foregroundStyle(isCurrent ? Color.primary : Color.secondary)
                    Spacer(minLength: 16)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(VisibleText.reveal(tab.title))
            .accessibilityAddTraits(isCurrent ? .isSelected : [])
        }
        .font(.callout.weight(isCurrent ? .semibold : .regular))
        .padding(.horizontal, 6)
        .frame(minWidth: 60, maxWidth: 220, minHeight: 26)
        .background(isCurrent ? AnyShapeStyle(.selection.opacity(0.18)) : AnyShapeStyle(.clear),
                    in: RoundedRectangle(cornerRadius: 6))
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .help(tab.selectedDN.map { $0.isEmpty ? "Root DSE" : $0 } ?? "")
        .contextMenu {
            Button("Close Tab") { session.closeTab(tab.id) }
            Button("Close Other Tabs") { session.closeOtherTabs(tab.id) }
            if let dn = tab.selectedDN {
                Divider()
                Button("Copy DN") { Pasteboard.copy(dn) }
            }
        }
    }
}
