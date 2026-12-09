import SwiftUI

/// The Tab Bar layout's room for the bar (#24480), kept by the pages the bar is drawn over instead of by the whole strip
/// of places (#26932). The bar is drawn on a place's root and over a page with a composer pushed onto the place (`ShellView.barShows`);
/// every other page pushed there has no bar and reaches the screen's foot. While the strip stood the room's height
/// shorter for every page, a pushed page without the bar stood over a bare band, the composer of a chat pushed over the
/// Persona conversation 86 pt above the foot.
///
/// Each page keeps its room from its first layout, as the strip did (#25538): nothing changes height while a page is
/// pushed, so a chat's composer never lays itself out for a height it is heading to. The keyboard still takes the room
/// back, since the bar goes away with it; that change comes with the keyboard, not under a push.
extension EnvironmentValues {
    /// The place of the shell's strip whose stack a page is in (`ShellState.page`: 0 Assistant, 1 Agents, 2 Messages);
    /// nil off the strip: More and the pins, which keep the room around their whole stack (`ShellView`), and the other
    /// layouts' pages.
    @Entry var shellPlace: Int?
    /// The bar's room in points: the bar's height in the Tab Bar layout with the keyboard down, else none.
    @Entry var shellBarRoom: CGFloat = 0
}

/// A place's root keeps the bar's room under itself: the Persona conversation, the Agents list, the Messages list.
struct ShellBarRoot: ViewModifier {
    @Environment(\.shellPlace) private var place
    @Environment(\.shellBarRoom) private var room

    func body(content: Content) -> some View {
        content.safeAreaInset(edge: .bottom, spacing: Theme.Space.flush) { ShellBarFloor(room: place == nil ? 0 : room) }
    }
}

/// A page pushed onto a place that holds a composer — a chat, a space's home — keeps the bar's room as the place's root
/// does, and tells the shell while it is on screen, so the bar is drawn over it with that place chosen
/// (`ShellView.composerPageInFront`, #26673, #26932): whichever page pushed it, the Agents list, the Persona
/// conversation (a card, a direction's Agent in the drawer), a page over either. Every other pushed page has no bar and
/// keeps no room. `on` false leaves a page as one of those (the new space form, under the same destination).
struct ShellBarPage: ViewModifier {
    var on = true
    @Environment(\.shell) private var shell
    @Environment(\.shellPlace) private var place
    @Environment(\.shellBarRoom) private var room

    func body(content: Content) -> some View {
        let place = on ? self.place : nil
        content
            .safeAreaInset(edge: .bottom, spacing: Theme.Space.flush) { ShellBarFloor(room: place == nil ? 0 : room) }
            .onAppear { if let place { shell?.barPageAppeared(on: place) } }
            .onDisappear { if let place { shell?.barPageGone(from: place) } }
    }
}

/// The room under a page: the page's own color down through the home indicator, under the bar the shell draws over it,
/// so nothing a list scrolls behind it shows there, as when the strip stood that much shorter. A safe-area inset of the
/// page itself, inside its stack: one around the stack never reached the composer, which each page hangs in a bottom
/// inset of its own (`ShellView.pages`).
private struct ShellBarFloor: View {
    let room: CGFloat

    var body: some View {
        Color.clear
            .frame(height: room)
            .background {
                if room > 0 { Theme.pageBackground.ignoresSafeArea(.container, edges: .bottom) }
            }
            .accessibilityHidden(true)
    }
}
