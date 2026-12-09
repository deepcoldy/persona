import XCTest

/// The bar over a chat pushed onto a place, and no band under any other pushed page (#26932). A chat pushed over the
/// Persona conversation (an Agent filed under a direction, picked in the drawer) keeps the bar with Assistant chosen and
/// the composer above it; the keyboard takes the bar away; Agents switches away and Assistant brings the chat back as it
/// was; Assistant chosen again goes back to the conversation. A space's home, which holds a composer, keeps the bar
/// too, and so does a Feishu chat pushed over the Messages list, Messages chosen, whose second tap goes back to the
/// list. A page without a composer pushed over the conversation (a direction's page) has no bar and reaches the
/// screen's foot.
///
/// Against scripts/mock/mock_hub.py with MOCK_LEADERS=1 MOCK_DIRECTION_SESSIONS=1 MOCK_SPACES=1 (PERSONA_MOCK_HUB).
/// PERSONA_SHOTS keeps the pictures.
final class TabBarPushedPagesTests: XCTestCase {
    private var app: XCUIApplication!
    private var hub = ""

    override func setUpWithError() throws {
        continueAfterFailure = false
        guard UIDevice.current.userInterfaceIdiom == .phone else { throw XCTSkip("iPhone only") }
        hub = try UITestHub.url(flags: "MOCK_LEADERS=1 MOCK_DIRECTION_SESSIONS=1 MOCK_SPACES=1")
    }

    /// The first lead's row held open for this launch only (`DirectionRowsUITests.firstLeadOpen`).
    @MainActor private func launch(_ extra: [String] = []) {
        app = XCUIApplication()
        let pair = "persona://pair?url=" + hub.addingPercentEncoding(withAllowedCharacters: .alphanumerics)! + "&token=mock"
        app.launchArguments = ["-pairURL", pair, "-dev.openChat", "", "-app.navigation", "tabs", "-tab", "assistant",
                               "-newAssistant", "YES", "-assistant.manager", "{}", "-shell.tabs.noticeSeen", "YES",
                               "-probes", "YES", "-assistant.direction.open.lead0000-0000-4000-8000-000000000000", "YES"]
            + extra
        app.launchPinned(navigation: false)
    }

    @MainActor private func element(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }
    @MainActor private func settle() { usleep(1_500_000) }

    @MainActor private func shot(_ name: String) {
        let a = XCTAttachment(screenshot: app.screenshot())
        a.name = name
        a.lifetime = .keepAlways
        add(a)
        guard let dir = ProcessInfo.processInfo.environment["PERSONA_SHOTS"] else { return }
        try? app.screenshot().pngRepresentation
            .write(to: URL(fileURLWithPath: dir).appendingPathComponent("pushed-\(name).png"))
    }

    @MainActor private var drawerList: XCUIElement {
        let byID = app.collectionViews.matching(identifier: "assistant-sidebar").firstMatch
        if byID.exists { return byID }
        return app.collectionViews.containing(NSPredicate(format: "identifier BEGINSWITH 'sidebar-'")).firstMatch
    }

    /// Scrolls the drawer's lazy list until `e` is on screen.
    @MainActor private func reveal(_ e: XCUIElement) -> Bool {
        for round in 0..<16 {
            if e.exists && e.isHittable { return true }
            if round < 8 { drawerList.swipeUp(velocity: .slow) } else { drawerList.swipeDown(velocity: .slow) }
            usleep(400_000)
        }
        return e.exists && e.isHittable
    }

    /// The drawer out with the first lead's row open (「Persona 产品」, which the mock files sessions under).
    @MainActor private func openFirstLead() {
        let menu = element("assistant-sidebar-button")
        XCTAssertTrue(menu.waitForExistence(timeout: 20), "no ☰ on the conversation:\n\(app.debugDescription)")
        settle()
        menu.tap()
        XCTAssertTrue(element("assistant-drawer-close").waitForExistence(timeout: 8), "the drawer did not open")
        let toggle = app.buttons.matching(identifier: "sidebar-direction-toggle")
            .matching(NSPredicate(format: "label BEGINSWITH %@", "Persona 产品")).firstMatch
        XCTAssertTrue(reveal(toggle), "no fold for Persona 产品:\n\(app.debugDescription)")
        if toggle.value as? String != "已展开" { toggle.tap() }
        settle()
    }

    @MainActor func testAChatPushedOverTheConversationKeepsTheBar() throws {
        launch()
        openFirstLead()
        let row = app.buttons.matching(identifier: "sidebar-direction-filed").firstMatch
        XCTAssertTrue(reveal(row), "no session filed under the direction:\n\(app.debugDescription)")
        row.tap()
        let composer = element("shell-composer-field")
        XCTAssertTrue(composer.waitForExistence(timeout: 15), "the chat never came up:\n\(app.shellTrace)")
        settle()
        // Photographed before it is asserted, so the before half of a before/after pair (no bar) takes it too.
        shot("1-chat")

        let bar = element("shell-tab-bar")
        XCTAssertTrue(bar.exists, "a chat pushed over the conversation has no bar:\n\(app.debugDescription)")
        XCTAssertEqual(app.shellShown?.chatRoot, false, "the chat is not pushed over the conversation:\n\(app.shellTrace)")
        XCTAssertTrue(element("shell-tab-assistant").isSelected, "Assistant is not the chosen place over its chat")
        XCTAssertLessThanOrEqual(composer.frame.maxY, bar.frame.minY + 1,
                                 "the bar covers the composer: composer \(composer.frame), bar \(bar.frame)")
        // No room left over: the composer stands right on the bar, not over a band.
        XCTAssertGreaterThanOrEqual(composer.frame.maxY, bar.frame.minY - 30,
                                    "a band between the composer and the bar: composer \(composer.frame), bar \(bar.frame)")

        // The keyboard takes the bar away and gives its room to the composer.
        composer.tap()
        XCTAssertTrue(app.keyboards.firstMatch.waitForExistence(timeout: 10), "no keyboard")
        settle()
        let tip = app.buttons.matching(NSPredicate(format: "label IN %@", ["Continue", "继续"])).firstMatch
        if tip.exists { tip.tap(); settle() }
        XCTAssertFalse(bar.exists, "the bar stayed over the keyboard")
        shot("2-keyboard")
        app.swipeDown(velocity: .slow)
        let dismiss = element("composer-page-dismiss-keyboard")
        if app.keyboards.firstMatch.exists, dismiss.exists { dismiss.tap() }
        XCTAssertTrue(bar.waitForExistence(timeout: 10), "the bar did not come back with the keyboard gone")
        settle()

        // Agents switches away; Assistant brings the chat back as it was.
        element("shell-tab-agents").tap()
        settle()
        XCTAssertEqual(app.shellShown?.selected, "agents", "Agents did not come to the front:\n\(app.shellTrace)")
        shot("3-agents")
        element("shell-tab-assistant").tap()
        settle()
        XCTAssertEqual(app.shellShown?.selected, "assistant")
        XCTAssertEqual(app.shellShown?.chatRoot, false, "the chat was not kept on the Assistant page:\n\(app.shellTrace)")
        XCTAssertTrue(bar.exists && composer.exists, "the chat or its bar did not come back")
        shot("4-back")

        // Assistant chosen again goes back to the conversation.
        element("shell-tab-assistant").tap()
        settle()
        XCTAssertEqual(app.shellShown?.chatRoot, true, "Assistant chosen again did not go back:\n\(app.shellTrace)")
        shot("5-conversation")
    }

    @MainActor func testAPushedPageWithoutAComposerReachesTheFoot() throws {
        launch()
        openFirstLead()
        let all = app.buttons.matching(identifier: "sidebar-direction-all").firstMatch
        XCTAssertTrue(reveal(all), "no All › under the direction:\n\(app.debugDescription)")
        all.tap()
        let page = element("direction-page")
        XCTAssertTrue(page.waitForExistence(timeout: 15), "the direction's page did not open:\n\(app.debugDescription)")
        settle()
        shot("6-page")
        XCTAssertFalse(element("shell-tab-bar").exists, "a pushed page without a composer has the bar")
        let foot = app.windows.firstMatch.frame.maxY
        XCTAssertGreaterThanOrEqual(page.frame.maxY, foot - 1,
                                    "the page stops short of the screen's foot: page \(page.frame), foot \(foot)")
    }

    /// A space's home holds a composer: the bar over it, Assistant chosen, as over a chat (#26932).
    @MainActor func testASpaceHomeKeepsTheBar() throws {
        launch()
        let menu = element("assistant-sidebar-button")
        XCTAssertTrue(menu.waitForExistence(timeout: 20), "no ☰ on the conversation:\n\(app.debugDescription)")
        settle()
        menu.tap()
        XCTAssertTrue(element("assistant-drawer-close").waitForExistence(timeout: 8), "the drawer did not open")
        let space = element("sidebar-space-qa-plain")
        XCTAssertTrue(reveal(space), "no space in the drawer:\n\(app.debugDescription)")
        if space.value as? String != "已展开" { space.tap(); settle() }
        let home = element("sidebar-space-home-qa-plain")
        XCTAssertTrue(reveal(home), "no way to the space's home:\n\(app.debugDescription)")
        home.tap()
        settle()
        settle()
        shot("7-space-home")
        let bar = element("shell-tab-bar")
        XCTAssertTrue(bar.waitForExistence(timeout: 10), "a space's home has no bar:\n\(app.debugDescription)")
        XCTAssertEqual(app.shellShown?.chatRoot, false, "the home is not pushed over the conversation:\n\(app.shellTrace)")
        XCTAssertTrue(element("shell-tab-assistant").isSelected, "Assistant is not the chosen place over a space's home")
    }

    /// A Feishu chat pushed over the Messages list keeps the bar, Messages chosen; Messages chosen again is the list.
    @MainActor func testAFeishuChatPushedOverMessagesKeepsTheBar() throws {
        launch(["-messages.home.enabled", "YES", "-larkTop", "NO"])
        let messages = element("shell-tab-messages")
        XCTAssertTrue(messages.waitForExistence(timeout: 20), "no Messages on the bar:\n\(app.debugDescription)")
        settle()
        messages.tap()
        let row = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'feishu-chat-'")).firstMatch
        XCTAssertTrue(row.waitForExistence(timeout: 20), "no Feishu chat in Messages:\n\(app.debugDescription)")
        settle()
        row.tap()
        settle()
        settle()
        shot("8-feishu-chat")
        let bar = element("shell-tab-bar")
        XCTAssertTrue(bar.exists, "a Feishu chat pushed over Messages has no bar:\n\(app.debugDescription)")
        XCTAssertTrue(messages.isSelected, "Messages is not the chosen place over its chat")
        XCTAssertFalse(row.isHittable, "the chat did not open over the list")
        messages.tap()
        settle()
        XCTAssertTrue(row.waitForExistence(timeout: 10) && row.isHittable, "Messages chosen again did not go back to the list")
        shot("9-messages-list")
    }
}
