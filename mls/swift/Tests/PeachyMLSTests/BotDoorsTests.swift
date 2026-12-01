// SPDX-License-Identifier: MIT
import Foundation
import XCTest

@testable import PeachyMLS

/// The bot doors (docs/mls-core.md §Bot doors), driven through the
/// Swift binding: a bot seated by `groupAddBotWithMeta`, read back by
/// `groupMemberKind`, and taken out by `groupRemoveWithMeta`, each one commit
/// carrying the group's state and the membership change together.
final class BotDoorsTests: XCTestCase {
    private let group = Data("11111111-1111-4111-8111-111111111111".utf8)

    private func meta(_ extra: String) -> Data {
        Data((#"{"v":1,"n":"Walk","adm":["actor-ada"],"pol":{"bot":"adm"}"# + extra + "}").utf8)
    }

    private var seated: Data {
        meta(#","bot":"member","bots":[{"a":"actor-bot","by":"actor-ada","at":1794400000,"o":"actor-bo","gr":[]}],"bat":1794400000"#)
    }

    func testABotIsSeatedReadAsABotAndRemoved() throws {
        let issuer = try TestIssuer(seed: 94)
        let ada = try issuer.client(actorId: "actor-ada", deviceId: "device-ada", tag: 31)
        let (bot, botToken) = try issuer.botClientAndToken(
            actorId: "actor-bot", deviceId: "device-bot", tag: 32)
        try ada.createGroup(id: group)
        _ = try ada.setGroupMeta(groupID: group, value: meta(""))
        try ada.mergePendingCommit(groupID: group)
        // No bot yet: nothing requires f1ab.
        XCTAssertFalse(try ada.groupRequiresBotAware(groupID: group))

        let seat = try ada.groupAddBotWithMeta(
            groupID: group, keyPackage: try bot.generateKeyPackage(), newMeta: seated)
        try ada.mergePendingCommit(groupID: group)
        _ = try bot.join(welcome: try XCTUnwrap(seat.welcome))
        // Every leaf lists f1ab, so the seating requires it.
        XCTAssertTrue(try ada.groupRequiresBotAware(groupID: group))
        XCTAssertThrowsError(try ada.groupRequiresBotAware(groupID: Data("44444444-4444-4444-8444-444444444444".utf8)))
        XCTAssertEqual(try ada.groupMeta(groupID: group), seated)

        let roster = try ada.roster(groupID: group)
        XCTAssertEqual(roster.count, 2)
        var botEntry: RosterEntry?
        for (position, entry) in roster.enumerated() {
            let kind = try ada.groupMemberKind(groupID: group, position: position)
            let credential = try ada.groupMemberCredential(groupID: group, position: position)
            // Both leaves are this core's, so both carry f1ab (a release's
            // leaf that lacks it is the core's and the compat harness's test).
            XCTAssertTrue(try ada.groupMemberSupportsBot(groupID: group, position: position))
            if case .success(let identity) = entry.identity, identity.actorId == "actor-bot" {
                // A pdc3 names no owner: a device takes it from GetBot.
                XCTAssertEqual(kind, MemberKind(kind: .bot, ownerKind: .none, owner: ""))
                // The bytes the bot presented.
                XCTAssertEqual(credential, botToken)
                botEntry = entry
            } else {
                XCTAssertEqual(kind, .person)
                XCTAssertTrue(credential.starts(with: Data("pdc1.".utf8)))
            }
        }
        XCTAssertThrowsError(try ada.groupMemberCredential(groupID: group, position: 2))
        XCTAssertThrowsError(try ada.groupMemberSupportsBot(groupID: group, position: 2))
        let leaf = try XCTUnwrap(botEntry)

        let stale = [LeafToRemove(leafIndex: leaf.leafIndex, expectedLeafKey: Data(repeating: 0, count: 32))]
        XCTAssertThrowsError(try ada.groupRemoveWithMeta(groupID: group, leaves: stale, newMeta: meta(#","bot":"member","bat":1794400000"#)))
        XCTAssertFalse(try ada.hasPendingCommit(groupID: group))

        let leaves = [LeafToRemove(leafIndex: leaf.leafIndex, expectedLeafKey: leaf.leafKey)]
        let removal = try ada.groupRemoveWithMeta(groupID: group, leaves: leaves, newMeta: meta(#","bot":"member","bat":1794400000"#))
        XCTAssertNil(removal.welcome)
        try ada.mergePendingCommit(groupID: group)
        XCTAssertEqual(try ada.roster(groupID: group).count, 1)
        XCTAssertEqual(try ada.groupMemberKind(groupID: group, position: 0), .person)
    }

    func testAPersonsKeyPackageIsNotSeatedAsABot() throws {
        let issuer = try TestIssuer(seed: 95)
        let ada = try issuer.client(actorId: "actor-ada", deviceId: "device-ada", tag: 33)
        let cy = try issuer.client(actorId: "actor-cy", deviceId: "device-cy", tag: 34)
        try ada.createGroup(id: group)
        _ = try ada.setGroupMeta(groupID: group, value: meta(""))
        try ada.mergePendingCommit(groupID: group)
        XCTAssertThrowsError(
            try ada.groupAddBotWithMeta(groupID: group, keyPackage: try cy.generateKeyPackage(), newMeta: seated))
        XCTAssertFalse(try ada.hasPendingCommit(groupID: group))
    }

    /// `refusedCommitter` (docs/bots.md §Stopping a bot), asked
    /// after `processCommit` threw: a commit that did not open names nobody,
    /// since its framing is anyone's to write, nor does one the door took.
    /// The positive answer needs a commit a member's own client refuses to
    /// build, so it is proved in the core (mls/core/tests/bot_doors.rs,
    /// `a_bots_refused_commit_names_the_bot`).
    func testARefusedCommitThatDidNotOpenNamesNoCommitter() throws {
        let issuer = try TestIssuer(seed: 96)
        let ada = try issuer.client(actorId: "actor-ada", deviceId: "device-ada", tag: 35)
        let (bot, _) = try issuer.botClientAndToken(
            actorId: "actor-bot", deviceId: "device-bot", tag: 36)
        try ada.createGroup(id: group)
        _ = try ada.setGroupMeta(groupID: group, value: meta(""))
        try ada.mergePendingCommit(groupID: group)
        let seat = try ada.groupAddBotWithMeta(
            groupID: group, keyPackage: try bot.generateKeyPackage(), newMeta: seated)
        try ada.mergePendingCommit(groupID: group)
        _ = try bot.join(welcome: try XCTUnwrap(seat.welcome))

        // The bot's own leaf update, the one commit a bot makes.
        let update = try bot.selfUpdate(groupID: group)
        try bot.mergePendingCommit(groupID: group)
        var tampered = update.commit
        tampered[tampered.index(before: tampered.endIndex)] ^= 0x01

        XCTAssertNil(try ada.refusedCommitter(groupID: group, message: update.commit))
        XCTAssertThrowsError(try ada.processCommit(groupID: group, message: tampered))
        XCTAssertNil(try ada.refusedCommitter(groupID: group, message: tampered))
        _ = try ada.processCommit(groupID: group, message: update.commit)
        XCTAssertNil(try ada.refusedCommitter(groupID: group, message: update.commit))
    }
}
