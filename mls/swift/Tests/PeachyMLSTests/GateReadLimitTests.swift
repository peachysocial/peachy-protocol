// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import XCTest

@testable import PeachyMLS

/// THE ONCE-A-MINUTE LIMIT, AS THE SEAL GATE'S HEAD READ KEEPS TO IT
/// (docs/mls-core.md §The seal gate). An app's gate read asks the core
/// `recoveryReadDue` for a group before each judge and judges only when it
/// answers true. This runs that sequence on the real core, where the limit
/// is decided: one judge a minute a group, each group its own minute, and a
/// read the limit refused judges nothing and leaves the kept reading alone.
final class GateReadLimitTests: XCTestCase {
    private let group = Data("peachy-swift-gate-read-limit".utf8)

    private func head(of member: MLSClient) throws -> (epoch: UInt64, verifier: Data) {
        let key = try member.exportSecret(
            groupID: group, label: "peachy sealed-sender v1", context: group, length: 32
        )
        return (try member.epoch(groupID: group), Data(SHA256.hash(data: key)))
    }

    func testAGateReadJudgesAGroupOnceAMinute() throws {
        let issuer = try TestIssuer(seed: 113)
        let ada = try issuer.client(actorId: "actor-ada", deviceId: "device-ada", tag: 61)
        let bo = try issuer.client(actorId: "actor-bo", deviceId: "device-bo", tag: 62)
        try ada.createGroup(id: group)
        let add = try ada.addMember(groupID: group, keyPackage: try bo.generateKeyPackage())
        try ada.mergePendingCommit(groupID: group)
        let seated = try head(of: ada)
        _ = try bo.join(
            welcome: try XCTUnwrap(add.welcome), headEpoch: seated.epoch,
            headVerifier: seated.verifier)
        // The server's clock, for the reading's own time; the device's, for
        // the limit.
        let server: Int64 = 1_800_000_000_000
        var judged = 0

        /// One group of the gate's read: the limit, then the begin, the
        /// read's time and the judge. Answers whether it was judged.
        func gateRead(_ head: (epoch: UInt64, verifier: Data), now: Int64) throws -> Bool {
            guard try bo.recoveryReadDue(groupID: group, sealedAhead: false, nowMs: now) else {
                return false
            }
            XCTAssertEqual(try bo.recoveryBegin(groupID: group), .readHead)
            try bo.recoveryNoteAsOf(groupID: group, asOfMs: server + now)
            _ = try bo.recoveryJudge(
                groupID: group, kind: .check, headEpoch: head.epoch, headVerifier: head.verifier,
                fresh: true, nowMs: now)
            judged += 1
            return true
        }

        XCTAssertTrue(try gateRead(seated, now: 1_000), "the first read judges")
        XCTAssertEqual(try bo.sealGate(groupID: group, nowMs: server + 2_000, mailboxQuiet: false), .go)

        // The group's head moves on without Bo, and reads thirty seconds
        // apart list it: inside the minute none of them judges, so the
        // reading the gate answers from is still the first.
        _ = try ada.selfUpdate(groupID: group)
        try ada.mergePendingCommit(groupID: group)
        let ahead = try head(of: ada)
        XCTAssertFalse(try gateRead(ahead, now: 1_001))
        XCTAssertFalse(try gateRead(ahead, now: 31_000))
        XCTAssertFalse(try gateRead(ahead, now: 60_999), "one millisecond short of the minute")
        XCTAssertEqual(judged, 1)
        XCTAssertEqual(
            try bo.sealGate(groupID: group, nowMs: server + 61_000, mailboxQuiet: true), .go,
            "nothing was judged, so nothing reads behind")

        // The minute is up: the next read judges, and the copy reads behind.
        XCTAssertTrue(try gateRead(ahead, now: 61_000))
        XCTAssertEqual(judged, 2)
        XCTAssertEqual(
            try bo.sealGate(groupID: group, nowMs: server + 62_000, mailboxQuiet: true), .hold)
        XCTAssertFalse(try gateRead(ahead, now: 62_000), "and its own minute begins")

        // Every group keeps its own minute.
        let other = Data("peachy-swift-gate-read-limit-other".utf8)
        XCTAssertTrue(try bo.recoveryReadDue(groupID: other, sealedAhead: false, nowMs: 62_001))
        XCTAssertFalse(try bo.recoveryReadDue(groupID: other, sealedAhead: false, nowMs: 62_002))
        XCTAssertFalse(try bo.recoveryReadDue(groupID: group, sealedAhead: false, nowMs: 62_003))
    }
}
