// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import PeachyMLSCore
import XCTest

@testable import PeachyMLS

/// THE SENT RECORD AND THE SEAL GATE through the wrapper the two Apple apps
/// link (docs/mls-core.md §The sent record, §The seal gate), on real copies.
///
/// `RedeliveryFixtureTests` and `SealGateFixtureTests` replay the rules
/// through the fixture door, which never touches the doors an app calls. This
/// runs those doors on the real core: a transcript message is sealed, the
/// delivery service's answer noted, the record read back; then a head reading
/// with its time is judged, and the gate asked. `mls/core/tests/redelivery.rs`
/// and `mls/core/tests/seal_gate.rs` hold the rules; this holds the binding:
/// each call reaches its C entry point, the record decodes, and the gate's
/// answer comes back as the enum.
final class SentRecordDoorsTests: XCTestCase {
    private let group = Data("peachy-swift-sent-record".utf8)
    private let frameID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
    /// A delivery-service time, in milliseconds: now, since the core dates a
    /// record by its own clock and ends it two weeks on.
    private let serverAt: Int64 = TestIssuer.now * 1000

    /// A transcript frame as the apps write one: `0xFF`, a version, a JSON
    /// object whose `i` is the frame's id.
    private func frame(_ id: String) throws -> Data {
        var out = Data([0xFF, 5])
        out.append(try JSONSerialization.data(withJSONObject: ["i": id, "t": "see you at eight"]))
        return out
    }

    private func head(of member: MLSClient) throws -> (epoch: UInt64, verifier: Data) {
        let key = try member.exportSecret(
            groupID: group, label: "peachy sealed-sender v1", context: group, length: 32
        )
        return (try member.epoch(groupID: group), Data(SHA256.hash(data: key)))
    }

    /// Ada founds the group and seats Bo at its head.
    private func pair() throws -> (ada: MLSClient, bo: MLSClient) {
        let issuer = try TestIssuer(seed: 97)
        let ada = try issuer.client(actorId: "actor-ada", deviceId: "device-ada", tag: 41)
        let bo = try issuer.client(actorId: "actor-bo", deviceId: "device-bo", tag: 42)
        try ada.createGroup(id: group)
        let add = try ada.addMember(groupID: group, keyPackage: try bo.generateKeyPackage())
        try ada.mergePendingCommit(groupID: group)
        let seated = try head(of: ada)
        _ = try bo.join(
            welcome: try XCTUnwrap(add.welcome), headEpoch: seated.epoch,
            headVerifier: seated.verifier)
        return (ada, bo)
    }

    private func record(_ member: MLSClient, _ id: String) throws -> [String: Any]? {
        guard let text = try member.sentRecord(groupID: group, frameID: id) else { return nil }
        return try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
            "the record is a JSON object")
    }

    private func number(_ record: [String: Any]?, _ key: String) -> Int64? {
        (record?[key] as? NSNumber)?.int64Value
    }

    /// Seal a message, note the answer, read the record.
    func testASealedMessageIsRecordedItsAnswerNotedAndTheRecordRead() throws {
        let (ada, _) = try pair()
        XCTAssertNil(try record(ada, frameID), "nothing sealed, nothing kept")

        // The seal writes the record itself.
        let epoch = try ada.epoch(groupID: group)
        _ = try ada.encrypt(groupID: group, plaintext: try frame(frameID), hint: .resendable)
        let sealed = try XCTUnwrap(try record(ada, frameID), "the seal wrote a record")
        XCTAssertEqual(number(sealed, "epoch"), Int64(epoch))
        XCTAssertEqual(sealed["state"] as? String, "unverified")
        XCTAssertTrue(sealed["serverAtMs"] is NSNull, "no answer yet")
        XCTAssertGreaterThan(try XCTUnwrap(number(sealed, "sealedAtMs")), 0)
        XCTAssertGreaterThan(
            try XCTUnwrap(number(sealed, "untilMs")), try XCTUnwrap(number(sealed, "sealedAtMs")))
        // The id is read in either case.
        XCTAssertNotNil(try record(ada, frameID.uppercased()))

        // The delivery service's answer: its receive time is kept.
        try ada.sentNoteAnswer(groupID: group, frameID: frameID, serverAtMs: serverAt, untilMs: 0)
        let answered = try XCTUnwrap(try record(ada, frameID))
        XCTAssertEqual(number(answered, "serverAtMs"), serverAt)
        XCTAssertEqual(number(answered, "epoch"), Int64(epoch))
        XCTAssertEqual(answered["state"] as? String, "unverified")
        // A retry's answer is the first envelope's again: the first time stands.
        try ada.sentNoteAnswer(
            groupID: group, frameID: frameID, serverAtMs: serverAt + 4_000_000, untilMs: 0)
        XCTAssertEqual(number(try record(ada, frameID), "serverAtMs"), serverAt)

        // Nothing is due while nothing is suspect, and judging at the
        // record's own epoch leaves it as it is.
        try ada.sentJudge(groupID: group, nowMs: serverAt + 1_000)
        XCTAssertEqual(try ada.sentDue(groupID: group, nowMs: serverAt + 1_000), [])
        XCTAssertNotNil(try record(ada, frameID))

        // Another hint, and a frame with no id, record nothing.
        let other = "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9"
        _ = try ada.encrypt(groupID: group, plaintext: try frame(other), hint: .implicit)
        _ = try ada.encrypt(groupID: group, plaintext: Data("no frame here".utf8), hint: .resendable)
        XCTAssertNil(try record(ada, other))

        // Deleted or expired here: the record goes; a second forget is nothing.
        try ada.sentForget(groupID: group, frameID: frameID)
        XCTAssertNil(try record(ada, frameID))
        try ada.sentForget(groupID: group, frameID: frameID)
    }

    /// A head reading with its time, judged, is what the gate answers from;
    /// a later read that listed no move of this head carries it forward.
    func testAJudgedReadingWithItsTimeLetsTheGateGoAndAnUnmovedHeadCarriesIt() throws {
        let (_, bo) = try pair()
        XCTAssertEqual(
            try bo.sealGate(groupID: group, nowMs: serverAt, mailboxQuiet: false), .readWanted,
            "nothing is known yet")
        XCTAssertThrowsError(
            try bo.recoveryNoteAsOf(groupID: group, asOfMs: serverAt), "no begin came first")
        XCTAssertFalse(
            try bo.sealGateNoteUnmoved(groupID: group, asOfMs: serverAt), "no reading to carry")

        let level = try head(of: bo)
        XCTAssertEqual(try bo.recoveryBegin(groupID: group), .readHead)
        try bo.recoveryNoteAsOf(groupID: group, asOfMs: serverAt)
        XCTAssertEqual(
            try bo.recoveryJudge(
                groupID: group, kind: .check, headEpoch: level.epoch,
                headVerifier: level.verifier, fresh: true, nowMs: 1_000),
            .inStep)
        XCTAssertEqual(try bo.sealGate(groupID: group, nowMs: serverAt + 1, mailboxQuiet: false), .go)
        XCTAssertEqual(
            try bo.sealGate(groupID: group, nowMs: serverAt + 120_000 - 1, mailboxQuiet: true), .go)
        XCTAssertEqual(
            try bo.sealGate(groupID: group, nowMs: serverAt + 120_000, mailboxQuiet: false),
            .readWanted, "two minutes old")

        XCTAssertTrue(try bo.sealGateNoteUnmoved(groupID: group, asOfMs: serverAt + 200_000))
        XCTAssertEqual(
            try bo.sealGate(groupID: group, nowMs: serverAt + 250_000, mailboxQuiet: false), .go)

        // A group with no copy here is nothing to judge.
        XCTAssertEqual(
            try bo.sealGate(groupID: Data("no-such-group".utf8), nowMs: serverAt, mailboxQuiet: false),
            .goUnverified)
        // The raw values are the header's.
        XCTAssertEqual(MLSClient.SealGate.go.rawValue, UInt32(PEACHY_MLS_SEAL_GATE_GO))
        XCTAssertEqual(MLSClient.SealGate.hold.rawValue, UInt32(PEACHY_MLS_SEAL_GATE_HOLD))
        XCTAssertEqual(MLSClient.SealGate.readWanted.rawValue, UInt32(PEACHY_MLS_SEAL_GATE_READ_WANTED))
    }
}
