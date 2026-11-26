// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import PeachyMLSCore
import XCTest

@testable import PeachyMLS

/// The seal gate and the stuck rule, replayed through the C door from Swift.
///
/// `mls/fixtures/formats/seal-gate.json` pins what a device answers before a
/// person's send is sealed (`mls/core/src/seal_gate.rs`,
/// docs/mls-core.md §The seal gate), and two tables of
/// `mls/fixtures/formats/commit-refusal.json` pin the recovery driver's stuck
/// rule on evidence alone and the single-reading strand of a message sealed
/// ahead (`mls/core/src/recovery.rs`). The other replays are
/// `mls/core/tests/seal_gate.rs`, `mls/core/tests/recovery.rs`,
/// `mls/wasm/tests/node/seal-gate.test.mjs` and
/// the Android binding's `SealGateFixtureTest` (not in this repository).
final class SealGateFixtureTests: XCTestCase {
    private static func fixtureURL(_ name: String) -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // …/mls/swift/Tests/PeachyMLSTests
            .deletingLastPathComponent()  // …/mls/swift/Tests
            .deletingLastPathComponent()  // …/mls/swift
            .deletingLastPathComponent()  // …/mls
            .appendingPathComponent("fixtures/formats/\(name)")
    }

    private func root(_ name: String) throws -> [String: Any] {
        let url = Self.fixtureURL(name)
        guard let data = try? Data(contentsOf: url),
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw RulesFixture.Failure.fixtureUnreadable(url.path)
        }
        return root
    }

    func testEverySealGateCaseGetsTheAnswerItExpectsThroughTheCDoor() throws {
        let root = try root("seal-gate.json")
        XCTAssertEqual(root["gateFreshMs"] as? Int, 120_000)
        let all = try XCTUnwrap(root["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(all.count, 25, "the table has its cases")
        var failures: [String] = []
        for testCase in all {
            let id = testCase["id"] as? String ?? "<no id>"
            XCTAssertEqual(testCase["kind"] as? String, "seal_gate", "case \(id)")
            let expected = try XCTUnwrap(testCase["expect"] as? [String: Any])
            do {
                let text = try RulesFixture.evaluate(case: testCase)
                let verdict = try XCTUnwrap(
                    JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
                )
                if NSDictionary(dictionary: verdict) != NSDictionary(dictionary: expected) {
                    failures.append("  \(id)\n    expected \(expected)\n    actual   \(verdict)")
                }
            } catch {
                failures.append("  \(id)\n    refused: \(error)")
            }
        }
        XCTAssertTrue(
            failures.isEmpty,
            "\(failures.count) seal gate cases disagree:\n" + failures.joined(separator: "\n")
        )
    }

    /// A case the door cannot read is refused, never answered.
    func testASealGateCaseTheDoorCannotReadIsRefused() {
        let unreadable: [String: Any] = [
            "kind": "seal_gate", "reading": NSNull(), "nowMs": 1, "mailboxQuiet": false,
        ]
        XCTAssertThrowsError(try RulesFixture.evaluate(case: unreadable))
    }

    func testTheStuckRuleOnEvidenceAndSealedAheadReplayThroughTheCDoor() throws {
        let root = try root("commit-refusal.json")
        var failures: [String] = []
        for (table, atLeast) in [("stuckBehindOnEvidence", 12), ("sealedAhead", 10)] {
            let all = try XCTUnwrap(root[table] as? [[String: Any]])
            XCTAssertGreaterThanOrEqual(all.count, atLeast, "\(table) has its cases")
            for testCase in all {
                let name = testCase["name"] as? String ?? "<no name>"
                XCTAssertEqual(testCase["kind"] as? String, "stuck_behind", name)
                let events = try XCTUnwrap(testCase["events"] as? [[String: Any]])
                let text = try RulesFixture.evaluate(case: testCase)
                let verdict = try XCTUnwrap(
                    JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
                )
                let answers = try XCTUnwrap(verdict["events"] as? [[String: Any]])
                XCTAssertEqual(answers.count, events.count, name)
                for (index, (event, answer)) in zip(events, answers).enumerated() {
                    let want: [String: Any]
                    if event["clear"] as? Bool == true {
                        want = ["cleared": true]
                    } else if event["drainCompleteStartedAtMs"] != nil {
                        want = ["recheck": try XCTUnwrap(event["recheck"] as? Bool)]
                    } else {
                        let stuck = try XCTUnwrap(event["stuck"] as? Bool)
                        want = ["stuck": stuck, "strands": event["strands"] as? Bool ?? stuck]
                    }
                    if NSDictionary(dictionary: answer) != NSDictionary(dictionary: want) {
                        failures.append(
                            "  \(table): \(name) [\(index)]\n    expected \(want)\n    actual   \(answer)")
                    }
                }
            }
        }
        XCTAssertTrue(
            failures.isEmpty,
            "\(failures.count) events disagree:\n" + failures.joined(separator: "\n")
        )
    }

    /// The doors themselves, on two real clients: the judge keeps a reading
    /// with the time it was given, and the gate answers from it.
    func testTheGateAnswersFromTheReadingTheJudgeKept() throws {
        let group = Data("peachy-swift-seal-gate".utf8)
        func head(of member: MLSClient) throws -> (epoch: UInt64, verifier: Data) {
            let key = try member.exportSecret(
                groupID: group, label: "peachy sealed-sender v1", context: group, length: 32
            )
            return (try member.epoch(groupID: group), Data(SHA256.hash(data: key)))
        }
        let issuer = try TestIssuer(seed: 94)
        let ada = try issuer.client(actorId: "actor-ada", deviceId: "device-ada", tag: 33)
        let bo = try issuer.client(actorId: "actor-bo", deviceId: "device-bo", tag: 34)
        try ada.createGroup(id: group)
        let add = try ada.addMember(groupID: group, keyPackage: try bo.generateKeyPackage())
        try ada.mergePendingCommit(groupID: group)
        let seated = try head(of: ada)
        _ = try bo.join(
            welcome: try XCTUnwrap(add.welcome), headEpoch: seated.epoch,
            headVerifier: seated.verifier)
        let t: Int64 = 1_800_000_000_000
        func read(_ head: (epoch: UInt64, verifier: Data), asOf: Int64, now: Int64) throws
            -> MLSClient.RecoveryStep
        {
            XCTAssertEqual(try bo.recoveryBegin(groupID: group), .readHead)
            try bo.recoveryNoteAsOf(groupID: group, asOfMs: asOf)
            return try bo.recoveryJudge(
                groupID: group, kind: .check, headEpoch: head.epoch, headVerifier: head.verifier,
                fresh: true, nowMs: now)
        }

        XCTAssertEqual(try bo.sealGate(groupID: group, nowMs: t, mailboxQuiet: false), .readWanted)
        XCTAssertThrowsError(try bo.recoveryNoteAsOf(groupID: group, asOfMs: t))
        XCTAssertFalse(try bo.sealGateNoteUnmoved(groupID: group, asOfMs: t))

        XCTAssertEqual(try read(seated, asOf: t, now: 1_000), .inStep)
        XCTAssertEqual(try bo.sealGate(groupID: group, nowMs: t + 60_000, mailboxQuiet: false), .go)
        XCTAssertEqual(
            try bo.sealGate(groupID: group, nowMs: t + 120_000, mailboxQuiet: false), .readWanted)
        XCTAssertTrue(try bo.sealGateNoteUnmoved(groupID: group, asOfMs: t + 100_000))
        XCTAssertEqual(try bo.sealGate(groupID: group, nowMs: t + 120_000, mailboxQuiet: false), .go)

        _ = try ada.selfUpdate(groupID: group)
        try ada.mergePendingCommit(groupID: group)
        let ahead = try head(of: ada)
        XCTAssertEqual(try read(ahead, asOf: t + 200_000, now: 2_000), .behind)
        XCTAssertEqual(
            try bo.sealGate(groupID: group, nowMs: t + 201_000, mailboxQuiet: false), .goUnverified)
        XCTAssertEqual(try bo.sealGate(groupID: group, nowMs: t + 201_000, mailboxQuiet: true), .hold)
        _ = try bo.recoveryDrainComplete(startedAtMs: 1_500, evidence: true, nowMs: 2_100)
        XCTAssertEqual(
            try bo.sealGate(groupID: group, nowMs: t + 202_000, mailboxQuiet: false), .readWanted)
        XCTAssertEqual(try read(ahead, asOf: t + 203_000, now: 2_200), .behind)
        XCTAssertEqual(try bo.sealGate(groupID: group, nowMs: t + 204_000, mailboxQuiet: false), .hold)

        XCTAssertEqual(MLSClient.SealGate.allCases.count, 4)
        XCTAssertEqual(MLSClient.SealGate.go.rawValue, UInt32(PEACHY_MLS_SEAL_GATE_GO))
        XCTAssertEqual(
            MLSClient.SealGate.goUnverified.rawValue, UInt32(PEACHY_MLS_SEAL_GATE_GO_UNVERIFIED))
        XCTAssertEqual(MLSClient.SealGate.hold.rawValue, UInt32(PEACHY_MLS_SEAL_GATE_HOLD))
        XCTAssertEqual(
            MLSClient.SealGate.readWanted.rawValue, UInt32(PEACHY_MLS_SEAL_GATE_READ_WANTED))
    }
}
