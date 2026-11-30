// SPDX-License-Identifier: GPL-3.0-only
import XCTest
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import PaxCore

/// v0.8.39: (A) T0031, a failed Mac set-up must never leave pax-guard behind silently, and the
/// app must not get stuck when it did; (B) the one named exception "ChatGPT and OpenAI".
final class V0839Tests: XCTestCase {
    let paths = MacLockdownPaths(guardSource: URL(fileURLWithPath: "/R/guard"),
                                 guardInstallScript: URL(fileURLWithPath: "/R/guard/pax-guard-install.sh"),
                                 configFile: URL(fileURLWithPath: "/tmp/p/config.json"),
                                 profileFile: URL(fileURLWithPath: "/tmp/p/Pax.mobileconfig"))

    func lockdown(_ world: LockdownWorld) -> MacLockdown {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [FakeEscrowProtocol.self]
        FakeEscrowProtocol.fail = false
        FakeEscrowProtocol.storedPassword = nil
        let escrow = EscrowClient(baseURL: URL(string: "http://pax.test/")!, token: "acct",
                                  session: URLSession(configuration: cfg))
        return MacLockdown(userName: "alex", escrow: escrow, plain: WorldPlainRunner(world: world),
                           makeRoot: { user, pw in WorldRootRunner(world: world, who: user, password: pw) },
                           verifyRetryDelayNanos: 1_000_000)
    }

    func protect(_ l: MacLockdown, _ world: LockdownWorld) async throws -> MacLockdownOutcome {
        try await l.protectThisMac(password: world.userPassword, deviceName: "Mac", paths: paths,
                                   profileIdentifier: "org.paxpeace.pax.macos-selflock.test",
                                   writeConfig: { _, _ in },
                                   waitForProfileApproval: { world.profileInstalled = true; return true },
                                   progress: { _ in })
    }

    func index(_ world: LockdownWorld, _ s: String) -> Int? { world.log.firstIndex { $0.contains(s) } }

    // MARK: A1 rollback removes the guard whenever its installer started, and checks it

    func testInstallerThatStartedTheGuardThenFailedIsRemoved() async {
        let world = LockdownWorld()
        world.installerFailsAfterStarting = true          // T0031: PAX-GUARD-005 after bootstrap
        do { _ = try await protect(lockdown(world), world); XCTFail("should throw") } catch {
            guard case .rolledBack(let step, let why) = error as? MacLockdownError else { return XCTFail("\(error)") }
            XCTAssertEqual(step, .installGuard)
            XCTAssertTrue(why.contains("PAX-GUARD-005"))
            XCTAssertEqual(PaxErrorClassifier.classify(error).code, "PAX-GUARD-005")
        }
        XCTAssertFalse(world.guardInstalled, "the guard must not be left running")
        let rb = index(world, "pax-rollback")!
        XCTAssertTrue(world.log[rb].contains("pax-uninstall-emergency.sh --user alex"))
        // The guard goes before the profile and paxadmin, and the user stays an administrator.
        XCTAssertLessThan(rb, index(world, "profiles remove")!)
        XCTAssertLessThan(rb, world.log.lastIndex { $0.contains("-deleteUser paxadmin") }!)
        XCTAssertTrue(world.admins.contains("alex"))
        XCTAssertFalse(world.admins.contains("paxadmin"))
        XCTAssertFalse(world.profileInstalled)
    }

    func testGuardStepIsMarkedBeforeTheInstallerRuns() async {
        let world = LockdownWorld()
        world.failAt = "pax-guard-install.sh"             // the runner itself reports failure
        do { _ = try await protect(lockdown(world), world); XCTFail("should throw") } catch {
            guard case .rolledBack(.installGuard, _) = error as? MacLockdownError else { return XCTFail("\(error)") }
        }
        XCTAssertNotNil(index(world, "pax-rollback"), "rollback must still remove (and check) the guard")
    }

    func testGuardLeftBehindFailsWithItsOwnCode() async {
        let world = LockdownWorld()
        world.installerFailsAfterStarting = true
        world.guardSticky = true
        do { _ = try await protect(lockdown(world), world); XCTFail("should throw") } catch {
            guard case .rollbackIncomplete(let step, let why, let left) = error as? MacLockdownError else {
                return XCTFail("\(error)")
            }
            XCTAssertEqual(step, .installGuard)
            XCTAssertTrue(why.contains("PAX-GUARD-005"))
            XCTAssertTrue(left.contains("background service loaded"), left)
            XCTAssertTrue(left.contains("hosts block present"), left)
            XCTAssertTrue(left.contains("uninstaller exit 1"), left)
            let coded = PaxErrorClassifier.classify(error)
            XCTAssertEqual(coded.code, "PAX-MAC-034")
            XCTAssertTrue(coded.technical.contains("still on this Mac"))
            let details = SupportDetails.text(error: coded, appVersion: "0.8.39", macOSVersion: "27.0", log: [])
            XCTAssertTrue(details.contains("Code: PAX-MAC-034"))
        }
        XCTAssertTrue(world.admins.contains("alex"), "the user always stays an administrator")
    }

    func testAnUnreadableCheckCountsAsLeftBehind() async {
        let world = LockdownWorld()
        world.installerFailsAfterStarting = true
        world.rollbackOutputUnreadable = true
        do { _ = try await protect(lockdown(world), world); XCTFail("should throw") } catch {
            XCTAssertEqual(PaxErrorClassifier.classify(error).code, "PAX-MAC-034")
        }
    }

    func testLaterStepFailureAlsoChecksTheGuard() async {
        let world = LockdownWorld()
        world.failAt = "-o edit -d alex"
        world.guardSticky = true
        do { _ = try await protect(lockdown(world), world); XCTFail("should throw") } catch {
            guard case .rollbackIncomplete = error as? MacLockdownError else {
                return XCTFail("\(error)")
            }
        }
    }

    func testNoGuardStepNoGuardCheck() async {
        let world = LockdownWorld()
        do {
            _ = try await lockdown(world).protectThisMac(
                password: world.userPassword, deviceName: "Mac", paths: paths,
                profileIdentifier: "org.paxpeace.pax.macos-selflock.test", writeConfig: { _, _ in },
                waitForProfileApproval: { false }, progress: { _ in })
            XCTFail("should throw")
        } catch {
            guard case .rolledBack = error as? MacLockdownError else { return XCTFail("\(error)") }
        }
        XCTAssertNil(index(world, "pax-rollback"))
    }

    func testSuccessDoesNotRollBack() async throws {
        let world = LockdownWorld()
        _ = try await protect(lockdown(world), world)
        XCTAssertTrue(world.guardInstalled)
        XCTAssertNil(index(world, "pax-rollback"))
    }

    func testGuardRemovalParser() {
        let all = MacLockdownParse.guardRemoval("x\nuninstaller: exit 0\nlabel: gone\nplist: gone\ndir: gone\nhosts: gone\n")
        XCTAssertTrue(all.removed)
        XCTAssertEqual(all.uninstaller, "exit 0")
        // osascript's do shell script answers with \r line endings.
        XCTAssertTrue(MacLockdownParse.guardRemoval("label: gone\rplist: gone\rdir: gone\rhosts: gone").removed)
        XCTAssertFalse(MacLockdownParse.guardRemoval("label: gone\nplist: gone\ndir: gone").removed)
        XCTAssertFalse(MacLockdownParse.guardRemoval("").removed)
        XCTAssertFalse(MacLockdownParse.guardRemoval("label: unknown\nplist: gone\ndir: gone\nhosts: gone").removed)
        XCTAssertFalse(MacLockdownParse.guardRemoval("label: gone\nlabel: loaded\nplist: gone\ndir: gone\nhosts: gone").removed)
        XCTAssertFalse(MacLockdownParse.guardRemoval("label: maybe\nplist: gone\ndir: gone\nhosts: gone").removed)
        let left = MacLockdownParse.guardRemoval("label: loaded\nplist: gone\ndir: present\nhosts: gone").leftovers
        XCTAssertEqual(left, ["background service loaded", "/Library/PaxGuard present"])
    }

    func testRollbackScriptUsesInstalledThenBundledUninstallerAndNoSecrets() {
        let (exe, args) = MacLockdownCommands.rollbackGuard(guardSource: "/Applications/Pax.app/Contents/Resources/guard",
                                                           user: "alex")
        XCTAssertEqual(exe, "/bin/bash")
        XCTAssertEqual(args.first, "-c")
        XCTAssertEqual(Array(args.suffix(5)), ["pax-rollback", "/Applications/Pax.app/Contents/Resources/guard",
                                               "/Library/PaxGuard/bin/pax-uninstall-emergency.sh", "--user", "alex"])
        let script = args[1]
        for needle in ["$src/pax-uninstall-emergency.sh", "$src/scripts/pax-uninstall-emergency.sh",
                       "could not find service", "org.paxpeace.pax-guard.plist", "/Library/PaxGuard",
                       "BEGIN PAX", "label: unknown", "hosts: unknown"] {
            XCTAssertTrue(script.contains(needle), needle)
        }
        XCTAssertFalse(script.contains("\n"), "one line, so osascript passes it as is")
        XCTAssertFalse(script.lowercased().contains("password"))
    }

    // MARK: A3 "Set-up didn't finish"

    func ok(_ out: String = "", err: String = "", code: Int32 = 0) -> CommandResult {
        CommandResult(exitCode: code, stdout: Data(out.utf8), stderr: Data(err.utf8))
    }

    func testProofNeedsPositiveAnswers() {
        XCTAssertEqual(UnfinishedSetUp.userIsAdmin(ok("yes alex is a member of admin\n")), true)
        XCTAssertEqual(UnfinishedSetUp.userIsAdmin(ok("no alex is NOT a member of admin\n")), false)
        XCTAssertNil(UnfinishedSetUp.userIsAdmin(ok("")))
        XCTAssertNil(UnfinishedSetUp.userIsAdmin(ok("yes", code: 1)))
        XCTAssertNil(UnfinishedSetUp.userIsAdmin(nil))

        XCTAssertEqual(UnfinishedSetUp.paxAdminAbsent(ok(err: "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)", code: 56)), true)
        XCTAssertEqual(UnfinishedSetUp.paxAdminAbsent(ok("UniqueID: 502")), false)
        XCTAssertNil(UnfinishedSetUp.paxAdminAbsent(ok(err: "permission denied", code: 1)))
        XCTAssertNil(UnfinishedSetUp.paxAdminAbsent(nil))

        XCTAssertEqual(UnfinishedSetUp.paxProfileAbsent(systemProfiler: ok(""), profiles: nil), true)
        XCTAssertEqual(UnfinishedSetUp.paxProfileAbsent(
            systemProfiler: ok("Configuration Profiles:\n  Wi-Fi: org.example.wifi\n"), profiles: ok(code: 1)), true)
        XCTAssertEqual(UnfinishedSetUp.paxProfileAbsent(
            systemProfiler: ok("Identifier: org.paxpeace.pax.macos-selflock.abc"), profiles: nil), false)
        XCTAssertEqual(UnfinishedSetUp.paxProfileAbsent(
            systemProfiler: ok(""), profiles: ok("profileIdentifier: org.paxpeace.pax.macos-selflock.abc")), false)
        XCTAssertNil(UnfinishedSetUp.paxProfileAbsent(systemProfiler: ok(code: 1), profiles: nil))
        XCTAssertNil(UnfinishedSetUp.paxProfileAbsent(systemProfiler: nil, profiles: nil))

        XCTAssertTrue(UnfinishedSetUp.Proof(userIsAdmin: true, paxAdminAbsent: true, paxProfileAbsent: true)
            .provablyUnprotected)
        for p in [UnfinishedSetUp.Proof(userIsAdmin: nil, paxAdminAbsent: true, paxProfileAbsent: true),
                  UnfinishedSetUp.Proof(userIsAdmin: false, paxAdminAbsent: true, paxProfileAbsent: true),
                  UnfinishedSetUp.Proof(userIsAdmin: true, paxAdminAbsent: nil, paxProfileAbsent: true),
                  UnfinishedSetUp.Proof(userIsAdmin: true, paxAdminAbsent: false, paxProfileAbsent: true),
                  UnfinishedSetUp.Proof(userIsAdmin: true, paxAdminAbsent: true, paxProfileAbsent: nil),
                  UnfinishedSetUp.Proof(userIsAdmin: true, paxAdminAbsent: true, paxProfileAbsent: false)] {
            XCTAssertFalse(p.provablyUnprotected, "\(p)")
        }
    }

    struct Answers: CommandRunner {
        let answers: [String: CommandResult]
        let throwsFor: Set<String>
        func run(_ executable: URL, arguments: [String], stdin: Data?) async throws -> CommandResult {
            if throwsFor.contains(executable.path) { throw URLError(.cannotFindHost) }
            return answers[executable.path] ?? CommandResult(exitCode: 1, stdout: Data(), stderr: Data())
        }
    }

    func testCheckRunsAllThreeAndFailsClosed() async {
        let t31: [String: CommandResult] = [
            "/usr/sbin/dseditgroup": ok("yes alex is a member of admin\n"),
            "/usr/bin/dscl": ok(err: "eDSRecordNotFound", code: 56),
            "/usr/sbin/system_profiler": ok(""),
            "/usr/bin/profiles": ok(code: 1),
        ]
        let yes = await UnfinishedSetUp.check(user: "alex", runner: Answers(answers: t31, throwsFor: []))
        XCTAssertTrue(yes.provablyUnprotected)
        let cantRun = await UnfinishedSetUp.check(user: "alex",
                                                  runner: Answers(answers: t31, throwsFor: ["/usr/sbin/system_profiler"]))
        XCTAssertFalse(cantRun.provablyUnprotected)
        // The v0.8.34 cleaner-app case: a Standard user on a protected Mac (paxadmin, profile).
        let protected: [String: CommandResult] = [
            "/usr/sbin/dseditgroup": ok("no alex is NOT a member of admin\n"),
            "/usr/bin/dscl": ok("UniqueID: 502\n"),
            "/usr/sbin/system_profiler": ok("org.paxpeace.pax.macos-selflock.abc"),
        ]
        let real = await UnfinishedSetUp.check(user: "alex", runner: Answers(answers: protected, throwsFor: []))
        XCTAssertFalse(real.provablyUnprotected)
    }

    func testDecisionOnlyWithProofAndAGuardThatAnswers() {
        typealias G = GuardReconnect
        XCTAssertEqual(G.decide(savedDeviceID: nil, guardEscrowMode: "server", localEscrowHeld: false,
                                provablyUnprotected: true), .unfinishedSetUp)
        XCTAssertEqual(G.decide(savedDeviceID: nil, guardEscrowMode: "local", localEscrowHeld: true,
                                provablyUnprotected: true), .unfinishedSetUp)
        XCTAssertEqual(G.decide(savedDeviceID: nil, guardEscrowMode: "local", localEscrowHeld: false,
                                provablyUnprotected: true), .unfinishedSetUp)
        // v0.8.34 behaviour unchanged without proof.
        XCTAssertEqual(G.decide(savedDeviceID: nil, guardEscrowMode: "server", localEscrowHeld: false,
                                provablyUnprotected: false), .protectedByServer)
        XCTAssertEqual(G.decide(savedDeviceID: nil, guardEscrowMode: "server", localEscrowHeld: false), .protectedByServer)
        XCTAssertEqual(G.decide(savedDeviceID: nil, guardEscrowMode: "local", localEscrowHeld: true), .reconnectLocal)
        // No guard answering, or the app knows its device: nothing changes.
        XCTAssertEqual(G.decide(savedDeviceID: nil, guardEscrowMode: nil, localEscrowHeld: false,
                                provablyUnprotected: true), G.Decision.none)
        XCTAssertEqual(G.decide(savedDeviceID: "dev1", guardEscrowMode: "server", localEscrowHeld: false,
                                provablyUnprotected: true), G.Decision.none)
        XCTAssertTrue(G.offersSetUp(.unfinishedSetUp))
        XCTAssertFalse(G.offersSetUp(.protectedByServer))
    }

    func testUnfinishedWordingIsCalmAndOffersNoRemoval() {
        let words = [GuardReconnect.unfinishedTitle, GuardReconnect.unfinishedLine,
                     GuardReconnect.unfinishedAction, GuardReconnect.unfinishedFootnote].joined(separator: " ")
        XCTAssertEqual(GuardReconnect.unfinishedTitle, "Set-up didn't finish")
        XCTAssertEqual(GuardReconnect.unfinishedAction, "Finish set-up")
        XCTAssertFalse(words.contains("still protecting"))
        for bad in ["remove", "uninstall", "unlock", "delete", "terminal", "sudo"] {
            XCTAssertFalse(words.lowercased().contains(bad), bad)
        }
    }

    func testMAC034IsInTheCatalogAndCalm() {
        let info = PaxErrorCatalog.info("PAX-MAC-034")
        XCTAssertEqual(info.code, "PAX-MAC-034")
        XCTAssertTrue(info.action.contains("Finish set-up"))
        for bad in ["uninstall", "sudo", "terminal", "unlock"] {
            XCTAssertFalse((info.message + info.action).lowercased().contains(bad), bad)
        }
    }

    // MARK: B ChatGPT and OpenAI

    func req(_ status: String = "pending", left: Int = 3600) -> BlocklistRequest {
        BlocklistRequest(request_id: "r1", action: "chatgpt_allow", domain: "chatgpt-openai",
                         display_domain: "ChatGPT and OpenAI", status: status, created_at: 0,
                         effective_at: left, seconds_remaining: left)
    }

    func testCoversExactlyTheseDomains() {
        for d in ["chatgpt.com", "www.chatgpt.com", "openai.com", "platform.openai.com", "chat.openai.com",
                  "cdn.oaistatic.com", "files.oaiusercontent.com", "ChatGPT.com."] {
            XCTAssertTrue(ChatGPTException.covers(d), d)
        }
        for d in ["manus.im", "notchatgpt.com", "chatgpt.com.example", "openai.co", "grok.com", "perplexity.ai",
                  "x.ai", "", "com"] {
            XCTAssertFalse(ChatGPTException.covers(d), d)
        }
        XCTAssertEqual(ChatGPTException.domains, ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"])
    }

    func testStateIsBlockedUnlessExplicitlyAllowed() {
        XCTAssertEqual(ChatGPTException.state(allowed: nil, pending: nil), .blocked)
        XCTAssertEqual(ChatGPTException.state(allowed: false, pending: nil), .blocked)
        XCTAssertEqual(ChatGPTException.state(allowed: false, pending: req()), .waiting(req()))
        XCTAssertEqual(ChatGPTException.state(allowed: true, pending: nil), .allowed)
        XCTAssertEqual(ChatGPTException.state(category: nil), .blocked)
        let blocked = PaxCategory(id: "chatgpt_openai", title: "ChatGPT and OpenAI", can_turn_off: true,
                                  enabled: true, pending: nil)
        let waiting = PaxCategory(id: "chatgpt_openai", title: "ChatGPT and OpenAI", can_turn_off: true,
                                  enabled: true, pending: req())
        let allowed = PaxCategory(id: "chatgpt_openai", title: "ChatGPT and OpenAI", can_turn_off: true,
                                  enabled: false, pending: nil)
        XCTAssertEqual(ChatGPTException.state(category: blocked), .blocked)
        XCTAssertEqual(ChatGPTException.state(category: waiting), .waiting(req()))
        XCTAssertEqual(ChatGPTException.state(category: allowed), .allowed)
        XCTAssertEqual(ChatGPTException.stateLabel(.waiting(req())), "Waiting")
    }

    func testGuardSettingsDecodeTheException() throws {
        let json = #"{"youtube_restricted":true,"chatgpt_openai":{"allowed":false,"local":true,"pending":{"request_id":"r1","action":"chatgpt_allow","domain":"chatgpt-openai","display_domain":"ChatGPT and OpenAI","status":"notifying","created_at":0,"effective_at":10,"seconds_remaining":10},"title":"ChatGPT and OpenAI"}}"#
        let s = try JSONDecoder().decode(GuardClient.Settings.self, from: Data(json.utf8))
        XCTAssertEqual(s.chatgpt_openai?.allowed, false)
        XCTAssertEqual(s.chatgpt_openai?.pending?.status, "notifying")
        let old = try JSONDecoder().decode(GuardClient.Settings.self, from: Data(#"{"youtube_restricted":true}"#.utf8))
        XCTAssertNil(old.chatgpt_openai)
    }

    func testExceptionWordingIsCalm() {
        let words = [ChatGPTException.blockedLine, ChatGPTException.rule, ChatGPTException.macOnly,
                     ChatGPTException.allowButton, ChatGPTException.confirmTitle, ChatGPTException.notifying,
                     ChatGPTException.waitingLine(seconds: 3 * 86_400), ChatGPTException.allowedLine,
                     ChatGPTException.requestedNotice, ChatGPTException.blockedNotice,
                     ChatGPTException.exceptionNotice(seconds: 3600)].joined(separator: " ")
        XCTAssertTrue(words.contains("turn-off wait"))
        XCTAssertTrue(words.contains("trusted person"))
        for bad in ["unlock", "porn", "explicit", "adult", "nsfw"] {
            XCTAssertFalse(words.lowercased().contains(bad), bad)
        }
    }
}
