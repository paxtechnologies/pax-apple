// SPDX-License-Identifier: GPL-3.0-only
import Foundation

/// v0.8.34 (Ruben, 28 Oct 2026): Pax.app was deleted (e.g. by a cleaner app) together with its
/// preferences, but pax-guard (root, /Library/PaxGuard) is still protecting the Mac. The reinstalled
/// app has no saved device, so it used to offer set-up and fail with PAX-MAC-002 on the Standard
/// account. Instead it asks pax-guard first and reconnects to the protection that is already there.
/// This gives nothing away: it only brings back Home and the turn-off wait.
public enum GuardReconnect {
    public enum Decision: Equatable, Sendable {
        /// Nothing to do: the app knows its device, or pax-guard isn't protecting this Mac.
        case none
        /// pax-guard holds this Mac's key itself: restore deviceID "local" and open on Home.
        case reconnectLocal
        /// pax-guard protects this Mac with the key on the Pax server: don't guess an ID,
        /// show `serverMessage` instead of set-up.
        case protectedByServer
        /// v0.8.39 (T0031): pax-guard is running, but this Mac is provably NOT protected (an
        /// earlier set-up stopped and its undo left the guard behind). Show "Set-up didn't
        /// finish" with Finish set-up; the installer replaces the leftover guard.
        case unfinishedSetUp
    }

    /// The device ID the app keeps for a Mac whose key pax-guard holds.
    public static let localDeviceID = "local"

    public static let serverMessage = "Pax is still protecting this Mac. Open the Pax account you set it up with, or contact hello@paxpeace.com."

    /// - Parameters:
    ///   - savedDeviceID: the app's saved pax.mac.deviceID (nil after the preferences were wiped).
    ///   - guardEscrowMode: pax-guard's `status` escrow_mode, or nil when pax-guard didn't answer.
    ///   - localEscrowHeld: pax-guard answered `escrow.status` with a device (no error).
    ///   - provablyUnprotected (v0.8.39): `UnfinishedSetUp.Proof.provablyUnprotected`, all three
    ///     checks positively proven. Anything else (false, a check that couldn't run) keeps the
    ///     0.8.34 behaviour, so a real protection is never mistaken for an unfinished set-up.
    public static func decide(savedDeviceID: String?, guardEscrowMode: String?,
                              localEscrowHeld: Bool, provablyUnprotected: Bool = false) -> Decision {
        if let id = savedDeviceID, !id.isEmpty { return .none }
        if guardEscrowMode != nil && provablyUnprotected { return .unfinishedSetUp }
        switch guardEscrowMode {
        case "local": return localEscrowHeld ? .reconnectLocal : .none
        case "server": return .protectedByServer
        default: return .none
        }
    }

    /// Set-up (and its PAX-MAC-002 administrator check) is only offered when this is `.none`,
    /// or (v0.8.39) `.unfinishedSetUp`, whose one action is to finish it.
    public static func offersSetUp(_ d: Decision) -> Bool { d == .none || d == .unfinishedSetUp }

    // v0.8.39 wording (calm; no removal steps). Ruben approved "the app must not get stuck";
    // an in-app way to undo the leftover is NOT offered (his decision to make).
    public static let unfinishedTitle = "Set-up didn't finish"
    public static let unfinishedLine = "Pax started setting up this Mac but didn't finish, so this Mac isn't "
        + "protected yet. Your account can still make changes."
    public static let unfinishedAction = "Finish set-up"
    public static let unfinishedFootnote = "Finishing takes a few minutes and starts where it needs to."
}

/// v0.8.39 (T0031): positive proof that a Mac pax-guard is running on is NOT protected:
/// the current user is an administrator, there is no paxadmin account, and no Pax profile is
/// installed. Each check is `true` only on positive proof; one that can't run (or answers
/// something unexpected) is `nil`, which counts as protected (fail closed).
public enum UnfinishedSetUp {
    public struct Proof: Sendable, Equatable {
        public var userIsAdmin: Bool?
        public var paxAdminAbsent: Bool?
        public var paxProfileAbsent: Bool?
        public init(userIsAdmin: Bool?, paxAdminAbsent: Bool?, paxProfileAbsent: Bool?) {
            self.userIsAdmin = userIsAdmin
            self.paxAdminAbsent = paxAdminAbsent
            self.paxProfileAbsent = paxProfileAbsent
        }
        public var provablyUnprotected: Bool {
            userIsAdmin == true && paxAdminAbsent == true && paxProfileAbsent == true
        }
    }

    public static func checkMember(user: String) -> (String, [String]) {
        ("/usr/sbin/dseditgroup", ["-o", "checkmember", "-m", user, "admin"])
    }
    public static func readPaxAdmin() -> (String, [String]) {
        ("/usr/bin/dscl", [".", "-read", "/Users/paxadmin", "UniqueID"])
    }
    /// Lists device profiles without administrator rights.
    public static func listProfiles() -> (String, [String]) {
        ("/usr/sbin/system_profiler", ["SPConfigurationProfileDataType"])
    }
    /// Extra presence check only (may refuse without root): it can prove a profile IS there.
    public static func showProfiles() -> (String, [String]) {
        ("/usr/bin/profiles", ["show", "-type", "configuration"])
    }

    /// "yes alex is a member of admin" -> true; "no alex is NOT a member" -> false; else nil.
    public static func userIsAdmin(_ r: CommandResult?) -> Bool? {
        guard let r, r.exitCode == 0 else { return nil }
        let out = r.stdoutString
        if MacLockdownParse.isMemberYes(out) { return true }
        if MacLockdownParse.isMemberNo(out) { return false }
        return nil
    }

    /// Absent only when dscl answers "record not found"; a record (exit 0) is present.
    public static func paxAdminAbsent(_ r: CommandResult?) -> Bool? {
        guard let r else { return nil }
        if r.exitCode == 0 { return false }
        let text = r.stdoutString + String(decoding: r.stderr, as: UTF8.self)
        return (text.contains("eDSRecordNotFound") || text.contains("-14136")) ? true : nil
    }

    /// Any Pax profile named in either listing means present. Absent needs system_profiler to
    /// have answered (exit 0) without one.
    public static func paxProfileAbsent(systemProfiler: CommandResult?, profiles: CommandResult?) -> Bool? {
        func mentionsPax(_ r: CommandResult?) -> Bool {
            guard let r else { return false }
            let t = (r.stdoutString + String(decoding: r.stderr, as: UTF8.self)).lowercased()
            return t.contains("paxpeace") || t.contains("paxmobile") || t.contains("macos-selflock")
        }
        if mentionsPax(systemProfiler) || (profiles?.exitCode == 0 && mentionsPax(profiles)) { return false }
        guard let sp = systemProfiler, sp.exitCode == 0 else { return nil }
        return true
    }

    public static func check(user: String, runner: CommandRunner) async -> Proof {
        func run(_ c: (String, [String])) async -> CommandResult? {
            try? await runner.run(URL(fileURLWithPath: c.0), arguments: c.1, stdin: nil)
        }
        let admin = userIsAdmin(await run(checkMember(user: user)))
        let absent = paxAdminAbsent(await run(readPaxAdmin()))
        let profile = paxProfileAbsent(systemProfiler: await run(listProfiles()), profiles: await run(showProfiles()))
        return Proof(userIsAdmin: admin, paxAdminAbsent: absent, paxProfileAbsent: profile)
    }
}
