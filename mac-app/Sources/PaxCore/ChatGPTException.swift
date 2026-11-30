// SPDX-License-Identifier: GPL-3.0-only
import Foundation

/// v0.8.39 (Ruben, 30 Nov 2026): the one named exception among the sites Pax always blocks.
/// ChatGPT and OpenAI stay blocked by default, because their agent mode is a browser inside a
/// browser that Pax can't filter. A user may allow them on their Mac, only after their full
/// turn-off wait with their trusted person told first; blocking them again is instant. It
/// covers exactly these domains and their subdomains (common/pax_restricted.py
/// CHATGPT_EXCEPTION_DOMAINS, checked by a test) and the ChatGPT app, nothing else. Mac only:
/// iPhone and iPad settings are fixed at set-up.
public enum ChatGPTException {
    public static let id = "chatgpt_openai"
    public static let title = "ChatGPT and OpenAI"
    public static let domains = ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"]

    /// One of the exception's own names (the same rule as pax_restricted.chatgpt_covers).
    public static func covers(_ name: String) -> Bool {
        let n = name.trimmingCharacters(in: CharacterSet(charactersIn: ". ")).lowercased()
        guard !n.isEmpty else { return false }
        return domains.contains { n == $0 || n.hasSuffix("." + $0) }
    }

    public enum State: Equatable, Sendable {
        case blocked
        /// Asked for: the trusted person is being told, or the turn-off wait is running.
        case waiting(BlocklistRequest)
        case allowed
    }

    /// Allowed only on an explicit true from whoever holds the setting; anything else is blocked.
    public static func state(allowed: Bool?, pending: BlocklistRequest?) -> State {
        if allowed == true { return .allowed }
        if let p = pending { return .waiting(p) }
        return .blocked
    }

    /// The server's category: enabled = blocked (the default).
    public static func state(category: PaxCategory?) -> State {
        guard let c = category else { return .blocked }
        if c.enabled == false { return .allowed }
        if let p = c.pending { return .waiting(p) }
        return .blocked
    }

    public static func stateLabel(_ s: State) -> String {
        switch s {
        case .blocked: return "Blocked"
        case .waiting: return "Waiting"
        case .allowed: return "Allowed"
        }
    }

    // Wording (calm; "turn-off wait", never "unlock").
    public static let blockedLine = "Pax blocks ChatGPT and OpenAI because their agent mode is a browser "
        + "inside a browser that Pax can't filter."
    public static let rule = "You can allow them on this Mac. It takes your full turn-off wait, and your "
        + "trusted person is told first. Blocking them again is instant."
    public static let macOnly = "This Mac only. iPhones and iPads keep them blocked."
    public static let allowButton = "Allow after my turn-off wait"
    public static let confirmTitle = "Allow ChatGPT and OpenAI?"
    public static let confirmStart = "Start my wait"
    public static let confirmKeep = "Keep them blocked"
    public static let notifying = "Pax is telling your trusted person first. The wait starts once they're told."
    public static func waitingLine(seconds: Int) -> String {
        "Allowed in \(TurnOffWait.countdown(seconds: seconds)). You can cancel any time before then."
    }
    public static let cancelButton = "I've changed my mind"
    public static let allowedLine = "Allowed on this Mac. Everything else Pax always blocks stays blocked."
    public static let blockButton = "Block again"
    public static let requestedNotice = "Your turn-off wait has started. ChatGPT and OpenAI stay blocked until it ends."
    public static let blockedNotice = "ChatGPT and OpenAI are blocked again."
    public static let keptNotice = "ChatGPT and OpenAI stay blocked."
    /// Blocked Sites › Allow a site, for one of these names.
    public static func exceptionNotice(seconds: Int) -> String {
        "ChatGPT and OpenAI will be allowed on this Mac in \(Countdown.string(seconds: seconds)). "
            + "You can cancel any time before then."
    }
}
