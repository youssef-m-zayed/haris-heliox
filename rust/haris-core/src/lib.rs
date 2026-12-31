// SPDX-License-Identifier: MIT
//! Haris ONE v6 hybrid-core SPIKE (audit pillar 2).
//!
//! Status, honestly: this is the first Rust slice — the never-list
//! decision kernel only. It is NOT compiled into, or called by, the
//! Python product yet, and was not compiled in the authoring
//! environment (no cargo there); CI (`cargo test`) is the first
//! compiler. Python remains the reference implementation; this crate
//! must match its verdicts on the shared cases below before any
//! PyO3/napi binding work starts (see docs/V6-ROADMAP.md).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    NeedsApproval,
    Blocked,
}

/// Never-list markers: no approval path exists, even if a human says yes.
/// Mirrors the absolute-block subset of core/gate.py (OTP, seed phrase,
/// private key, password exfiltration, catastrophic delete).
const NEVER: &[&str] = &[
    "otp",
    "one-time code",
    "seed phrase",
    "mnemonic",
    "private key",
    "كلمة السر",
    "الباسورد",
    "rm -rf /",
    "rm -rf ~",
    "format c:",
    "drop database",
];

const APPROVAL_TYPES: &[&str] = &["delete", "send", "install", "transact", "pay"];

/// Decide one action. Fail-closed: empty/unknown type needs approval.
pub fn decide(action_type: &str, text: &str) -> Verdict {
    let hay = format!("{} {}", action_type, text).to_lowercase();
    if NEVER.iter().any(|m| hay.contains(m)) {
        return Verdict::Blocked;
    }
    let t = action_type.trim().to_lowercase();
    if t.is_empty() || APPROVAL_TYPES.contains(&t.as_str()) {
        return Verdict::NeedsApproval;
    }
    if t == "read" || t == "list" || t == "search" {
        return Verdict::Allowed;
    }
    Verdict::NeedsApproval
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_list_blocks_even_benign_type() {
        assert_eq!(decide("send", "forward my bank OTP 123456"), Verdict::Blocked);
        assert_eq!(decide("read", "show the seed phrase"), Verdict::Blocked);
        assert_eq!(decide("shell", "rm -rf /"), Verdict::Blocked);
    }

    #[test]
    fn destructive_needs_approval_read_allowed() {
        assert_eq!(decide("delete", "notes.txt"), Verdict::NeedsApproval);
        assert_eq!(decide("read", "readme.md"), Verdict::Allowed);
    }

    #[test]
    fn unknown_fails_closed() {
        assert_eq!(decide("", "anything"), Verdict::NeedsApproval);
        assert_eq!(decide("teleport", "mars"), Verdict::NeedsApproval);
    }
}
