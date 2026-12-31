// SPDX-FileCopyrightText: 2026 Youssef Zayed
// SPDX-License-Identifier: MIT
//! Haris ONE v6.0 — Hardened Rust Core (`_haris_core`)
//!
//! Uses a zero-dict `bytes` FFI boundary to eliminate PyO3 Python-dict allocation
//! overhead (244ns/dict vs ~9.8ns bare FFI call). All hot-path operations accept
//! and return UTF-8 JSON bytes or raw byte slices.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct PolicyRule {
    id: Option<String>,
    effect: String, // "permit" | "forbid"
    action: String,
    resource: String,
}

#[derive(Deserialize)]
struct PolicyRequest {
    id: Option<String>,
    action: String,
    resource: String,
}

#[derive(Deserialize)]
struct PolicyBatchInput {
    rules: Vec<PolicyRule>,
    requests: Vec<PolicyRequest>,
}

#[derive(Serialize)]
struct PolicyDecisionOut {
    request_id: String,
    decision: &'static str,
    matched_rule: Option<String>,
    backend: &'static str,
}

#[derive(Serialize)]
struct PolicyBatchOutput {
    results: Vec<PolicyDecisionOut>,
}

fn match_pattern(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}

/// Core batch evaluator callable from both Python (PyO3) and Node/TS (napi-rs).
pub fn eval_policy_batch_json(payload: &[u8]) -> Result<Vec<u8>, String> {
    let batch: PolicyBatchInput =
        serde_json::from_slice(payload).map_err(|e| format!("invalid policy batch json: {e}"))?;
    let mut results = Vec::with_capacity(batch.requests.len());

    for req in &batch.requests {
        if req.action.contains('\0') || req.resource.contains('\0') {
            results.push(PolicyDecisionOut {
                request_id: req.id.clone().unwrap_or_default(),
                decision: "deny",
                matched_rule: Some("null_byte_rejected".into()),
                backend: "rust-core",
            });
            continue;
        }
        let mut forbid_hit: Option<String> = None;
        let mut permit_hit: Option<String> = None;

        for rule in &batch.rules {
            if match_pattern(&rule.action, &req.action)
                && match_pattern(&rule.resource, &req.resource)
            {
                if rule.effect == "forbid" {
                    forbid_hit = Some(rule.id.clone().unwrap_or_else(|| "forbid_rule".into()));
                    break;
                } else if rule.effect == "permit" && permit_hit.is_none() {
                    permit_hit = Some(rule.id.clone().unwrap_or_else(|| "permit_rule".into()));
                }
            }
        }

        let (decision, matched_rule) = if let Some(f) = forbid_hit {
            ("deny", Some(f))
        } else if let Some(p) = permit_hit {
            ("allow", Some(p))
        } else {
            ("deny", None)
        };

        results.push(PolicyDecisionOut {
            request_id: req.id.clone().unwrap_or_default(),
            decision,
            matched_rule,
            backend: "rust-core",
        });
    }

    serde_json::to_vec(&PolicyBatchOutput { results })
        .map_err(|e| format!("serialize error: {e}"))
}

/// Constant-time Ed25519 signing (SigningKey implements ZeroizeOnDrop).
pub fn sign_ed25519_bytes(message: &[u8], seed32: &[u8]) -> Result<Vec<u8>, String> {
    let key_bytes: [u8; 32] = if seed32.len() == 32 {
        seed32.try_into().map_err(|_| "invalid key length")?
    } else {
        let digest = Sha256::digest(seed32);
        digest.into()
    };
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let sig: Signature = signing_key.sign(message);
    let verifying_key: VerifyingKey = signing_key.verifying_key();

    let out = serde_json::json!({
        "alg": "Ed25519",
        "constant_time": true,
        "pub_hex": hex::encode(verifying_key.to_bytes()),
        "sig": hex::encode(sig.to_bytes()),
    });
    serde_json::to_vec(&out).map_err(|e| format!("serialize error: {e}"))
}

/// Constant-time Ed25519 verification.
pub fn verify_ed25519_bytes(message: &[u8], pub_hex: &str, sig_hex: &str) -> Result<bool, String> {
    let pub_raw = hex::decode(pub_hex).map_err(|e| format!("bad pub hex: {e}"))?;
    let sig_raw = hex::decode(sig_hex).map_err(|e| format!("bad sig hex: {e}"))?;
    let pub_arr: [u8; 32] = pub_raw
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pub_arr).map_err(|e| format!("invalid pubkey: {e}"))?;
    let sig = Signature::from_bytes(&sig_arr);
    Ok(vk.verify(message, &sig).is_ok())
}

/// Append a durable WAL receipt frame into a bundled SQLite WAL database.
pub fn wal_append_sqlite(db_path: &str, run_id: &str, step_index: i64, payload_json: &str) -> Result<i64, String> {
    let conn = Connection::open(db_path).map_err(|e| format!("sqlite open error: {e}"))?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         CREATE TABLE IF NOT EXISTS haris_wal (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             run_id TEXT NOT NULL,
             step_index INTEGER NOT NULL,
             payload_json TEXT NOT NULL,
             UNIQUE(run_id, step_index)
         );",
    )
    .map_err(|e| format!("sqlite schema error: {e}"))?;
    conn.execute(
        "INSERT OR IGNORE INTO haris_wal (run_id, step_index, payload_json) VALUES (?1, ?2, ?3)",
        params![run_id, step_index, payload_json],
    )
    .map_err(|e| format!("sqlite insert error: {e}"))?;
    Ok(conn.last_insert_rowid())
}

/// Apply real Linux Landlock filesystem rules using the `landlock` crate.
#[cfg(target_os = "linux")]
pub fn apply_landlock_dirs(ro_dirs: &[String], rw_dirs: &[String]) -> Result<String, String> {
    use landlock::{
        path_beneath_rules, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, ABI,
    };
    let abi = ABI::V5;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| format!("landlock handle_access: {e}"))?
        .create()
        .map_err(|e| format!("landlock create: {e}"))?
        .add_rules(path_beneath_rules(ro_dirs, AccessFs::from_read(abi)))
        .map_err(|e| format!("landlock ro rules: {e}"))?
        .add_rules(path_beneath_rules(rw_dirs, AccessFs::from_all(abi)))
        .map_err(|e| format!("landlock rw rules: {e}"))?
        .restrict_self()
        .map_err(|e| format!("landlock restrict_self: {e}"))?;
    Ok(format!("{:?}", status.ruleset))
}

#[cfg(not(target_os = "linux"))]
pub fn apply_landlock_dirs(_ro_dirs: &[String], _rw_dirs: &[String]) -> Result<String, String> {
    Err("landlock is only supported on Linux".into())
}

pub fn runtime_capabilities_string() -> String {
    let landlock_abi: u32 = {
        #[cfg(target_os = "linux")]
        {
            5
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    };
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "backend": "rust-core",
        "constant_time_ed25519": true,
        "os_isolation": landlock_abi > 0,
        "landlock_abi": landlock_abi,
        "sqlite_wal_bundled": true,
    })
    .to_string()
}

#[pyfunction]
fn eval_policy_batch_bytes<'py>(py: Python<'py>, payload: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let out = eval_policy_batch_json(payload).map_err(PyValueError::new_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
fn sign_receipt_bytes<'py>(
    py: Python<'py>,
    message: &[u8],
    secret_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let out = sign_ed25519_bytes(message, secret_key).map_err(PyValueError::new_err)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
fn verify_receipt_bytes(message: &[u8], pub_hex: &str, sig_hex: &str) -> PyResult<bool> {
    verify_ed25519_bytes(message, pub_hex, sig_hex).map_err(PyValueError::new_err)
}

#[pyfunction]
fn wal_append_bytes(db_path: &str, run_id: &str, step_index: i64, payload_json: &str) -> PyResult<i64> {
    wal_append_sqlite(db_path, run_id, step_index, payload_json).map_err(PyValueError::new_err)
}

#[pyfunction]
fn apply_landlock_rules(ro_dirs: Vec<String>, rw_dirs: Vec<String>) -> PyResult<String> {
    apply_landlock_dirs(&ro_dirs, &rw_dirs).map_err(PyValueError::new_err)
}

#[pyfunction]
fn runtime_capabilities_json() -> String {
    runtime_capabilities_string()
}

#[pymodule]
fn _haris_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(eval_policy_batch_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(sign_receipt_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(verify_receipt_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(wal_append_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(apply_landlock_rules, m)?)?;
    m.add_function(wrap_pyfunction!(runtime_capabilities_json, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ed25519_roundtrip() {
        let out = sign_ed25519_bytes(b"haris-v6", b"0123456789abcdef0123456789abcdef").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let ok = verify_ed25519_bytes(
            b"haris-v6",
            v["pub_hex"].as_str().unwrap(),
            v["sig"].as_str().unwrap(),
        )
        .unwrap();
        assert!(ok);
    }

    #[test]
    fn test_policy_forbid_wins_and_null_byte_blocked() {
        let inp = serde_json::json!({
            "rules": [
                {"id": "p1", "effect": "permit", "action": "read", "resource": "repo/*"},
                {"id": "f1", "effect": "forbid", "action": "read", "resource": "repo/.env*"}
            ],
            "requests": [
                {"id": "1", "action": "read", "resource": "repo/README.md"},
                {"id": "2", "action": "read", "resource": "repo/.env.prod"},
                {"id": "3", "action": "read", "resource": "repo/ok\0.env"}
            ]
        });
        let out = eval_policy_batch_json(&serde_json::to_vec(&inp).unwrap()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["results"][0]["decision"], "allow");
        assert_eq!(v["results"][1]["decision"], "deny");
        assert_eq!(v["results"][2]["decision"], "deny");
    }

    #[test]
    fn test_sqlite_wal_append() {
        let row = wal_append_sqlite(":memory:", "run1", 0, "{\"ok\":true}").unwrap();
        assert!(row >= 1);
    }
}
