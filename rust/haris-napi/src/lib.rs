use napi::bindgen_prelude::*;
use napi_derive::napi;

#[napi]
pub fn eval_policy_batch_bytes(payload: Buffer) -> Result<Buffer> {
    let out = _haris_core::eval_policy_batch_json(payload.as_ref())
        .map_err(|e| Error::from_reason(e))?;
    Ok(Buffer::from(out))
}

#[napi]
pub fn sign_receipt_bytes(message: Buffer, secret_key: Buffer) -> Result<Buffer> {
    let out = _haris_core::sign_ed25519_bytes(message.as_ref(), secret_key.as_ref())
        .map_err(|e| Error::from_reason(e))?;
    Ok(Buffer::from(out))
}

#[napi]
pub fn verify_receipt_bytes(message: Buffer, pub_hex: String, sig_hex: String) -> Result<bool> {
    _haris_core::verify_ed25519_bytes(message.as_ref(), &pub_hex, &sig_hex)
        .map_err(|e| Error::from_reason(e))
}

#[napi]
pub fn runtime_capabilities_json() -> String {
    _haris_core::runtime_capabilities_string()
}
