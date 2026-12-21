//! The CBOR of CTAP2 messages. Maps are sorted into CTAP2's canonical order, which keys may insist
//! on: positive integers, then negative ones; text by length, then by bytes.

use ciborium::Value;

use crate::fido::error::FidoError;

/// A map with integer keys.
pub(super) fn numbered(mut entries: Vec<(i64, Value)>) -> Value {
    entries.sort_by_key(|(key, _)| (key.is_negative(), key.unsigned_abs()));
    Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

/// A map with text keys.
pub(super) fn named(mut entries: Vec<(&str, Value)>) -> Value {
    entries.sort_by_key(|(key, _)| (key.len(), *key));
    Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

pub(super) fn bytes(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}

/// `{ id, type: "public-key" }`.
pub(super) fn descriptor(credential: &[u8]) -> Value {
    named(vec![
        ("id", bytes(credential)),
        ("type", "public-key".into()),
    ])
}

/// The value of an integer key.
pub(super) fn at(map: &Value, key: i64) -> Option<&Value> {
    map.as_map()?
        .iter()
        .find(|(name, _)| name.as_integer() == Some(key.into()))
        .map(|(_, value)| value)
}

/// The value of a text key.
pub(super) fn field<'a>(map: &'a Value, key: &str) -> Option<&'a Value> {
    map.as_map()?
        .iter()
        .find(|(name, _)| name.as_text() == Some(key))
        .map(|(_, value)| value)
}

pub(super) fn encode(value: &Value) -> Result<Vec<u8>, FidoError> {
    let mut encoded = Vec::new();
    ciborium::into_writer(value, &mut encoded)
        .map_err(|_| FidoError::protocol("the request cannot be encoded"))?;
    Ok(encoded)
}

/// Reads one value from the front of `encoded`; anything after it is left alone.
pub(super) fn decode(encoded: &[u8]) -> Result<Value, FidoError> {
    ciborium::from_reader(encoded).map_err(|_| FidoError::protocol("its answer is not CBOR"))
}
