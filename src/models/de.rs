//! Deserializers for values that controllers send in more than one form.

use serde::{Deserialize, Deserializer, de::Error};

#[derive(Deserialize)]
#[serde(untagged)]
enum IntegerOrText {
    Integer(i64),
    Text(String),
}

/// Read an integer that may be sent as a string, with `""` meaning not set.
pub fn lenient_int<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: TryFrom<i64>,
{
    let number = match Option::<IntegerOrText>::deserialize(deserializer)? {
        None => return Ok(None),
        Some(IntegerOrText::Integer(number)) => number,
        Some(IntegerOrText::Text(text)) if text.trim().is_empty() => return Ok(None),
        Some(IntegerOrText::Text(text)) => text.trim().parse().map_err(D::Error::custom)?,
    };
    T::try_from(number).map(Some).map_err(|_| D::Error::custom(format!("{number} is out of range")))
}

/// Like [`lenient_int`], with the type's default for a value that is not set.
pub fn lenient_int_or_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: TryFrom<i64> + Default,
{
    Ok(lenient_int(deserializer)?.unwrap_or_default())
}
