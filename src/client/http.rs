//! Helpers for requests and replies, shared with the Site Manager client.

use std::time::Duration;

use reqwest::{
    Client, Method, Response, StatusCode,
    header::{HeaderMap, HeaderValue},
    redirect::Policy,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::{Host, Url};

use super::attempt::note_change;
use super::codes::known_code;
use crate::error::{Result, UnifiError};
use crate::redact::without_value;

/// Build the HTTP client.
///
/// Redirects are not followed. A redirected write would be repeated as a read
/// and look like a success, and another origin would get the API key.
pub fn http_client(verify_ssl: bool, timeout_secs: u64) -> Result<Client> {
    Client::builder()
        .danger_accept_invalid_certs(!verify_ssl)
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(Policy::none())
        .build()
        .map_err(UnifiError::HttpError)
}

/// Build the value of an API key header.
pub fn api_key_header(api_key: &str) -> Result<HeaderValue> {
    let api_key = api_key.trim();
    if api_key.is_empty() {
        return Err(UnifiError::InvalidInput("the API key is empty".to_string()));
    }
    let mut value = HeaderValue::from_str(api_key).map_err(|_| {
        UnifiError::InvalidInput("the API key has characters a header can't carry".to_string())
    })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Encode a value as one path segment.
///
/// Rejects values that would name a different resource, such as an empty ID.
pub fn path_segment(value: &str) -> Result<String> {
    let mut url = Url::parse("http://localhost/")?;
    if let Ok(mut segments) = url.path_segments_mut() {
        segments.push(value);
    }
    let encoded = url.path().trim_start_matches('/');
    if encoded.is_empty() {
        return Err(UnifiError::InvalidInput(format!("invalid ID or name in a path: {value:?}")));
    }
    Ok(encoded.to_string())
}

/// Describe a failed connection with its causes, such as a certificate error.
pub fn connection_error(error: reqwest::Error) -> UnifiError {
    // The URL can hold identifiers and adds nothing the caller doesn't know.
    let error = error.without_url();
    let mut message = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    UnifiError::ConnectionError(message)
}

/// Refuse to send an API key where others can read it. Plain HTTP is only fine
/// on this computer.
pub fn require_https(url: &Url) -> Result<()> {
    let is_local = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    if url.scheme() == "https" || is_local {
        return Ok(());
    }
    Err(UnifiError::ConfigError(format!(
        "{} doesn't use HTTPS, so the API key would be readable on the way",
        url.origin().ascii_serialization()
    )))
}

/// Join a relative path, which can have a query, to `base` below the path of
/// `url`. `base` starts and ends with a slash.
///
/// Fails if the path leaves `base`, for example because of `..` in an ID from
/// elsewhere. Credentials are only sent below it. Which paths are accepted
/// does not depend on `url` and `base`.
pub fn join_below(url: &Url, base: &str, path: &str) -> Result<Url> {
    let outside = || UnifiError::InvalidInput(format!("not a path of this API: {path}"));
    let relative = path.strip_prefix('/').unwrap_or(path);
    if relative.starts_with(['/', '\\']) || Url::parse(relative).is_ok() {
        return Err(outside());
    }
    let root = Url::parse("http://localhost/-/")?;
    let resolved = root.join(relative)?;
    let below = resolved.path().strip_prefix(root.path()).ok_or_else(outside)?;
    if resolved.origin() != root.origin() {
        return Err(outside());
    }
    let mut joined = url.clone();
    joined.set_path(&format!("{}{base}{below}", url.path().trim_end_matches('/')));
    joined.set_query(resolved.query());
    joined.set_fragment(None);
    Ok(joined)
}

pub fn retry_after(headers: &HeaderMap) -> Option<u64> {
    headers.get("retry-after")?.to_str().ok()?.trim().parse().ok()
}

pub fn with_query(mut url: Url, query: &[(&str, String)]) -> Url {
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    url
}

/// Convert a failed response, 401 aside, into an error. `sent` is the body of
/// the request.
pub async fn status_error<T>(response: Response, sent: &[u8]) -> Result<T> {
    let status = response.status();
    Err(match status {
        StatusCode::FORBIDDEN => UnifiError::AuthenticationFailed("Access forbidden".to_string()),
        StatusCode::NOT_FOUND => UnifiError::NotFound("Resource not found".to_string()),
        StatusCode::TOO_MANY_REQUESTS => {
            UnifiError::RateLimited { retry_after_secs: retry_after(response.headers()) }
        }
        _ if status.is_redirection() => UnifiError::api_error(
            status.as_str(),
            format!("the server answered with a redirect ({status}), which is not followed"),
        ),
        _ => {
            let body = response.text().await.unwrap_or_default();
            refusal(status, &body, sent)
        }
    })
}

/// The error for a failed status, with the known codes of its reply.
fn refusal(status: StatusCode, body: &str, sent: &[u8]) -> UnifiError {
    let reply: Value =
        serde_json::from_str(body).unwrap_or_else(|_| json!({ "message": body.trim() }));
    // The v2 and official APIs describe the error with their own code.
    let code = reply["code"].as_str().and_then(known_code);
    let message = error_message(&reply, sent).unwrap_or_else(|| {
        let reason = status.canonical_reason().unwrap_or("no details");
        if body.trim().is_empty() { reason.to_string() } else { format!("{reason}, {LEFT_OUT}") }
    });
    if !status.is_server_error() {
        return UnifiError::api_error(code.unwrap_or(status.as_str()), message);
    }
    // It is not taken for an answer of the controller, although it can have a
    // code like one.
    let code = code.map(|code| format!(" (code: {code})")).unwrap_or_default();
    UnifiError::ServerError { status: status.as_u16(), message: format!("{message}{code}") }
}

const LEFT_OUT: &str = "with a reply that is left out because it can repeat private values";

/// The message of a reply, if that is a known code, with the field that the
/// private API refuses. Any other text can repeat what was sent or a record, so
/// a field also has to be one of those in `sent`.
fn error_message(reply: &Value, sent: &[u8]) -> Option<String> {
    let texts = ["/meta/msg", "/message"].into_iter().filter_map(|path| reply.pointer(path));
    let message = texts.filter_map(Value::as_str).find_map(known_code)?;
    let field = reply.pointer("/meta/validationError/field").and_then(Value::as_str);
    let field = field.filter(|field| {
        serde_json::from_slice(sent).is_ok_and(|sent: Value| has_field(&sent, field))
    });
    let field = field.map(|field| format!(" (field: {field})"));
    Some(format!("{message}{}", field.unwrap_or_default()))
}

/// Whether a value has a field of this name at any depth.
fn has_field(value: &Value, name: &str) -> bool {
    match value {
        Value::Object(fields) => {
            fields.contains_key(name) || fields.values().any(|value| has_field(value, name))
        }
        Value::Array(items) => items.iter().any(|value| has_field(value, name)),
        _ => false,
    }
}

/// Describe a reply that can't be read, without the reply itself, because it
/// can hold passphrases and keys.
fn invalid_reply(error: serde_json::Error) -> UnifiError {
    let error = without_value(error);
    UnifiError::InvalidResponse(format!("Failed to parse response: {error}"))
}

/// Read a reply as JSON. An empty one is `null`. Fails if the reply reports an
/// error, which can come with status 200. `sent` is the body of the request.
pub(super) fn parse_reply(body: &str, sent: &[u8]) -> Result<Value> {
    if body.trim().is_empty() {
        return Ok(Value::Null);
    }
    let reply: Value = serde_json::from_str(body).map_err(invalid_reply)?;
    let code = match Outcome::of(&reply) {
        Outcome::Success => return Ok(reply),
        Outcome::Refused(code) => code,
        Outcome::Unknown => {
            let reason = "it doesn't say whether the request succeeded";
            return Err(UnifiError::InvalidResponse(reason.to_string()));
        }
    };
    let message = error_message(&reply, sent);
    let message = message.unwrap_or_else(|| format!("the request was refused, {LEFT_OUT}"));
    Err(UnifiError::api_error(code, message))
}

/// What a reply with a successful status says about the request.
enum Outcome {
    Success,
    Refused(&'static str),
    Unknown,
}

impl Outcome {
    fn of(reply: &Value) -> Self {
        // Only the private API has an envelope, always with a return code.
        if let Some(envelope) = reply.get("meta") {
            return match envelope["rc"].as_str() {
                Some("ok") => Self::Success,
                Some("error") => Self::Refused("error"),
                _ => Self::Unknown,
            };
        }
        // The error of another API. A record can have a code too, but not such
        // a one.
        let code = reply["code"].as_str().filter(|code| code.starts_with("api."));
        let is_error =
            code.is_some() || reply["errorCode"].as_u64().is_some_and(|code| code >= 400);
        match code.and_then(known_code) {
            Some(code) => Self::Refused(code),
            None if is_error => Self::Unknown,
            None => Self::Success,
        }
    }
}

/// Take one field out of a reply. Fails if the reply does not have it.
pub fn take_field<T: DeserializeOwned>(mut reply: Value, field: &str) -> Result<T> {
    let value = reply.get_mut(field).map(Value::take).ok_or_else(|| {
        UnifiError::InvalidResponse(format!("the reply does not have the field {field}"))
    })?;
    serde_json::from_value(value).map_err(invalid_reply)
}

/// Parse a successful reply, removing the private API's envelope.
///
/// `sent` is the body of the request.
pub fn parse_body<T: DeserializeOwned>(body: &str, sent: &[u8]) -> Result<T> {
    let mut value = parse_reply(body, sent)?;
    if value.get("meta").is_some() {
        value = value.get_mut("data").map(Value::take).ok_or_else(|| {
            UnifiError::InvalidResponse("response marked ok but no data present".to_string())
        })?;
    }
    serde_json::from_value(value).map_err(invalid_reply)
}

/// Read a successful reply to a request with this method and body.
pub async fn read_reply<T: DeserializeOwned>(
    method: &Method,
    response: Response,
    sent: &[u8],
) -> Result<T> {
    let reply = read_text(response).await.and_then(|body| parse_body(&body, sent));
    if *method == Method::GET { reply } else { accepted(reply) }
}

/// Take the reply to a write that came with a successful status, and note the
/// change unless the reply is an error.
pub fn accepted<T>(reply: Result<T>) -> Result<T> {
    if !matches!(reply, Err(UnifiError::ApiError { .. })) {
        note_change();
    }
    reply.map_err(unreadable)
}

pub async fn read_text(response: Response) -> Result<String> {
    response.text().await.map_err(|e| UnifiError::InvalidResponse(e.to_string()))
}

/// Tell a reply to an accepted write that can't be read from one to a read,
/// because the change may be made. Other errors stay as they are.
pub fn unreadable(error: UnifiError) -> UnifiError {
    match error {
        UnifiError::InvalidResponse(reason) => UnifiError::UnreadableReply(reason),
        UnifiError::JsonError(error) => UnifiError::UnreadableReply(error.to_string()),
        error => error,
    }
}

/// The error of a request that only reads, though its method is that of a
/// write.
pub fn only_read(error: UnifiError) -> UnifiError {
    match error {
        UnifiError::UnreadableReply(reason) => UnifiError::InvalidResponse(reason),
        error => error,
    }
}

/// The record that a write returned.
pub fn written<T>(records: impl IntoIterator<Item = T>) -> Result<T> {
    let record = records.into_iter().next();
    record.ok_or_else(|| UnifiError::UnreadableReply("it has no record".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segment_encodes_and_rejects() {
        assert_eq!(path_segment("a/b?c").unwrap(), "a%2Fb%3Fc");
        for value in ["", ".", ".."] {
            assert!(path_segment(value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn parse_errors_leave_the_body_out() {
        let err =
            parse_body::<Vec<String>>(r#"{"meta":{"rc":"ok"},"data":{"x_passphrase":"pw"}}"#, &[])
                .unwrap_err();
        assert!(!err.to_string().contains("pw"));
    }
}
