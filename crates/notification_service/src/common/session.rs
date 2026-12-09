/*  Copyright 2022-23, Juspay India Pvt Ltd
    This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License
    as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. This program
    is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more details. You should have received a copy of
    the GNU Affero General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.
*/

use super::crypto::{base64url_decode, constant_time_eq, hmac_sha256};
use crate::common::types::ClientId;
use serde_json::Value;
use uuid::Uuid;

/// Audience minted by `POST /v1/doctors/me/notification-session`.
pub const NOTIFICATION_AUDIENCE: &str = "notification";
/// Purpose claim on that same JWT. Location sessions use `location_ingest`.
pub const NOTIFICATION_PURPOSE: &str = "notification_stream";
/// The API sets `exp = iat + 900`.
pub const MAX_SESSION_LIFETIME_SECS: i64 = 15 * 60;
const CLOCK_SKEW_SECS: i64 = 30;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SessionError {
    Malformed,
    BadSignature,
    WrongAudience,
    WrongPurpose,
    Expired,
    LifetimeTooLong,
    NotADoctorId,
}

impl SessionError {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionError::Malformed => "malformed",
            SessionError::BadSignature => "bad_signature",
            SessionError::WrongAudience => "wrong_audience",
            SessionError::WrongPurpose => "wrong_purpose",
            SessionError::Expired => "expired",
            SessionError::LifetimeTooLong => "lifetime_too_long",
            SessionError::NotADoctorId => "not_a_doctor_id",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedSession {
    pub doctor_id: ClientId,
    pub expires_in_secs: u64,
}

pub fn verify_notification_session(
    secret: &str,
    token: &str,
    now_unix: i64,
) -> Result<VerifiedSession, SessionError> {
    if secret.is_empty()
        || token.is_empty()
        || token.len() > 2048
        || token.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err(SessionError::Malformed);
    }
    let mut parts = token.split('.');
    let header_b64 = parts.next().ok_or(SessionError::Malformed)?;
    let payload_b64 = parts.next().ok_or(SessionError::Malformed)?;
    let signature_b64 = parts.next().ok_or(SessionError::Malformed)?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || signature_b64.is_empty()
    {
        return Err(SessionError::Malformed);
    }

    let header_bytes = base64url_decode(header_b64).ok_or(SessionError::Malformed)?;
    let header: Value = serde_json::from_slice(&header_bytes).map_err(|_| SessionError::Malformed)?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let expected = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    let presented = base64url_decode(signature_b64).ok_or(SessionError::Malformed)?;
    if !constant_time_eq(&expected, &presented) {
        return Err(SessionError::BadSignature);
    }

    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    if alg != "HS256" || header.get("crit").is_some() {
        return Err(SessionError::Malformed);
    }
    if let Some(typ) = header.get("typ").and_then(Value::as_str) {
        if !typ.eq_ignore_ascii_case("JWT") {
            return Err(SessionError::Malformed);
        }
    }

    let payload_bytes = base64url_decode(payload_b64).ok_or(SessionError::Malformed)?;
    let payload: Value = serde_json::from_slice(&payload_bytes).map_err(|_| SessionError::Malformed)?;
    let aud = payload.get("aud").and_then(Value::as_str).unwrap_or("");
    if aud != NOTIFICATION_AUDIENCE {
        return Err(SessionError::WrongAudience);
    }
    let purpose = payload.get("purpose").and_then(Value::as_str).unwrap_or("");
    if purpose != NOTIFICATION_PURPOSE {
        return Err(SessionError::WrongPurpose);
    }
    let sub = payload.get("sub").and_then(Value::as_str).unwrap_or("");
    let doctor_id = canonical_doctor_id(sub).ok_or(SessionError::NotADoctorId)?;
    let exp = json_i64(payload.get("exp")).ok_or(SessionError::Malformed)?;
    let iat = json_i64(payload.get("iat")).ok_or(SessionError::Malformed)?;
    if iat > exp || iat > now_unix.saturating_add(CLOCK_SKEW_SECS) {
        return Err(SessionError::Malformed);
    }
    let minted_for = exp.saturating_sub(iat);
    if minted_for > MAX_SESSION_LIFETIME_SECS.saturating_add(CLOCK_SKEW_SECS) {
        return Err(SessionError::LifetimeTooLong);
    }
    let remaining = exp.checked_sub(now_unix).ok_or(SessionError::Expired)?;
    if remaining <= 0 {
        return Err(SessionError::Expired);
    }
    if remaining > MAX_SESSION_LIFETIME_SECS.saturating_add(CLOCK_SKEW_SECS) {
        return Err(SessionError::LifetimeTooLong);
    }
    Ok(VerifiedSession {
        doctor_id: ClientId(doctor_id),
        expires_in_secs: remaining as u64,
    })
}

pub fn canonical_doctor_id(value: &str) -> Option<String> {
    let id = Uuid::parse_str(value).ok()?;
    if id.is_nil() {
        return None;
    }
    Some(id.to_string())
}

fn json_i64(value: Option<&Value>) -> Option<i64> {
    let value = value?;
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|number| i64::try_from(number).ok()))
        .or_else(|| {
            let number = value.as_f64()?;
            if number.fract() == 0.0 && number >= i64::MIN as f64 && number <= i64::MAX as f64 {
                Some(number as i64)
            } else {
                None
            }
        })
}

#[cfg(test)]
mod tests {
    use super::super::crypto::{base64url_encode, hmac_sha256};
    use super::*;

    const SECRET: &str = "realtime-session-test-secret";
    const DOCTOR: &str = "8c1b0c3e-6a4d-4f0a-9b2e-1d5c7a9e0f11";
    /// HS256 JWT from Hono `sign` with REALTIME_SESSION_SECRET.
    /// Claims: sub, aud=notification, purpose=notification_stream, iat=1700000000, exp=1700000900.
    const HONO_NOTIFICATION_JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI4YzFiMGMzZS02YTRkLTRmMGEtOWIyZS0xZDVjN2E5ZTBmMTEiLCJhdWQiOiJub3RpZmljYXRpb24iLCJwdXJwb3NlIjoibm90aWZpY2F0aW9uX3N0cmVhbSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoxNzAwMDAwOTAwfQ.R9xSaa--ONFSoGwKqG7qLIpoAKKfP_EDMOyD1CFCOMI";
    /// Same secret and doctor, aud=location, purpose=location_ingest.
    const HONO_LOCATION_JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI4YzFiMGMzZS02YTRkLTRmMGEtOWIyZS0xZDVjN2E5ZTBmMTEiLCJhdWQiOiJsb2NhdGlvbiIsInB1cnBvc2UiOiJsb2NhdGlvbl9pbmdlc3QiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMDkwMH0.ZSQquFT4XubRBDz2wNkvpmZFQPgb9H6dXNWRhj8HtPA";

    #[test]
    fn a_hono_notification_jwt_verifies_until_its_own_expiry() {
        let verified = verify_notification_session(SECRET, HONO_NOTIFICATION_JWT, 1_700_000_000)
            .expect("valid");
        assert_eq!(verified.doctor_id.inner(), DOCTOR);
        assert_eq!(verified.expires_in_secs, 900);
        assert_eq!(
            verify_notification_session(SECRET, HONO_NOTIFICATION_JWT, 1_700_000_900),
            Err(SessionError::Expired)
        );
    }

    #[test]
    fn the_cache_window_is_the_remaining_lifetime() {
        let verified = verify_notification_session(SECRET, HONO_NOTIFICATION_JWT, 1_700_000_885)
            .expect("valid");
        assert_eq!(verified.expires_in_secs, 15);
    }

    #[test]
    fn a_location_session_is_rejected() {
        assert_eq!(
            verify_notification_session(SECRET, HONO_LOCATION_JWT, 1_700_000_000),
            Err(SessionError::WrongAudience)
        );
    }

    #[test]
    fn a_notification_audience_with_the_location_purpose_is_rejected() {
        let token = sign_hs256(
            SECRET,
            DOCTOR,
            NOTIFICATION_AUDIENCE,
            "location_ingest",
            1_700_000_000,
            1_700_000_900,
        );
        assert_eq!(
            verify_notification_session(SECRET, &token, 1_700_000_000),
            Err(SessionError::WrongPurpose)
        );
    }

    #[test]
    fn a_tampered_signature_is_rejected_without_echoing_the_token() {
        let mut chars: Vec<u8> = HONO_NOTIFICATION_JWT.as_bytes().to_vec();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(chars).expect("ascii");
        let err = verify_notification_session(SECRET, &tampered, 1_700_000_000).expect_err("tampered");
        assert_eq!(err, SessionError::BadSignature);
        assert!(!err.as_str().contains(&tampered));
    }

    #[test]
    fn a_session_longer_than_fifteen_minutes_is_rejected() {
        let now = 1_700_000_000;
        let exp = now + MAX_SESSION_LIFETIME_SECS + CLOCK_SKEW_SECS + 1;
        let token = sign_hs256(
            SECRET,
            DOCTOR,
            NOTIFICATION_AUDIENCE,
            NOTIFICATION_PURPOSE,
            now,
            exp,
        );
        assert_eq!(
            verify_notification_session(SECRET, &token, now),
            Err(SessionError::LifetimeTooLong)
        );
    }

    #[test]
    fn the_legacy_v1_token_is_not_a_session() {
        let legacy = "v1.eyJhdWQiOiJub3RpZmljYXRpb24ifQ.aaaa";
        assert_eq!(
            verify_notification_session(SECRET, legacy, 1_700_000_000),
            Err(SessionError::Malformed)
        );
    }

    #[test]
    fn an_empty_secret_fails_closed() {
        assert_eq!(
            verify_notification_session("", HONO_NOTIFICATION_JWT, 1_700_000_000),
            Err(SessionError::Malformed)
        );
    }

    #[test]
    fn the_nil_uuid_is_not_a_doctor_id() {
        assert!(canonical_doctor_id("00000000-0000-0000-0000-000000000000").is_none());
    }

    fn sign_hs256(
        secret: &str,
        doctor_id: &str,
        audience: &str,
        purpose: &str,
        iat: i64,
        exp: i64,
    ) -> String {
        let header = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = format!(
            r#"{{"sub":"{doctor_id}","aud":"{audience}","purpose":"{purpose}","iat":{iat},"exp":{exp}}}"#
        );
        let payload_b64 = base64url_encode(payload.as_bytes());
        let signing = format!("{header}.{payload_b64}");
        let mac = hmac_sha256(secret.as_bytes(), signing.as_bytes());
        format!("{signing}.{}", base64url_encode(&mac))
    }
}
