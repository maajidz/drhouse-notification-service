/*  Copyright 2022-23, Juspay India Pvt Ltd
    This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License
    as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. This program
    is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more details. You should have received a copy of
    the GNU Affero General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.
*/

use crate::{
    common::{
        crypto::secrets_match,
        session::canonical_doctor_id,
        utils::decode_nested_json,
    },
    environment::AppState,
    redis::{
        commands::{write_doctor_offer, OfferWrite},
        types::NotificationData,
    },
};
use actix_web::{http::StatusCode, web, HttpRequest, HttpResponse};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{json, Map, Value};
use shared::redis::types::RedisConnectionPool;
use std::collections::HashSet;
use std::sync::Arc;
use tracing::error;

pub const BATCH_PATH: &str = "/internal/v1/notifications/batch";
pub const OFFER_SCHEMA_VERSION: u32 = 1;
const MAX_BATCH: usize = 32;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_OFFER_TTL_SECS: i64 = 24 * 60 * 60;
const CATEGORY: &str = "DOCTOR_OFFER";
const TITLE: &str = "New visit request";
const BODY: &str = "Open the app to respond.";
const SHOW: &str = "SHOW";
const ENTITY_TYPE: &str = "MatchingRequest";
const ENDED_CATEGORY: &str = "visit_request_ended";
const ENDED_ENTITY_TYPE: &str = "visit_request_ended";
const ENDED_TITLE: &str = "Request update";
const ENDED_BODY: &str = "This request is no longer available.";
const MIN_ENDED_REMAINING_MS: i64 = 1000;

#[derive(Clone, Copy)]
enum ItemKind {
    Offer,
    OfferEnded,
}

#[derive(Clone)]
pub struct BatchContext {
    pub redis_pool: Arc<RedisConnectionPool>,
    pub max_shards: u64,
    pub internal_credential: Option<Arc<str>>,
}

impl BatchContext {
    pub fn from_app_state(state: &AppState) -> Self {
        Self {
            redis_pool: state.redis_pool.clone(),
            max_shards: state.max_shards,
            internal_credential: state.internal_credential.clone(),
        }
    }
}

#[derive(Serialize)]
struct ItemResult {
    event_id: Option<String>,
    doctor_id: Option<String>,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub struct PreparedOffer {
    pub event_id: String,
    pub doctor_id: String,
    pub fields: Vec<(String, String)>,
    pub ttl_secs: u64,
}

pub struct ItemError {
    pub event_id: Option<String>,
    pub doctor_id: Option<String>,
    pub error: String,
}

pub enum AssessedItem {
    Ready(PreparedOffer),
    Duplicate(ItemError),
    Rejected(ItemError),
}

pub async fn publish_notification_batch(
    ctx: web::Data<BatchContext>,
    request: HttpRequest,
    body: web::Bytes,
) -> HttpResponse {
    let Some(expected) = ctx
        .internal_credential
        .as_deref()
        .filter(|value| !value.is_empty())
    else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "internal_credential_unconfigured",
        );
    };
    if !secrets_match(expected, bearer_credential(request.headers())) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if body.len() > MAX_BODY_BYTES {
        return json_error(StatusCode::BAD_REQUEST, "payload_too_large");
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "invalid_body"),
    };
    let assessed = match assess_notification_batch(&parsed, Utc::now()) {
        Ok(items) => items,
        Err(error) => return json_error(StatusCode::BAD_REQUEST, error),
    };

    let mut results = Vec::with_capacity(assessed.len());
    for item in assessed {
        match item {
            AssessedItem::Duplicate(error) => results.push(ItemResult {
                event_id: error.event_id,
                doctor_id: error.doctor_id,
                status: "duplicate",
                stream_id: None,
                error: None,
            }),
            AssessedItem::Rejected(error) => results.push(ItemResult {
                event_id: error.event_id,
                doctor_id: error.doctor_id,
                status: "rejected",
                stream_id: None,
                error: Some(error.error),
            }),
            AssessedItem::Ready(offer) => {
                let event_id = offer.event_id.clone();
                let doctor_id = offer.doctor_id.clone();
                match write_doctor_offer(
                    &ctx.redis_pool,
                    ctx.max_shards,
                    &offer.doctor_id,
                    &offer.event_id,
                    offer.fields,
                    offer.ttl_secs,
                )
                .await
                {
                    Ok(OfferWrite::Published { stream_id }) => results.push(ItemResult {
                        event_id: Some(event_id),
                        doctor_id: Some(doctor_id),
                        status: "published",
                        stream_id: Some(stream_id),
                        error: None,
                    }),
                    Ok(OfferWrite::Duplicate) => results.push(ItemResult {
                        event_id: Some(event_id),
                        doctor_id: Some(doctor_id),
                        status: "duplicate",
                        stream_id: None,
                        error: None,
                    }),
                    Err(err) => {
                        error!(
                            "notification batch write failed for doctor {doctor_id} event {event_id}: {err}"
                        );
                        results.push(ItemResult {
                            event_id: Some(event_id),
                            doctor_id: Some(doctor_id),
                            status: "rejected",
                            stream_id: None,
                            error: Some("redis_failed".to_string()),
                        });
                    }
                }
            }
        }
    }

    HttpResponse::Ok().json(json!({ "results": results }))
}

pub fn assess_notification_batch(
    body: &Value,
    now: DateTime<Utc>,
) -> Result<Vec<AssessedItem>, &'static str> {
    let root = body.as_object().ok_or("invalid_body")?;
    for key in root.keys() {
        if key != "notifications" {
            return Err("unexpected_field");
        }
    }
    let notifications = root
        .get("notifications")
        .and_then(Value::as_array)
        .ok_or("invalid_body")?;
    if notifications.len() > MAX_BATCH {
        return Err("batch_too_large");
    }
    let mut seen = HashSet::new();
    let mut assessed = Vec::with_capacity(notifications.len());
    for item in notifications {
        match parse_notification_item(item, now) {
            Ok(offer) => {
                if !seen.insert(offer.event_id.clone()) {
                    assessed.push(AssessedItem::Duplicate(ItemError {
                        event_id: Some(offer.event_id),
                        doctor_id: Some(offer.doctor_id),
                        error: String::new(),
                    }));
                } else {
                    assessed.push(AssessedItem::Ready(offer));
                }
            }
            Err(error) => assessed.push(AssessedItem::Rejected(error)),
        }
    }
    Ok(assessed)
}

fn parse_notification_item(value: &Value, now: DateTime<Utc>) -> Result<PreparedOffer, ItemError> {
    let obj = value.as_object().ok_or_else(|| ItemError {
        event_id: None,
        doctor_id: None,
        error: "not_an_object".to_string(),
    })?;
    let raw_event_id = optional_string(obj, "event_id");
    let raw_doctor_id = optional_string(obj, "doctor_id");
    let rejected = |error: String| ItemError {
        event_id: raw_event_id.clone(),
        doctor_id: raw_doctor_id.clone(),
        error,
    };
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "kind"
                | "event_id"
                | "doctor_id"
                | "schema_version"
                | "request_id"
                | "distance_m"
                | "expires_at"
        ) {
            return Err(rejected(unexpected_field(key)));
        }
    }
    let kind = match obj.get("kind") {
        None => ItemKind::Offer,
        Some(Value::String(value)) if value == "offer" => ItemKind::Offer,
        Some(Value::String(value)) if value == "offer_ended" => ItemKind::OfferEnded,
        Some(_) => return Err(rejected("invalid_kind".to_string())),
    };
    let Some(event_id) = canonical_doctor_id(raw_event_id.as_deref().unwrap_or("")) else {
        return Err(rejected("invalid_event_id".to_string()));
    };
    let Some(doctor_id) = canonical_doctor_id(raw_doctor_id.as_deref().unwrap_or("")) else {
        return Err(rejected("invalid_doctor_id".to_string()));
    };
    let Some(request_id) = canonical_doctor_id(
        obj.get("request_id")
            .and_then(Value::as_str)
            .unwrap_or(""),
    ) else {
        return Err(ItemError {
            event_id: Some(event_id),
            doctor_id: Some(doctor_id),
            error: "invalid_request_id".to_string(),
        });
    };
    let schema_version = obj
        .get("schema_version")
        .and_then(Value::as_u64)
        .filter(|version| *version == u64::from(OFFER_SCHEMA_VERSION));
    if schema_version.is_none() {
        return Err(ItemError {
            event_id: Some(event_id),
            doctor_id: Some(doctor_id),
            error: "unsupported_schema_version".to_string(),
        });
    }
    let distance = obj.get("distance_m").and_then(distance_number);
    let Some(distance) = distance else {
        return Err(ItemError {
            event_id: Some(event_id),
            doctor_id: Some(doctor_id),
            error: "invalid_distance".to_string(),
        });
    };
    let expires_at = obj
        .get("expires_at")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339);
    let Some(expires_at) = expires_at else {
        return Err(ItemError {
            event_id: Some(event_id),
            doctor_id: Some(doctor_id),
            error: "invalid_expires_at".to_string(),
        });
    };
    let remaining_ms = (expires_at - now).num_milliseconds();
    let delivery_closed = match kind {
        ItemKind::Offer => remaining_ms <= 0,
        // expires_at is the delivery window. Backend sends it at least 120s ahead.
        ItemKind::OfferEnded => remaining_ms < MIN_ENDED_REMAINING_MS,
    };
    if delivery_closed {
        return Err(ItemError {
            event_id: Some(event_id),
            doctor_id: Some(doctor_id),
            error: "expired".to_string(),
        });
    }
    if remaining_ms > MAX_OFFER_TTL_SECS * 1000 {
        return Err(ItemError {
            event_id: Some(event_id),
            doctor_id: Some(doctor_id),
            error: "expires_too_far".to_string(),
        });
    }
    let ttl_secs = ((remaining_ms as u64) + 999) / 1000;
    let expires_at_text = expires_at.to_rfc3339_opts(SecondsFormat::Millis, true);
    let created_at_text = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    let (category, title, body, entity_type, entity_data) = match kind {
        ItemKind::Offer => (
            CATEGORY,
            TITLE,
            BODY,
            ENTITY_TYPE,
            json!({
                "schema_version": OFFER_SCHEMA_VERSION,
                "request_id": &request_id,
                "distance_m": &distance,
                "expires_at": &expires_at_text,
            }),
        ),
        ItemKind::OfferEnded => (
            ENDED_CATEGORY,
            ENDED_TITLE,
            ENDED_BODY,
            ENDED_ENTITY_TYPE,
            json!({
                "kind": "offer_ended",
                "request_id": &request_id,
                "schema_version": OFFER_SCHEMA_VERSION,
                "distance_m": &distance,
                "expires_at": &expires_at_text,
            }),
        ),
    };
    let entity_data = entity_data.to_string();
    let fields = vec![
        ("id".to_string(), event_id.clone()),
        ("category".to_string(), category.to_string()),
        ("title".to_string(), title.to_string()),
        ("body".to_string(), body.to_string()),
        ("show".to_string(), SHOW.to_string()),
        ("created_at".to_string(), created_at_text),
        ("ttl".to_string(), expires_at_text),
        ("entity.type".to_string(), entity_type.to_string()),
        ("entity.id".to_string(), request_id),
        ("entity.data".to_string(), entity_data),
    ];
    Ok(PreparedOffer {
        event_id,
        doctor_id,
        fields,
        ttl_secs,
    })
}

fn bearer_credential(headers: &actix_web::http::header::HeaderMap) -> &str {
    let Some(value) = headers
        .get(actix_web::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return "";
    };
    let value = value.trim();
    let Some((scheme, credential)) = value.split_once(|c: char| c.is_whitespace()) else {
        return "";
    };
    if scheme.eq_ignore_ascii_case("bearer") {
        credential.trim()
    } else {
        ""
    }
}

fn optional_string(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_string)
}

fn unexpected_field(key: &str) -> String {
    if key.len() <= 64 && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        format!("unexpected_field:{key}")
    } else {
        "unexpected_field".to_string()
    }
}

fn distance_number(value: &Value) -> Option<serde_json::Number> {
    let number = value.as_number()?;
    let magnitude = number.as_f64()?;
    if magnitude.is_finite() && magnitude >= 0.0 {
        Some(number.clone())
    } else {
        None
    }
}

fn parse_rfc3339(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|timestamp| timestamp.with_timezone(&Utc))
}

fn json_error(status: StatusCode, error: &str) -> HttpResponse {
    HttpResponse::build(status).json(json!({ "error": error }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use uuid::Uuid;

    fn ids() -> (String, String, String) {
        (
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
        )
    }

    fn sample(now: DateTime<Utc>) -> Value {
        let (event_id, doctor_id, request_id) = ids();
        json!({
            "notifications": [{
                "event_id": event_id,
                "doctor_id": doctor_id,
                "schema_version": 1,
                "request_id": request_id,
                "distance_m": 840,
                "expires_at": (now + chrono::Duration::minutes(2)).to_rfc3339_opts(SecondsFormat::Secs, true),
            }]
        })
    }

    #[test]
    fn entity_data_is_only_the_offer_card_keys() {
        let now = Utc.with_ymd_and_hms(2026, 12, 3, 4, 0, 0).unwrap();
        let body = sample(now);
        let assessed = assess_notification_batch(&body, now).expect("batch");
        let AssessedItem::Ready(offer) = &assessed[0] else {
            panic!("expected a ready offer");
        };
        let mut fields = vec![("stream_id".to_string(), "1000-0".to_string())];
        fields.extend(offer.fields.clone());
        let decoded = decode_nested_json::<NotificationData>(fields).expect("decode");
        let data: Value = serde_json::from_str(&decoded.entity.data).expect("entity json");
        assert_eq!(data["schema_version"], json!(1));
        assert_eq!(data["request_id"].as_str().unwrap().len(), 36);
        assert_eq!(data["distance_m"], json!(840));
        assert!(data["expires_at"].as_str().unwrap().ends_with('Z'));
        assert!(data.get("patient_name").is_none());
        assert!(data.get("phone").is_none());
        assert!(data.get("address").is_none());
        assert_eq!(decoded.category, CATEGORY);
        assert_eq!(decoded.title, TITLE);
        assert!(!decoded.body.contains("phone"));
        assert!(offer.ttl_secs >= 119 && offer.ttl_secs <= 120);
    }

    #[test]
    fn clinical_or_contact_fields_are_rejected() {
        let now = Utc::now();
        let mut body = sample(now);
        body["notifications"][0]["phone"] = json!("+910000000000");
        let assessed = assess_notification_batch(&body, now).expect("batch");
        match &assessed[0] {
            AssessedItem::Rejected(error) => {
                assert_eq!(error.error, "unexpected_field:phone");
            }
            _ => panic!("phone must not be stored"),
        }
    }

    #[test]
    fn duplicate_event_ids_in_one_batch_collapse() {
        let now = Utc::now();
        let mut body = sample(now);
        let second = body["notifications"][0].clone();
        body["notifications"].as_array_mut().unwrap().push(second);
        let assessed = assess_notification_batch(&body, now).expect("batch");
        assert!(matches!(assessed[0], AssessedItem::Ready(_)));
        assert!(matches!(assessed[1], AssessedItem::Duplicate(_)));
    }

    #[test]
    fn an_expired_offer_is_rejected() {
        let now = Utc::now();
        let mut body = sample(now);
        body["notifications"][0]["expires_at"] =
            json!((now - chrono::Duration::seconds(1)).to_rfc3339());
        let assessed = assess_notification_batch(&body, now).expect("batch");
        match &assessed[0] {
            AssessedItem::Rejected(error) => assert_eq!(error.error, "expired"),
            _ => panic!("expired offer"),
        }
    }

    #[test]
    fn an_explicit_offer_keeps_the_matching_request_card() {
        let now = Utc::now();
        let mut body = sample(now);
        body["notifications"][0]["kind"] = json!("offer");
        let assessed = assess_notification_batch(&body, now).expect("batch");
        let AssessedItem::Ready(offer) = &assessed[0] else {
            panic!("kind offer");
        };
        assert_eq!(field(offer, "category"), CATEGORY);
        assert_eq!(field(offer, "entity.type"), ENTITY_TYPE);
        let data: Value = serde_json::from_str(field(offer, "entity.data")).expect("entity json");
        assert!(data.get("kind").is_none());
    }

    #[test]
    fn offer_ended_is_ready_when_expires_at_is_at_least_one_second_ahead() {
        let now = Utc.with_ymd_and_hms(2026, 12, 3, 4, 0, 0).unwrap();
        let mut body = sample(now);
        body["notifications"][0]["kind"] = json!("offer_ended");
        body["notifications"][0]["expires_at"] =
            json!((now + chrono::Duration::seconds(120)).to_rfc3339_opts(SecondsFormat::Secs, true));
        let assessed = assess_notification_batch(&body, now).expect("batch");
        let AssessedItem::Ready(offer) = &assessed[0] else {
            panic!("ended offer with a future delivery window");
        };
        assert_eq!(field(offer, "category"), ENDED_CATEGORY);
        assert_eq!(field(offer, "entity.type"), ENDED_ENTITY_TYPE);
        let data: Value = serde_json::from_str(field(offer, "entity.data")).expect("entity json");
        assert_eq!(data["kind"], json!("offer_ended"));
        assert_eq!(data["schema_version"], json!(1));
        assert_eq!(data["request_id"].as_str().unwrap().len(), 36);
        assert_eq!(data["distance_m"], json!(840));
        assert!(data["expires_at"].as_str().unwrap().ends_with('Z'));
        assert!(offer.ttl_secs >= 119 && offer.ttl_secs <= 120);
    }

    #[test]
    fn offer_ended_inside_one_second_is_rejected() {
        let now = Utc.with_ymd_and_hms(2026, 12, 3, 4, 0, 0).unwrap();
        let mut body = sample(now);
        body["notifications"][0]["kind"] = json!("offer_ended");
        body["notifications"][0]["expires_at"] = json!(
            (now + chrono::Duration::milliseconds(999)).to_rfc3339_opts(SecondsFormat::Millis, true)
        );
        let assessed = assess_notification_batch(&body, now).expect("batch");
        match &assessed[0] {
            AssessedItem::Rejected(error) => assert_eq!(error.error, "expired"),
            _ => panic!("offer_ended must be at least one second in the future"),
        }
    }

    #[test]
    fn an_unknown_kind_is_rejected() {
        let now = Utc::now();
        let mut body = sample(now);
        body["notifications"][0]["kind"] = json!("quote");
        let assessed = assess_notification_batch(&body, now).expect("batch");
        match &assessed[0] {
            AssessedItem::Rejected(error) => assert_eq!(error.error, "invalid_kind"),
            _ => panic!("unknown kind"),
        }
    }

    fn field<'a>(offer: &'a PreparedOffer, name: &str) -> &'a str {
        offer
            .fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .unwrap_or("")
    }
}
