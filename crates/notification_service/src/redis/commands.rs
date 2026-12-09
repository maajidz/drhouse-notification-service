/*  Copyright 2022-23, Juspay India Pvt Ltd
    This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License
    as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. This program
    is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more details. You should have received a copy of
    the GNU Affero General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.
*/

use super::{keys::*, types::NotificationData};
use crate::{
    common::{
        types::*,
        utils::{decode_stream, hash_uuid},
    },
    tools::prometheus::MEASURE_DURATION,
};
use anyhow::Result;
use fred::{
    interfaces::{KeysInterface, PubsubInterface, StreamsInterface},
    types::{Expiration, SetOptions, XID},
};
use std::collections::HashMap;
use once_cell::sync::Lazy;
use regex::Regex;
use shared::measure_latency_duration;
use shared::redis::types::RedisConnectionPool;
use tracing::*;

static CLIENT_ID_FROM_STREAM_KEY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"N([0-9a-fA-F-]+)\{").expect("client-id regex"));

#[macros::measure_duration]
pub async fn set_client_id(
    redis_pool: &RedisConnectionPool,
    auth_token_expiry: &u32,
    token_origin: TokenOrigin,
    token: &str,
    ClientId(client_id): &ClientId,
) -> Result<()> {
    redis_pool
        .set_key_as_str(
            &client_details_key(token_origin, token),
            client_id,
            *auth_token_expiry,
        )
        .await?;
    Ok(())
}

#[macros::measure_duration]
pub async fn get_client_id(
    redis_pool: &RedisConnectionPool,
    token_origin: TokenOrigin,
    token: &str,
) -> Result<Option<ClientId>> {
    Ok(redis_pool
        .get_key_as_str(&client_details_key(token_origin, token))
        .await?
        .map(ClientId))
}

#[macros::measure_duration]
pub async fn claim_client_owner(
    redis_pool: &RedisConnectionPool,
    ClientId(client_id): &ClientId,
    InstanceId(instance_id): &InstanceId,
    owner_ttl_seconds: u64,
) -> Result<Option<InstanceId>> {
    let previous_owner: Option<String> = redis_pool
        .writer_pool
        .next()
        .set(
            client_owner_key(client_id),
            instance_id.as_str(),
            Some(Expiration::EX(owner_ttl_seconds as i64)),
            None,
            true,
        )
        .await?;
    Ok(previous_owner.map(InstanceId))
}

#[macros::measure_duration]
pub async fn publish_client_connect(
    redis_pool: &RedisConnectionPool,
    InstanceId(owner): &InstanceId,
    message: &ClientConnectMessage,
) -> Result<()> {
    redis_pool
        .writer_pool
        .next()
        .publish::<(), _, _>(
            client_connect_channel_key(owner),
            serde_json::to_string(message)?,
        )
        .await?;
    Ok(())
}

#[macros::measure_duration]
pub async fn read_client_notification(
    redis_pool: &RedisConnectionPool,
    client_id: &ClientId,
    Shard(shard): &Shard,
    start_id: &StreamEntry,
) -> Result<Vec<NotificationData>> {
    let notifications = redis_pool
        .xread(
            vec![notification_client_key(&client_id.inner(), shard)],
            vec![start_id.inner()],
            None,
        )
        .await?;

    Ok(decode_stream::<NotificationData>(notifications)?
        .into_values()
        .flatten()
        .collect())
}

#[macros::measure_duration]
pub async fn read_client_notifications(
    redis_pool: &RedisConnectionPool,
    clients_with_cursors: Vec<(ClientId, StreamEntry)>,
    Shard(shard): &Shard,
) -> Result<Vec<(ClientId, Vec<NotificationData>)>> {
    if clients_with_cursors.is_empty() {
        return Ok(Vec::default());
    }

    let (client_stream_keys, client_stream_ids): (Vec<String>, Vec<String>) = clients_with_cursors
        .into_iter()
        .map(|(ClientId(client_id), start_id)| {
            (notification_client_key(&client_id, shard), start_id.inner())
        })
        .unzip();

    let notifications = redis_pool
        .xread(
            client_stream_keys.to_owned(),
            client_stream_ids.to_owned(),
            None,
        )
        .await?;
    let notifications = decode_stream::<NotificationData>(notifications)?;

    let mut result = Vec::default();
    for (key, val) in notifications {
        match CLIENT_ID_FROM_STREAM_KEY
            .captures(&key)
            .and_then(|captures| captures.get(1).map(|m| m.as_str()))
        {
            Some(client_id) => result.push((ClientId(client_id.to_string()), val)),
            None => {
                error!("Regex Match Failed For Key: {}, Shard: {}", key, shard);
                continue;
            }
        }
    }

    Ok(result)
}

#[macros::measure_duration]
pub async fn clean_up_notification(
    redis_pool: &RedisConnectionPool,
    client_id: &str,
    notification_stream_id: &str,
    Shard(shard): &Shard,
) -> Result<()> {
    redis_pool
        .xdel(
            &notification_client_key(client_id, shard),
            notification_stream_id,
        )
        .await?;
    Ok(())
}

#[macros::measure_duration]
pub async fn clean_up_notifications_batch(
    redis_pool: &RedisConnectionPool,
    shard: u64,
    per_client: Vec<(String, Vec<String>)>,
) -> Result<()> {
    let items: Vec<(String, Vec<String>)> = per_client
        .into_iter()
        .filter(|(_, ids)| !ids.is_empty())
        .map(|(client_id, ids)| (notification_client_key(&client_id, &shard), ids))
        .collect();
    redis_pool.xdel_pipelined(items).await?;
    Ok(())
}

pub enum OfferWrite {
    Published { stream_id: String },
    Duplicate,
}

/// Repair reads only. The duplicate hot path is one XRANGE of the stored id.
const EVENT_LOOKUP_LIMIT: u64 = 64;

fn stream_entry_id(value: &str) -> Option<&str> {
    let (millis, seq) = value.split_once('-')?;
    if millis.is_empty()
        || seq.is_empty()
        || !millis.bytes().all(|byte| byte.is_ascii_digit())
        || !seq.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some(value)
}

fn matching_entry(entries: Vec<(String, HashMap<String, String>)>, event_id: &str) -> Option<String> {
    entries.into_iter().find_map(|(id, fields)| {
        (fields.get("id").map(String::as_str) == Some(event_id)).then_some(id)
    })
}

async fn read_entries<C>(
    client: &C,
    stream_key: &str,
    start: &str,
    end: &str,
    count: u64,
    reverse: bool,
) -> Result<Vec<(String, HashMap<String, String>)>>
where
    C: StreamsInterface + Sync,
{
    if reverse {
        Ok(client
            .xrevrange_values::<String, String, String, _, _, _>(stream_key, end, start, Some(count))
            .await?)
    } else {
        Ok(client
            .xrange_values::<String, String, String, _, _, _>(stream_key, start, end, Some(count))
            .await?)
    }
}

/// Point read when the dedupe key already stores a stream id. A miss falls back to a
/// bounded reverse read so a legacy flag cannot force a walk from `0-0`.
async fn find_event_entry<C>(
    client: &C,
    stream_key: &str,
    event_id: &str,
    hinted: &str,
) -> Result<Option<String>>
where
    C: StreamsInterface + Sync,
{
    if let Some(stream_id) = stream_entry_id(hinted) {
        let found = matching_entry(
            read_entries(client, stream_key, stream_id, stream_id, 1, false).await?,
            event_id,
        );
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(matching_entry(
        read_entries(client, stream_key, "-", "+", EVENT_LOOKUP_LIMIT, true).await?,
        event_id,
    ))
}

/// Used after this call has already XADDed. A scan would see our own new entry and
/// treat it as proof that the other writer stored the event.
async fn pointed_entry_present<C>(
    client: &C,
    stream_key: &str,
    event_id: &str,
    hinted: &str,
) -> Result<bool>
where
    C: StreamsInterface + Sync,
{
    let Some(stream_id) = stream_entry_id(hinted) else {
        return Ok(false);
    };
    Ok(matching_entry(
        read_entries(client, stream_key, stream_id, stream_id, 1, false).await?,
        event_id,
    )
    .is_some())
}

async fn extend_stream_ttl<C>(client: &C, stream_key: &str, ttl_secs: u64) -> Result<()>
where
    C: KeysInterface + Sync,
{
    let current_ttl: i64 = client.ttl(stream_key).await?;
    if current_ttl < 0 || (current_ttl as u64) < ttl_secs {
        client
            .expire::<(), _>(stream_key, ttl_secs as i64)
            .await?;
    }
    Ok(())
}

async fn remember_stream_id<C>(
    client: &C,
    event_key: &str,
    stream_id: &str,
    ttl_secs: u64,
) -> Result<()>
where
    C: KeysInterface + Sync,
{
    client
        .set::<(), _, _>(
            event_key,
            stream_id,
            Some(Expiration::EX(ttl_secs as i64)),
            None::<SetOptions>,
            false,
        )
        .await?;
    Ok(())
}

async fn wake_doctor<C>(client: &C, doctor_id: &str)
where
    C: PubsubInterface + Sync,
{
    let Ok(message) = serde_json::to_string(&NotificationMessage {
        stream_id: doctor_id.to_string(),
        timestamp: chrono::Utc::now(),
    }) else {
        return;
    };
    if let Err(err) = client
        .publish::<(), _, _>(pubsub_channel_key(), message)
        .await
    {
        error!(
            "active-notification publish failed for doctor {doctor_id}; sweep will deliver the stored entry: {err}"
        );
    }
}

pub async fn write_doctor_offer(
    redis_pool: &RedisConnectionPool,
    max_shards: u64,
    doctor_id: &str,
    event_id: &str,
    fields: Vec<(String, String)>,
    ttl_secs: u64,
) -> Result<OfferWrite> {
    if max_shards == 0 {
        return Err(anyhow::anyhow!("max_shards is 0"));
    }
    let ttl_secs = ttl_secs.max(1);
    let client = redis_pool.writer_pool.next();
    let event_key = notification_event_key(event_id);
    let shard = (hash_uuid(doctor_id) % max_shards as u128) as u64;
    let stream_key = notification_client_key(doctor_id, &shard);

    // Duplicate only when the stream entry is present. A claimed key with no entry
    // is the crash window: append again and return published.
    let existing: Option<String> = client.get(event_key.as_str()).await?;
    if let Some(stored) = existing.as_deref() {
        if let Some(found) = find_event_entry(client, &stream_key, event_id, stored).await? {
            if found != stored {
                let _ = remember_stream_id(client, &event_key, &found, ttl_secs).await;
            }
            let _ = extend_stream_ttl(client, &stream_key, ttl_secs).await;
            return Ok(OfferWrite::Duplicate);
        }
    }

    let stream_id = match client
        .xadd::<String, _, _, _, _>(stream_key.as_str(), false, None::<()>, XID::Auto, fields)
        .await
    {
        Ok(stream_id) => stream_id,
        Err(err) => {
            // Delete only the stale claim this attempt already saw. A concurrent
            // writer may have XADDed and stored a new id; that key must stay.
            if let Some(stale) = existing.as_deref() {
                if let Ok(Some(current)) = client.get::<Option<String>, _>(event_key.as_str()).await
                {
                    if current == stale {
                        let _ = client.del::<(), _>(event_key.as_str()).await;
                    }
                }
            }
            return Err(err.into());
        }
    };

    let duplicate = if existing.is_none() {
        let claimed: Option<String> = client
            .set(
                event_key.as_str(),
                stream_id.as_str(),
                Some(Expiration::EX(ttl_secs as i64)),
                Some(SetOptions::NX),
                false,
            )
            .await?;
        if claimed.is_some() {
            false
        } else {
            let winner: Option<String> = client.get(event_key.as_str()).await?;
            let winner_id = winner.as_deref().unwrap_or("");
            if winner_id == stream_id {
                false
            } else if pointed_entry_present(client, &stream_key, event_id, winner_id).await? {
                // The other append is the stored event. Drop the extra copy. Keep their key.
                client
                    .xdel::<(), _, _>(stream_key.as_str(), stream_id.as_str())
                    .await?;
                true
            } else {
                remember_stream_id(client, &event_key, &stream_id, ttl_secs).await?;
                false
            }
        }
    } else {
        // Key existed and the entry was missing. Point it at the append we just wrote.
        remember_stream_id(client, &event_key, &stream_id, ttl_secs).await?;
        false
    };

    if duplicate {
        let _ = extend_stream_ttl(client, &stream_key, ttl_secs).await;
        return Ok(OfferWrite::Duplicate);
    }

    // The entry and NSE key are durable. Wake before the TTL update so a failed
    // expire cannot hide the offer, and do not delete either after this point.
    wake_doctor(client, doctor_id).await;
    extend_stream_ttl(client, &stream_key, ttl_secs).await?;
    Ok(OfferWrite::Published { stream_id })
}

#[cfg(test)]
mod tests {
    use super::stream_entry_id;

    #[test]
    fn dedupe_value_is_a_stream_id() {
        assert_eq!(stream_entry_id("1710000000000-0"), Some("1710000000000-0"));
        assert_eq!(stream_entry_id("1710000000000-12"), Some("1710000000000-12"));
        assert_eq!(stream_entry_id("1"), None);
        assert_eq!(stream_entry_id("published"), None);
        assert_eq!(stream_entry_id("-1"), None);
        assert_eq!(stream_entry_id("12-"), None);
    }
}

pub async fn refresh_client_owner_if_self(
    redis_pool: &RedisConnectionPool,
    ClientId(client_id): &ClientId,
    InstanceId(instance_id): &InstanceId,
    owner_ttl: std::time::Duration,
) -> Result<bool> {
    let key = client_owner_key(client_id);
    let client = redis_pool.writer_pool.next();
    let current: Option<String> = client.get(key.as_str()).await?;
    if current.as_deref() != Some(instance_id.as_str()) {
        return Ok(false);
    }
    client
        .expire::<(), _>(key.as_str(), owner_ttl.as_secs() as i64)
        .await?;
    Ok(true)
}
