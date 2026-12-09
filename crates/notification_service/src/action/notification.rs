/*  Copyright 2022-23, Juspay India Pvt Ltd
    This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License
    as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. This program
    is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more details. You should have received a copy of
    the GNU Affero General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.
*/

use crate::{
    common::{
        session::{verify_notification_session, SessionError},
        types::*,
        utils::abs_diff_utc_as_sec,
    },
    environment::AppState,
    notification_client_connection_duration, notification_latency,
    notification_server::Notification,
    redis::commands::{clean_up_notification, get_client_id, set_client_id},
    tools::prometheus::{
        DELIVERED_NOTIFICATIONS, MEASURE_DURATION, NOTIFICATION_CLIENT_CONNECTION_DURATION,
        NOTIFICATION_HEARTBEATS, NOTIFICATION_LATENCY, UNMATCHED_ACKS,
    },
    NotificationAck, NotificationPayload,
};
use chrono::{DateTime, Utc};
use futures::Stream;
use shared::measure_latency_duration;
use std::{pin::Pin, str::FromStr};
use tokio::{
    sync::mpsc,
    time::{sleep, Instant},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{metadata::MetadataMap, Request, Response, Status};
use tracing::*;

#[allow(clippy::type_complexity)]
pub struct NotificationService {
    read_notification_tx: mpsc::Sender<(ClientId, SenderType, DateTime<Utc>)>,
    clients_tx: std::sync::Arc<ReaderMap>,
    app_state: AppState,
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum AckClass {
    Heartbeat,
    Ignore,
    Ack(String),
}

fn classify_ack(ack: &NotificationAck) -> AckClass {
    if ack.heartbeat {
        return AckClass::Heartbeat;
    }
    if ack.id.is_empty() {
        AckClass::Ignore
    } else {
        AckClass::Ack(ack.id.clone())
    }
}

impl NotificationService {
    #[allow(clippy::type_complexity)]
    pub fn new(
        read_notification_tx: mpsc::Sender<(ClientId, SenderType, DateTime<Utc>)>,
        clients_tx: std::sync::Arc<ReaderMap>,
        app_state: AppState,
    ) -> Self {
        NotificationService {
            read_notification_tx,
            clients_tx,
            app_state,
        }
    }

    async fn authenticate_doctor(
        &self,
        metadata: &MetadataMap,
    ) -> Result<(ClientId, TokenOrigin), Status> {
        if self.app_state.is_shutting_down() {
            return Err(Status::unavailable("shutting down"));
        }
        let origin = metadata
            .get("token-origin")
            .and_then(|value| value.to_str().ok())
            .and_then(|origin| TokenOrigin::from_str(origin).ok());
        if origin != Some(TokenOrigin::DriverApp) {
            return Err(Status::permission_denied("TOKEN_ORIGIN_REJECTED"));
        }
        let token = metadata
            .get("token")
            .and_then(|value| value.to_str().ok())
            .filter(|token| !token.is_empty())
            .ok_or_else(|| Status::unauthenticated("NOTIFICATION_SESSION_REJECTED"))?;
        let Some(secret) = self.app_state.notification_session_secret.as_deref() else {
            return Err(Status::unavailable("NOTIFICATION_SESSION_UNCONFIGURED"));
        };

        match get_client_id(&self.app_state.redis_pool, TokenOrigin::DriverApp, token).await {
            Ok(Some(client_id)) => return Ok((client_id, TokenOrigin::DriverApp)),
            Ok(None) => {}
            Err(_) => {
                error!("notification session cache read failed");
                return Err(Status::unavailable("NOTIFICATION_SESSION_UNAVAILABLE"));
            }
        }

        let verified = match verify_notification_session(secret, token, Utc::now().timestamp()) {
            Ok(verified) => verified,
            Err(err) => {
                warn!("notification session rejected: {}", err.as_str());
                return Err(session_status(err));
            }
        };
        let ttl = u32::try_from(verified.expires_in_secs).unwrap_or(u32::MAX);
        if let Err(_) = set_client_id(
            &self.app_state.redis_pool,
            &ttl,
            TokenOrigin::DriverApp,
            token,
            &verified.doctor_id,
        )
        .await
        {
            error!("notification session cache write failed");
            return Err(Status::unavailable("NOTIFICATION_SESSION_UNAVAILABLE"));
        }
        Ok((verified.doctor_id, TokenOrigin::DriverApp))
    }
}

fn session_status(_err: SessionError) -> Status {
    Status::unauthenticated("NOTIFICATION_SESSION_REJECTED")
}

#[tonic::async_trait]
impl Notification for NotificationService {
    type StreamPayloadStream =
        Pin<Box<dyn Stream<Item = Result<NotificationPayload, Status>> + Send + Sync>>;

    type ServerStreamPayloadStream =
        Pin<Box<dyn Stream<Item = Result<NotificationPayload, Status>> + Send + Sync>>;

    async fn server_stream_payload(
        &self,
        request: Request<NotificationAck>,
    ) -> Result<Response<Self::ServerStreamPayloadStream>, Status> {
        let start_time = Instant::now();
        let (ClientId(client_id), token_origin) =
            self.authenticate_doctor(request.metadata()).await?;
        info!("Connection Successful - ClientId : {client_id}");

        let session_id = request
            .metadata()
            .get("session-id")
            .and_then(|origin| origin.to_str().ok())
            .map(|origin| SessionID(origin.to_string()));

        let (client_tx, client_rx) = mpsc::channel(self.app_state.channel_buffer);
        let read_notification_tx = self.read_notification_tx.clone();
        let request_timeout_seconds = self.app_state.request_timeout_seconds;
        let mut shutdown = self.app_state.shutdown_rx.clone();
        let stream_token = StreamToken::next();
        let add_client_tx_start_time = Instant::now();
        if let Err(err) = read_notification_tx
            .send((
                ClientId(client_id.to_owned()),
                SenderType::ClientConnection((
                    session_id.to_owned(),
                    stream_token,
                    client_tx,
                    token_origin,
                )),
                Utc::now(),
            ))
            .await
        {
            error!(
                "Failed to Send Data to Notification Reader for Client : {}, Error : {:?}",
                client_id, err
            );
        }
        measure_latency_duration!("add_client_tx", add_client_tx_start_time);

        tokio::spawn(async move {
            tokio::select! {
                _ = sleep(request_timeout_seconds) => {
                    info!("Client ({}) Timed Out", client_id);
                    notification_client_connection_duration!(
                        "TIMED_OUT",
                        start_time,
                        token_origin.as_str()
                    );
                }
                _ = shutdown.wait_for(|stop| *stop) => {
                    info!("Client ({}) shutting down", client_id);
                    notification_client_connection_duration!(
                        "SHUTDOWN",
                        start_time,
                        token_origin.as_str()
                    );
                }
            }
            detach_client(
                &read_notification_tx,
                &client_id,
                session_id,
                stream_token,
                token_origin,
            )
            .await;
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(client_rx))))
    }

    async fn stream_payload(
        &self,
        request: Request<tonic::Streaming<NotificationAck>>,
    ) -> Result<Response<Self::StreamPayloadStream>, Status> {
        let start_time = Instant::now();
        let (ClientId(client_id), token_origin) =
            self.authenticate_doctor(request.metadata()).await?;
        if self.app_state.is_shutting_down() {
            return Err(Status::unavailable("shutting down"));
        }
        info!("Connection Successful - ClientId : {client_id}");

        let (client_tx, client_rx) = mpsc::channel(self.app_state.channel_buffer);
        let read_notification_tx = self.read_notification_tx.clone();
        let redis_pool = self.app_state.redis_pool.clone();
        let clients_tx_for_ack = self.clients_tx.clone();
        let mut shutdown = self.app_state.shutdown_rx.clone();
        let stream_token = StreamToken::next();
        let add_client_tx_start_time = Instant::now();
        if let Err(err) = read_notification_tx
            .send((
                ClientId(client_id.to_owned()),
                SenderType::ClientConnection((None, stream_token, client_tx, token_origin)),
                Utc::now(),
            ))
            .await
        {
            error!(
                "Failed to Send Data to Notification Reader for Client : {}, Error : {:?}",
                client_id, err
            );
        }
        measure_latency_duration!("add_client_tx", add_client_tx_start_time);

        tokio::spawn(async move {
            let mut stream = request.into_inner();
            loop {
                tokio::select! {
                    biased;
                    // wait_for's Ref holds a std RwLock guard, which is not Send.
                    // Drop it inside this future so the select arm can await detach.
                    _ = async {
                        drop(shutdown.wait_for(|stop| *stop).await);
                    } => {
                        info!("Client ({}) shutting down", client_id);
                        notification_client_connection_duration!(
                            "SHUTDOWN",
                            start_time,
                            token_origin.as_str()
                        );
                        detach_client(
                            &read_notification_tx,
                            &client_id,
                            None,
                            stream_token,
                            token_origin,
                        )
                        .await;
                        break;
                    }
                    incoming = stream.message() => {
                        match incoming {
                            Ok(Some(notification_ack)) => match classify_ack(&notification_ack) {
                                AckClass::Heartbeat => {
                                    NOTIFICATION_HEARTBEATS.inc();
                                }
                                AckClass::Ignore => {}
                                AckClass::Ack(notification_id) => {
                                    acknowledge_notification(
                                        &clients_tx_for_ack,
                                        &redis_pool,
                                        &client_id,
                                        &notification_id,
                                        token_origin,
                                    )
                                    .await;
                                }
                            },
                            Ok(None) => {
                                info!("Client ({}) Disconnected", client_id);
                                notification_client_connection_duration!(
                                    "DISCONNECTED",
                                    start_time,
                                    token_origin.as_str()
                                );
                                detach_client(
                                    &read_notification_tx,
                                    &client_id,
                                    None,
                                    stream_token,
                                    token_origin,
                                )
                                .await;
                                break;
                            }
                            Err(err) => {
                                info!("Client ({}) Disconnected : {}", client_id, err);
                                notification_client_connection_duration!(
                                    "DISCONNECTED",
                                    start_time,
                                    token_origin.as_str()
                                );
                                detach_client(
                                    &read_notification_tx,
                                    &client_id,
                                    None,
                                    stream_token,
                                    token_origin,
                                )
                                .await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(client_rx))))
    }
}

async fn acknowledge_notification(
    clients_tx: &ReaderMap,
    redis_pool: &shared::redis::types::RedisConnectionPool,
    client_id: &str,
    notification_id: &str,
    token_origin: TokenOrigin,
) {
    let notification_id = NotificationId(notification_id.to_string());
    let (active_opt, shard_opt) = match clients_tx.get(&ClientId(client_id.to_string())) {
        Some(entry) => {
            let shard = entry.value().shard.clone();
            let active = match &entry.value().sessions {
                SessionMap::Single((_, _, _, active)) => Some(active.clone()),
                SessionMap::Multi(sessions) => sessions.values().next().map(|(_, active)| active.clone()),
            };
            (active, Some(shard))
        }
        None => (None, None),
    };
    let acked = active_opt.and_then(|active| {
        let mut guard = active.lock();
        guard.acknowledge(&notification_id)
    });
    if let (Some(acked), Some(shard)) = (acked, shard_opt) {
        if let Some(sent_at) = acked.sent_at {
            notification_latency!(sent_at, "ACK", "client", "first", token_origin.as_str());
        }
        DELIVERED_NOTIFICATIONS
            .with_label_values(&[&acked.category, token_origin.as_str()])
            .inc();
        if let Some(stream_id) = acked.stream_id_to_delete {
            if let Err(err) =
                clean_up_notification(redis_pool, client_id, &stream_id.inner(), &shard).await
            {
                error!(
                    "[Notification Service Error] - Error in clean_up_notification : {}",
                    err
                );
            }
        }
    } else {
        UNMATCHED_ACKS.inc();
    }
}

async fn detach_client(
    read_notification_tx: &mpsc::Sender<(ClientId, SenderType, DateTime<Utc>)>,
    client_id: &str,
    session_id: Option<SessionID>,
    stream_token: StreamToken,
    token_origin: TokenOrigin,
) {
    if let Err(err) = read_notification_tx
        .send((
            ClientId(client_id.to_owned()),
            SenderType::ClientDisconnection((session_id, stream_token, token_origin)),
            Utc::now(),
        ))
        .await
    {
        error!(
            "Failed to remove client's ({}) instance from Reader : {:?}",
            client_id, err
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_is_not_an_acknowledgement() {
        assert_eq!(
            classify_ack(&NotificationAck {
                id: String::new(),
                heartbeat: true,
            }),
            AckClass::Heartbeat
        );
        assert_eq!(
            classify_ack(&NotificationAck {
                id: "offer-1".to_string(),
                heartbeat: true,
            }),
            AckClass::Heartbeat
        );
        assert_eq!(
            classify_ack(&NotificationAck {
                id: String::new(),
                heartbeat: false,
            }),
            AckClass::Ignore
        );
        assert_eq!(
            classify_ack(&NotificationAck {
                id: "offer-1".to_string(),
                heartbeat: false,
            }),
            AckClass::Ack("offer-1".to_string())
        );
    }

    #[test]
    fn stream_payload_does_not_wrap_the_ack_loop_in_a_timeout() {
        let source = include_str!("notification.rs");
        let start = source
            .find("async fn stream_payload")
            .expect("stream_payload");
        let rest = &source[start..];
        let end = rest.find("async fn acknowledge_notification").expect("next fn");
        let function = &rest[..end];
        assert!(!function.contains("timeout("));
        assert!(function.contains("classify_ack"));
        assert!(function.contains("shutdown.wait_for"));
    }
}
