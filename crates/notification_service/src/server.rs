/*  Copyright 2022-23, Juspay India Pvt Ltd
    This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License
    as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. This program
    is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more details. You should have received a copy of
    the GNU Affero General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.
*/

use crate::{
    action::{
        batch::{publish_notification_batch, BatchContext},
        healthcheck::Healthcheck,
        notification::NotificationService,
    },
    common::types::*,
    environment::{AppConfig, AppState},
    health_server::HealthServer,
    middleware::request_response_tracking::RequestResponseTrackingMiddlewareLayer,
    notification_server::NotificationServer,
    reader::{disconnect_all_streams, run_notification_reader},
    tools::prometheus::prometheus_metrics,
};
use actix_web::{web, App, HttpResponse, HttpServer};
use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use std::{
    env::var,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    signal::unix::{signal, SignalKind},
    sync::mpsc::{self, Receiver, Sender},
};
use shared::tools::logger::setup_tracing;
use tonic::transport::Server;
use tonic_web::GrpcWebLayer;
use tower_http::cors::{Any, CorsLayer};
use tracing::*;

const CONTROL_PLANE_CHANNEL_BUFFER: usize = 8_192;
const HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
const SINGLE_CONNECTION_OWNER_TTL: Duration = Duration::from_secs(60);

pub async fn run_server() -> Result<()> {
    let dhall_config_path = var("DHALL_CONFIG")
        .unwrap_or_else(|_| "./dhall-configs/dev/notification_service.dhall".to_string());
    let app_config = serde_dhall::from_file(dhall_config_path)
        .parse::<AppConfig>()
        .unwrap();

    let _guard = setup_tracing(app_config.logger_cfg);

    std::panic::set_hook(Box::new(|panic_info| {
        let payload = panic_info.payload();
        let message = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string panic payload>");
        match panic_info.location() {
            Some(location) => error!(
                "Panic Occured : {} at {}:{}:{}",
                message,
                location.file(),
                location.line(),
                location.column()
            ),
            None => error!("Panic Occured : {}", message),
        }
    }));

    let app_state = AppState::new(app_config).await;
    let shutdown_tx = app_state.shutdown_tx.clone();
    let mut grpc_shutdown = app_state.shutdown_rx.clone();
    let batch_ctx = BatchContext::from_app_state(&app_state);
    #[allow(clippy::type_complexity)]
    let (read_notification_tx, read_notification_rx): (
        Sender<(ClientId, SenderType, DateTime<Utc>)>,
        Receiver<(ClientId, SenderType, DateTime<Utc>)>,
    ) = mpsc::channel(CONTROL_PLANE_CHANNEL_BUFFER);

    let clients_tx: Arc<ReaderMap> = Arc::new(DashMap::with_capacity_and_hasher_and_shard_amount(
        16_384,
        FxBuildHasher::default(),
        (app_state.max_shards as usize).next_power_of_two().max(64),
    ));
    let parked_streams: Arc<ParkedStreams> =
        Arc::new(DashMap::with_hasher(FxBuildHasher::default()));

    let read_notification_thread = run_notification_reader(
        read_notification_rx,
        app_state.redis_pool.clone(),
        clients_tx.clone(),
        parked_streams.clone(),
        app_state.retry_delay_millis,
        app_state.sweep_delay_millis,
        app_state.expired_cleanup_delay_millis,
        app_state.max_shards,
        app_state.delivery_mode,
        app_state.stale_disconnect_guard,
        DeliveryPolicy::new(
            app_state.delivery_guarantee,
            app_state.max_delivery_attempts,
        ),
        app_state
            .single_connection_eviction
            .then_some(SINGLE_CONNECTION_OWNER_TTL),
    );

    let prometheus = prometheus_metrics();
    let http_server = HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(batch_ctx.clone()))
            .wrap(prometheus.clone())
            .route(
                "/health",
                web::get().to(|| {
                    Box::pin(async { HttpResponse::Ok().body("Notification Service Is Up!") })
                }),
            )
            .route(
                "/internal/v1/notifications/batch",
                web::post().to(publish_notification_batch),
            )
    })
    .bind((Ipv4Addr::UNSPECIFIED, app_state.http_server_port))
    .unwrap()
    .shutdown_timeout(60)
    .run();
    let http_handle = http_server.handle();

    let grpc_port = app_state.grpc_port;
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_headers(Any)
        .allow_methods(Any)
        .expose_headers(Any);
    let middleware = tower::ServiceBuilder::new()
        .layer(cors)
        .layer(GrpcWebLayer::new())
        .layer(RequestResponseTrackingMiddlewareLayer)
        .into_inner();
    let notification_service =
        NotificationService::new(read_notification_tx, clients_tx.clone(), app_state);
    let grpc_server = Server::builder()
        .accept_http1(true)
        .http2_keepalive_interval(Some(HTTP2_KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(HTTP2_KEEPALIVE_TIMEOUT))
        .layer(middleware)
        .add_service(NotificationServer::new(notification_service))
        .add_service(HealthServer::new(Healthcheck))
        .serve_with_shutdown(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, grpc_port)),
            async move {
                let _ = grpc_shutdown.wait_for(|stop| *stop).await;
            },
        );

    let mut http_task = tokio::spawn(http_server);
    let mut grpc_task = tokio::spawn(grpc_server);
    let mut reader_task = tokio::spawn(read_notification_thread);
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");

    tokio::select! {
        res = &mut http_task => {
            error!("[HTTP_SERVER_ENDED] : {:?}", res);
            Err(anyhow!("[HTTP_SERVER] : {:?}", res))
        }
        res = &mut grpc_task => {
            error!("[GRPC_SERVER_ENDED] : {:?}", res);
            Err(anyhow!("[GRPC_SERVER] : {:?}", res))
        }
        res = &mut reader_task => {
            error!("[READ_NOTIFICATION_ENDED] : {:?}", res);
            Err(anyhow!("[READ_NOTIFICATION] : {:?}", res))
        }
        _ = sigterm.recv() => {
            info!("SIGTERM received: shutting down");
            shutdown(shutdown_tx, &http_handle, &clients_tx, &parked_streams, &mut http_task, &mut grpc_task, &mut reader_task).await;
            Ok(())
        }
        _ = sigint.recv() => {
            info!("SIGINT received: shutting down");
            shutdown(shutdown_tx, &http_handle, &clients_tx, &parked_streams, &mut http_task, &mut grpc_task, &mut reader_task).await;
            Ok(())
        }
    }
}

async fn shutdown(
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    http_handle: &actix_web::dev::ServerHandle,
    clients_tx: &ReaderMap,
    parked_streams: &ParkedStreams,
    http_task: &mut tokio::task::JoinHandle<std::io::Result<()>>,
    grpc_task: &mut tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    reader_task: &mut tokio::task::JoinHandle<()>,
) {
    let _ = shutdown_tx.send(true);
    disconnect_all_streams(clients_tx, parked_streams);
    http_handle.stop(true).await;
    let grpc_result = grpc_task.await;
    let http_result = http_task.await;
    reader_task.abort();
    if let Err(err) = grpc_result {
        error!("[GRPC_SHUTDOWN] : {:?}", err);
    }
    if let Err(err) = http_result {
        error!("[HTTP_SHUTDOWN] : {:?}", err);
    }
}
