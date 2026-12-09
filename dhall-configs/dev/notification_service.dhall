{- Notification Redis is this service's own cluster, separate from location Redis.
   Dev listens on 30001. Required memory policy: noeviction.
   Evicting keys drops unacked offer streams.
   Runtime secrets are environment variables, not this file.
   Use the same values as the DrHouse API:
     REALTIME_SESSION_SECRET verifies doctor StreamPayload JWTs (HS256).
       Claims: sub=<doctors.id>, aud=notification, purpose=notification_stream, iat, exp.
       TTL is 900 seconds. aud=location and purpose=location_ingest are rejected.
     INTERNAL_SERVICE_CREDENTIAL is the bearer for POST /internal/v1/notifications/batch.
   If either is unset, that path fails closed. Do not commit either value. -}
let redis_cfg = {
    host = "127.0.0.1",
    port = 30001,
    cluster_enabled = True,
    cluster_urls = [""],
    use_legacy_version = False,
    pool_size = 5,
    reconnect_max_attempts = 10,
    reconnect_delay = 5000,
    default_ttl = 3600,
    default_hash_ttl = 3600,
    stream_read_count = 100,
    partition = 0,
    broadcast_channel_capacity = 10000
}

let LogLevel = < TRACE | DEBUG | INFO | WARN | ERROR | OFF >

let DeliveryMode = < Sweep | Pubsub >

let DeliveryGuarantee = < AtMostOnce | AtLeastOnce >

let logger_cfg = {
    level = LogLevel.INFO,
    log_to_file = False
}

in {
    grpc_port = 50051,
    http_server_port = 9091,
    logger_cfg = logger_cfg,
    redis_cfg = redis_cfg,
    max_shards = +128,
    channel_buffer = 100000,
    -- Not the StreamPayload lifetime. That stream stays open until the client or SIGTERM.
    request_timeout_seconds = 60,
    retry_delay_millis = 1000,
    -- Pub/Sub is the wake-up. This sweep is only a slow safety net.
    sweep_delay_millis = 30000,
    expired_cleanup_delay_millis = 50,
    delivery_mode = DeliveryMode.Pubsub,
    -- A disconnect clears the session only when that stream token still owns the slot.
    stale_disconnect_guard = True,
    delivery_guarantee = DeliveryGuarantee.AtLeastOnce,
    max_delivery_attempts = 5,
    single_connection_eviction = True
}
