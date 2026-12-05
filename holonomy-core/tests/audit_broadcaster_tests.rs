// @trace TASK-019
use chrono::Utc;
use mockito::Server;
use std::sync::Arc;
use tokio::time::{Duration, sleep};

use holonomy_core::audit::broadcaster::{AuditBroadcaster, SinkConfig};
use holonomy_core::audit::ring_buffer::{Action, AuditEvent, AuditRingBuffer};

#[tokio::test]
async fn test_broadcaster_batch_send() {
    let mut server = Server::new_async().await;

    // We expect a POST to /audit
    let mock = server
        .mock("POST", "/audit")
        .match_header("content-type", "application/json")
        .match_header("authorization", "Bearer test_auth_token")
        .with_status(200)
        .with_body(r#"{"status": "ok"}"#)
        .expect(1)
        .create_async()
        .await;

    let buffer = Arc::new(AuditRingBuffer::new(100));
    let endpoint = format!("{}/audit", server.url());

    let broadcaster = AuditBroadcaster::new(
        buffer.clone(),
        SinkConfig::SaaS(endpoint, Some("test_auth_token".to_string())),
        2,                         // batch_size
        Duration::from_millis(50), // flush_interval
        3,                         // max_retries
    );

    let handle = broadcaster.start();

    // Push 2 events
    buffer.push(AuditEvent {
        timestamp: Utc::now(),
        user_hash: "user1".to_string(),
        file_signature: "file1".to_string(),
        accessed_columns: None,
        business_purpose: "test".to_string(),
        action: Action::Read,
    });

    buffer.push(AuditEvent {
        timestamp: Utc::now(),
        user_hash: "user2".to_string(),
        file_signature: "file2".to_string(),
        accessed_columns: None,
        business_purpose: "test".to_string(),
        action: Action::Write,
    });

    // Poll until the broadcaster flushes the batch (avoids fixed-sleep CI races)
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !mock.matched_async().await {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }

    mock.assert_async().await;

    handle.abort();
}

#[tokio::test]
async fn test_broadcaster_retry_backoff() {
    let mut server = Server::new_async().await;

    // First 2 times fail, 3rd time succeeds
    let mock_fail = server
        .mock("POST", "/audit")
        .with_status(500)
        .expect(2)
        .create_async()
        .await;

    let mock_success = server
        .mock("POST", "/audit")
        .with_status(200)
        .expect(1)
        .create_async()
        .await;

    let buffer = Arc::new(AuditRingBuffer::new(100));
    let endpoint = format!("{}/audit", server.url());

    let broadcaster = AuditBroadcaster::new(
        buffer.clone(),
        SinkConfig::SaaS(endpoint, None),
        1,                         // batch_size
        Duration::from_millis(10), // flush_interval
        3,                         // max_retries
    );

    let handle = broadcaster.start();

    buffer.push(AuditEvent {
        timestamp: Utc::now(),
        user_hash: "user3".to_string(),
        file_signature: "file3".to_string(),
        accessed_columns: None,
        business_purpose: "retry_test".to_string(),
        action: Action::Read,
    });

    // Poll until initial failures and final retry succeed (avoids fixed-sleep CI races)
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(mock_fail.matched_async().await && mock_success.matched_async().await) {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }

    mock_fail.assert_async().await;
    mock_success.assert_async().await;

    handle.abort();
}

#[tokio::test]
async fn test_broadcaster_offline_endpoint_non_blocking() {
    // Bind and immediately drop a TCP listener to obtain an unreachable local endpoint
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let buffer = Arc::new(AuditRingBuffer::new(100));
    let endpoint = format!("http://{}/audit", addr);

    let broadcaster = AuditBroadcaster::new(
        buffer.clone(),
        SinkConfig::SaaS(endpoint, None),
        5,                         // batch_size
        Duration::from_millis(10), // flush_interval
        1,                         // max_retries
    );

    let handle = broadcaster.start();

    let start = std::time::Instant::now();
    for i in 0..25 {
        buffer.push(AuditEvent {
            timestamp: Utc::now(),
            user_hash: format!("offline_user_{}", i),
            file_signature: "file_offline".to_string(),
            accessed_columns: None,
            business_purpose: "offline_test".to_string(),
            action: Action::Read,
        });
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "Enqueuing audit events blocked for {:?}",
        elapsed
    );

    // Wait long enough for retries to exhaust and batches to drop cleanly
    sleep(Duration::from_millis(600)).await;
    assert!(
        !handle.is_finished(),
        "Broadcaster task panicked or exited on unreachable endpoint"
    );

    handle.abort();
}
