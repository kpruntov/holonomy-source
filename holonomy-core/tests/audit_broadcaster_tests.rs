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
        trust_level: Default::default(),
        file_signature: "file1".to_string(),
        accessed_columns: None,
        business_purpose: "test".to_string(),
        action: Action::Read,
    });

    buffer.push(AuditEvent {
        timestamp: Utc::now(),
        user_hash: "user2".to_string(),
        trust_level: Default::default(),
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
        trust_level: Default::default(),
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
            trust_level: Default::default(),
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

#[test]
fn test_local_file_sink_strict_jsonl_file_uri_and_flush_now() {
    use holonomy_core::auth::jwt_validator::IdentityTrustLevel;

    let dir = tempfile::tempdir().unwrap();
    let nested_file = dir.path().join("nested").join("audit").join("events.jsonl");
    let file_uri = format!("file://{}", nested_file.display());

    let buffer = Arc::new(AuditRingBuffer::new(10));
    let broadcaster = AuditBroadcaster::new(
        buffer.clone(),
        SinkConfig::LocalFile(file_uri),
        10,
        Duration::from_secs(60),
        1,
    );

    buffer.push(AuditEvent {
        timestamp: Utc::now(),
        user_hash: "alice".to_string(),
        trust_level: IdentityTrustLevel::OfflineSigned,
        file_signature: "s3://bucket/a.parquet".to_string(),
        accessed_columns: Some(vec!["email".to_string()]),
        business_purpose: "analytics".to_string(),
        action: Action::Read,
    });
    buffer.push(AuditEvent {
        timestamp: Utc::now(),
        user_hash: "bob".to_string(),
        trust_level: IdentityTrustLevel::Declared,
        file_signature: "file:///tmp/b.parquet".to_string(),
        accessed_columns: None,
        business_purpose: "local_dev".to_string(),
        action: Action::Write,
    });

    let flushed = broadcaster.flush_now().expect("flush_now should succeed");
    assert_eq!(flushed, 2);
    assert!(buffer.is_empty());

    let content = std::fs::read_to_string(&nested_file).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2, "Expected strict JSONL (1 object per line)");

    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["user_hash"], "alice");
    assert_eq!(first["trust_level"], "offline_signed");
    assert!(
        matches!(
            first["license_status"].as_str(),
            Some("VALID") | Some("UNLICENSED")
        ),
        "Unexpected license_status: {}",
        first["license_status"]
    );

    let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(second["user_hash"], "bob");
    assert_eq!(second["trust_level"], "declared");

    // Verify flush_now() on SaaS sink does NOT drain or drop queued events
    let saas_buf = Arc::new(AuditRingBuffer::new(10));
    saas_buf.push(AuditEvent {
        timestamp: Utc::now(),
        user_hash: "keep_me".to_string(),
        trust_level: IdentityTrustLevel::Declared,
        file_signature: "s3://bucket/k.parquet".to_string(),
        accessed_columns: None,
        business_purpose: "analytics".to_string(),
        action: Action::Read,
    });
    let saas_bc = AuditBroadcaster::new(
        saas_buf.clone(),
        SinkConfig::SaaS("https://example.invalid/audit".to_string(), None),
        10,
        Duration::from_secs(60),
        1,
    );
    assert_eq!(saas_bc.flush_now().unwrap(), 0);
    assert_eq!(
        saas_buf.len(),
        1,
        "flush_now() on SaaS sink must never silently discard queued events"
    );
}

#[tokio::test]
async fn test_async_broadcaster_writes_strict_jsonl_file_uri() {
    use holonomy_core::auth::jwt_validator::IdentityTrustLevel;

    let dir = tempfile::tempdir().unwrap();
    let nested_file = dir.path().join("async_nested").join("events.jsonl");
    let file_uri = format!("FILE://{}", nested_file.display());

    let buffer = Arc::new(AuditRingBuffer::new(10));
    let broadcaster = AuditBroadcaster::new(
        buffer.clone(),
        SinkConfig::LocalFile(file_uri),
        2,
        Duration::from_millis(15),
        1,
    );
    let handle = broadcaster.start();

    for user in ["u1", "u2"] {
        buffer.push(AuditEvent {
            timestamp: Utc::now(),
            user_hash: user.to_string(),
            trust_level: IdentityTrustLevel::Mock,
            file_signature: "file:///tmp/test.parquet".to_string(),
            accessed_columns: None,
            business_purpose: "async_test".to_string(),
            action: Action::Read,
        });
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(content) = tokio::fs::read_to_string(&nested_file).await
            && content.lines().count() >= 2
        {
            handle.abort();
            let parsed: Vec<serde_json::Value> = content
                .lines()
                .map(|l| serde_json::from_str(l).expect("each line must be valid JSON object"))
                .collect();
            assert_eq!(parsed[0]["trust_level"], "mock");
            assert_eq!(parsed[1]["user_hash"], "u2");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Timed out waiting for async JSONL"
        );
        sleep(Duration::from_millis(20)).await;
    }
}
