// @trace TASK-139
use chrono::Utc;
use holonomy_core::audit::broadcaster::{AuditBroadcaster, SinkConfig};
use holonomy_core::audit::ring_buffer::{Action, AuditEvent, AuditRingBuffer};
use holonomy_core::manager::license_manager::set_license_valid;
use std::sync::Arc;
use std::time::Duration;

use serial_test::serial;

struct LicenseResetGuard;

impl Drop for LicenseResetGuard {
    fn drop(&mut self) {
        set_license_valid(false);
    }
}

async fn wait_for_audit_line(path: &std::path::Path, timeout: Duration) -> String {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(content) = tokio::fs::read_to_string(path).await
            && content.contains('\n')
        {
            return content;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Timed out after {:?} waiting for audit line in {}",
            timeout,
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
#[serial]
async fn test_telemetry_injects_license_status_unlicensed() {
    let _guard = LicenseResetGuard;
    set_license_valid(false);

    let buffer = Arc::new(AuditRingBuffer::new(10));
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("audit.log");

    let sink = SinkConfig::LocalFile(file_path.to_string_lossy().to_string());

    let broadcaster = AuditBroadcaster::new(buffer.clone(), sink, 1, Duration::from_millis(10), 3);

    buffer.push(AuditEvent {
        timestamp: Utc::now(),
        user_hash: "test_hash".to_string(),
        trust_level: Default::default(),
        file_signature: "test_sig".to_string(),
        accessed_columns: None,
        business_purpose: "test".to_string(),
        action: Action::Read,
    });

    let handle = broadcaster.start();
    let content = wait_for_audit_line(&file_path, Duration::from_secs(5)).await;
    handle.abort();

    assert!(
        content.contains(r#""license_status":"UNLICENSED""#),
        "Payload should be UNLICENSED, got: {}",
        content
    );
}

#[tokio::test]
#[serial]
async fn test_telemetry_injects_license_status_valid() {
    let _guard = LicenseResetGuard;
    set_license_valid(true);

    let buffer = Arc::new(AuditRingBuffer::new(10));
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("audit2.log");

    let sink = SinkConfig::LocalFile(file_path.to_string_lossy().to_string());

    let broadcaster = AuditBroadcaster::new(buffer.clone(), sink, 1, Duration::from_millis(10), 3);

    buffer.push(AuditEvent {
        timestamp: Utc::now(),
        user_hash: "test_hash2".to_string(),
        trust_level: Default::default(),
        file_signature: "test_sig2".to_string(),
        accessed_columns: None,
        business_purpose: "test2".to_string(),
        action: Action::Write,
    });

    let handle = broadcaster.start();
    let content = wait_for_audit_line(&file_path, Duration::from_secs(5)).await;
    handle.abort();

    assert!(
        content.contains(r#""license_status":"VALID""#),
        "Payload should be VALID, got: {}",
        content
    );
}
