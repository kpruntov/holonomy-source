// @trace TASK-076
use crate::manager::policy_manager::{PolicyError, PolicyProvider};
use crate::policy::manifest::PolicyLevel;
use aws_sdk_s3::Client;

pub struct S3PolicyProvider {
    bucket: String,
    client: Client,
}

impl S3PolicyProvider {
    pub fn new(bucket: String, endpoint: Option<String>, region_name: Option<String>) -> Self {
        let do_async = async move {
            let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
            if let Some(ep) = endpoint {
                loader = loader.endpoint_url(ep);
            }
            if let Some(reg) = region_name {
                loader = loader.region(aws_config::Region::new(reg));
            }
            let sdk_config = loader.load().await;

            let s3_config = aws_sdk_s3::config::Builder::from(&sdk_config)
                .force_path_style(true)
                .build();

            Client::from_conf(s3_config)
        };

        let client = if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(do_async))
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(do_async)
        };

        Self {
            bucket: crate::config::resolver::normalize_bucket_name(&bucket),
            client,
        }
    }

    pub fn from_client(bucket: String, client: Client) -> Self {
        Self {
            bucket: crate::config::resolver::normalize_bucket_name(&bucket),
            client,
        }
    }

    /// Derives S3 policy keys in ascending specificity (Global, Domain, Local).
    pub fn policy_keys_for_target(target: &str) -> Vec<(PolicyLevel, String)> {
        let mut keys = vec![(
            PolicyLevel::Global,
            "holonomy_master_policy.json".to_string(),
        )];

        let trimmed = target.trim();
        let lower = trimmed.to_ascii_lowercase();

        let rel_path_owned: String = if lower.starts_with("s3://")
            || lower.starts_with("s3a://")
            || lower.starts_with("r2://")
            || lower.starts_with("https://")
            || lower.starts_with("http://")
        {
            let scheme_end = trimmed.find("://").map(|i| i + 3).unwrap_or(0);
            let rest = &trimmed[scheme_end..];
            rest.split_once('/')
                .map(|(_, p)| p)
                .unwrap_or("")
                .to_string()
        } else if lower.starts_with("file://") {
            let after_scheme = &trimmed[7..];
            let without_host = if after_scheme.len() >= 10
                && after_scheme[..10].eq_ignore_ascii_case("localhost/")
            {
                &after_scheme[9..]
            } else if after_scheme.eq_ignore_ascii_case("localhost") {
                ""
            } else {
                after_scheme
            };
            // Percent-decode via `file_uri_to_local_path` when valid, else fall back cleanly.
            let reconstructed = format!("file://{}", without_host);
            if let Ok(local_path) =
                crate::ingestion::local_file_provider::file_uri_to_local_path(&reconstructed)
            {
                local_path.to_string_lossy().into_owned()
            } else {
                without_host.to_string()
            }
        } else {
            trimmed.to_string()
        };

        let segments: Vec<&str> = rel_path_owned
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();

        if segments.len() >= 2 {
            let domain = segments[0];
            keys.push((
                PolicyLevel::Domain,
                format!("{}/holonomy_policy.json", domain),
            ));
        }

        if segments.len() >= 3 {
            let parent_dir = segments[..segments.len() - 1].join("/");
            keys.push((
                PolicyLevel::Local,
                format!("{}/holonomy_policy.json", parent_dir),
            ));
        }

        keys
    }
}

impl PolicyProvider for S3PolicyProvider {
    fn cache_key_for_target(&self, target: &str) -> String {
        let suffix = crate::manager::policy_manager::format_policy_cache_suffix(
            &Self::policy_keys_for_target(target),
        );
        format!("s3\0{}\0{}", self.bucket, suffix)
    }

    fn discover_policies(&self, target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        let bucket = self.bucket.clone();
        let client = self.client.clone();
        let candidate_keys = Self::policy_keys_for_target(target);

        let do_async = async move {
            let mut discovered = Vec::new();

            for (level, key) in candidate_keys {
                match client.get_object().bucket(&bucket).key(&key).send().await {
                    Ok(resp) => {
                        let data = resp.body.collect().await.map_err(|e| {
                            PolicyError::DiscoveryFailed(format!(
                                "Failed to read S3 body for '{}': {:?}",
                                key, e
                            ))
                        })?;
                        let content =
                            String::from_utf8(data.into_bytes().to_vec()).map_err(|e| {
                                PolicyError::ParseError(format!(
                                    "Invalid UTF-8 in policy '{}': {}",
                                    key, e
                                ))
                            })?;
                        discovered.push((level, content));
                    }
                    Err(e) => {
                        let is_not_found = match &e {
                            aws_sdk_s3::error::SdkError::ServiceError(ctx) => {
                                ctx.err().is_no_such_key() || ctx.raw().status().as_u16() == 404
                            }
                            _ => e.raw_response().is_some_and(|r| r.status().as_u16() == 404),
                        };

                        if level != PolicyLevel::Global && is_not_found {
                            continue;
                        }

                        return Err(PolicyError::DiscoveryFailed(format!(
                            "S3 get_object failed for '{}': {:?}",
                            key, e
                        )));
                    }
                }
            }

            Ok(discovered)
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(do_async))
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| PolicyError::ParseError(format!("Runtime error: {}", e)))?;
            rt.block_on(do_async)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_provider(bucket: &str) -> S3PolicyProvider {
        let cfg = aws_sdk_s3::Config::builder()
            .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .build();
        S3PolicyProvider::from_client(bucket.to_string(), Client::from_conf(cfg))
    }

    #[test]
    fn test_s3_cache_key_groups_same_partition_and_separates_buckets() {
        let p_a = dummy_provider("policy-a");
        let p_b = dummy_provider("policy-b");

        let k1 = p_a.cache_key_for_target("s3://data/analytics/dt=2026-01-01/part-1.parquet");
        let k2 = p_a.cache_key_for_target("s3://data/analytics/dt=2026-01-01/part-2.parquet");
        let k3 = p_a.cache_key_for_target("s3://data/analytics/dt=2026-01-02/part-1.parquet");
        let k4 = p_b.cache_key_for_target("s3://data/analytics/dt=2026-01-01/part-1.parquet");

        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
    }
}
