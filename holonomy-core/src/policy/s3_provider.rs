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
        let rel_path = if let Some(rest) = trimmed
            .strip_prefix("s3://")
            .or_else(|| trimmed.strip_prefix("r2://"))
            .or_else(|| trimmed.strip_prefix("https://"))
            .or_else(|| trimmed.strip_prefix("http://"))
        {
            rest.split_once('/').map(|(_, p)| p).unwrap_or("")
        } else if let Some(rest) = trimmed.strip_prefix("file://") {
            rest
        } else {
            trimmed
        };

        let segments: Vec<&str> = rel_path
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
