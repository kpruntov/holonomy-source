// @trace TASK-077
use crate::manager::governance_manager::{SchemaRegistryProvider, table_contract_candidates};
use aws_sdk_s3::Client;

pub struct S3SchemaRegistryProvider {
    bucket: String,
    client: Client,
}

impl S3SchemaRegistryProvider {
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

    pub fn encode_contract_key(target: &str) -> String {
        use base64::Engine;
        let target_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target.as_bytes());
        format!("{}.json", target_b64)
    }

    pub async fn publish_contract(
        &self,
        target: &str,
        contract_json: &str,
    ) -> Result<String, String> {
        crate::linter::validator::Validator::from_json(contract_json)
            .map_err(|e| format!("Invalid contract JSON: {}", e))?;

        let key = Self::encode_contract_key(target);
        let body = aws_sdk_s3::primitives::ByteStream::from(contract_json.as_bytes().to_vec());

        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(&key)
            .body(body)
            .content_type("application/json")
            .send()
            .await
            .map_err(|e| format!("Failed to upload contract to S3: {}", e))?;

        Ok(key)
    }

    /// Resolves an Iceberg table contract using canonical location and identifier candidate keys.
    pub fn resolve_table_contract(
        &self,
        table_identifier: &str,
        table_location: Option<&str>,
    ) -> Option<String> {
        for candidate in table_contract_candidates(table_identifier, table_location) {
            if let Some(contract) = self.resolve_contract(&candidate) {
                return Some(contract);
            }
        }
        None
    }
}

impl SchemaRegistryProvider for S3SchemaRegistryProvider {
    fn resolve_contract(&self, target: &str) -> Option<String> {
        let bucket = self.bucket.clone();
        let client = self.client.clone();

        let key = Self::encode_contract_key(target);

        let do_async = async move {
            let resp = client
                .get_object()
                .bucket(&bucket)
                .key(&key)
                .send()
                .await
                .ok()?;

            let data = resp.body.collect().await.ok()?.into_bytes();

            String::from_utf8(data.to_vec()).ok()
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(do_async))
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            rt.block_on(do_async)
        }
    }
}
