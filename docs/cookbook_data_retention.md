# Cookbook: Crypto-Shredding & Data Retention

Data retention policies mandate that Personally Identifiable Information (PII) must be completely expunged after a certain period (e.g., 2 years after collection). However, businesses often want to keep the non-sensitive, anonymized behavioral data indefinitely for historical trend analysis.

## The Challenge
In a standard Data Lake, data is stored in massive Parquet files partitioned by time (e.g., `year=2024/month=01`). When the retention period for January 2024 expires, data engineers must spin up an expensive Databricks or Snowflake cluster, load all the files for that month, drop the PII columns, and rewrite the anonymized datasets back to S3. 

Executing these rolling purges costs organizations immense amounts of compute money and engineering maintenance.

## The Holonomy Solution: Partition-Level Crypto-Shredding
Because Holonomy utilizes Parquet Modular Encryption (PME) where sensitive columns can be encrypted with distinct Key Encryption Keys (KEKs) wrapped by your central KMS, you can achieve instantaneous, mathematically guaranteed deletion without rewriting a single byte of storage.

This technique is known as **Crypto-Shredding**.

### The Architecture
1. **Partition-Level Encryption:** When your ETL pipeline writes the Parquet files to S3, it partitions them by time (e.g., monthly). Crucially, Holonomy encrypts the sensitive columns (like `email`) for that specific partition using a KEK unique to that month. The non-sensitive columns (like `transaction_amount`) are left unencrypted.
2. **The Expiration:** When the retention period for that month expires, you do not touch the Parquet files in S3. Instead, you log into your AWS KMS or GCP KMS and **permanently delete the KEK for that month**.
3. **Verify Erasure (Optional Audit Evidence):** Inspect which keys wrap each column (zero KMS calls) and attest unavailability across every Parquet file in the partition:

```bash
# Metadata-only key boundary check (zero KMS calls)
holonomy inspect s3://data-lake/year=2024/month=01/ --keys

# Bypass local caches, confirm authoritative KMS retirement, and emit SHRED audit event on PASS
holonomy verify-erasure s3://data-lake/year=2024/month=01/ --purpose gdpr_erasure --format json
```
*(Key creation, disablement, and deletion remain strictly inside your external KMS.)*

### Reading Unencrypted Columns After Crypto-Shredding
On plaintext-footer (`PAR1`) files, once the KMS key wrapping an encrypted column is permanently destroyed, reading that encrypted column fails closed with a KMS decryption error. Project **only** the unencrypted columns via `holonomy.scan(...)` so Holonomy never attempts to unwrap the destroyed key *(encrypted-footer `PARE` files protect the footer metadata itself, so unencrypted-column projection is not possible once the footer key is shredded)*:

```python
import holonomy
import polars as pl

# Project only non-encrypted columns (e.g., id, transaction_amount).
# Requesting the shredded 'email' column fails closed because the KEK is destroyed.
stream = holonomy.scan(
    "s3://data-lake/year=2024/month=01/part-0.parquet",
    columns_to_read=["id", "transaction_amount"],
    purpose="historical-trends",
)
df = pl.from_arrow(stream)
```

## Business Impact
- **Zero Compute Rewrite Costs**: You can execute massive monthly PII retention purges in milliseconds by simply deleting a key in AWS KMS, entirely eliminating the need to rewrite terabytes of historical Parquet data.
- **Indefinite Analytical Value**: Because only the sensitive columns are shredded, your data science teams retain permanent access to the unencrypted, anonymized columns for long-term machine learning models.
- **Absolute Cryptographic Guarantee**: Crypto-shredding is a mathematical absolute. Even if an attacker steals the expired Parquet files, the PII is permanently inaccessible to everyone in the universe.


### 💡 Infrastructure & Pipeline Tips for Crypto-Shredding
- **Advanced Partitioning Strategies:** While partitioning purely by time (e.g., `s3://bucket/year=X/month=Y/`) perfectly solves bulk retention purges, you can also adopt hybrid strategies. For B2B platforms with a manageable amount of huge enterprise customers, partitioning strictly by customer (`s3://bucket/customer_id=X/`) allows you to instantly honor a specific customer's "Right to be Forgotten" simply by deleting their unique KMS key. For high-volume environments, you can combine both (`s3://bucket/customer_id=X/month=Y/`) to handle both global time-based retention and targeted customer offboarding simultaneously.
- **KMS Key Organization:** Use Key Aliases (e.g., `alias/retention-2024-01`) to logically separate keys. 
- **IAM Least Privilege:** The ETL pipeline writing the data needs `kms:Encrypt` permissions. However, the automated cron job responsible for deleting the keys must be strictly isolated. Grant `kms:ScheduleKeyDeletion` only to a highly restricted, audited CI/CD service account, never to human operators.
