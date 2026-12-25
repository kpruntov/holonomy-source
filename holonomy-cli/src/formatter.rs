// @trace TASK-045
use parquet::file::metadata::ParquetMetaData;

pub struct ColumnInfo {
    pub name: String,
    pub physical_type: String,
    pub logical_type: String,
}

pub fn extract_columns(metadata: &ParquetMetaData) -> Vec<ColumnInfo> {
    let schema_descr = metadata.file_metadata().schema_descr();
    schema_descr
        .columns()
        .iter()
        .map(|col| {
            let logical_type = match col.logical_type_ref() {
                Some(lt) => format!("{:?}", lt),
                None => "None".to_string(),
            };
            ColumnInfo {
                name: col.name().to_string(),
                physical_type: col.physical_type().to_string(),
                logical_type,
            }
        })
        .collect()
}

pub fn format_ascii_table(columns: &[ColumnInfo]) -> String {
    if columns.is_empty() {
        return "No columns found.".to_string();
    }

    let mut name_width = 11; // "Column Name"
    let mut phys_width = 13; // "Physical Type"
    let mut log_width = 20; // "Logical Type (Arrow)"

    for col in columns {
        name_width = name_width.max(col.name.len());
        phys_width = phys_width.max(col.physical_type.len());
        log_width = log_width.max(col.logical_type.len());
    }

    let separator = format!(
        "+{}+{}+{}+",
        "-".repeat(name_width + 2),
        "-".repeat(phys_width + 2),
        "-".repeat(log_width + 2)
    );

    let mut output = String::new();
    output.push_str(&separator);
    output.push('\n');
    output.push_str(&format!(
        "| {:<name_width$} | {:<phys_width$} | {:<log_width$} |\n",
        "Column Name",
        "Physical Type",
        "Logical Type (Arrow)",
        name_width = name_width,
        phys_width = phys_width,
        log_width = log_width
    ));
    output.push_str(&separator);
    output.push('\n');

    for col in columns {
        output.push_str(&format!(
            "| {:<name_width$} | {:<phys_width$} | {:<log_width$} |\n",
            col.name,
            col.physical_type,
            col.logical_type,
            name_width = name_width,
            phys_width = phys_width,
            log_width = log_width
        ));
    }

    output.push_str(&separator);
    output.push('\n');

    output
}

/// Formats metadata-only encryption key boundary reports as an ASCII table or JSON.
pub fn format_key_boundary_report(
    reports: &[holonomy_core::schema::key_boundaries::FileKeyBoundaryReport],
    as_json: bool,
) -> Result<String, String> {
    if as_json {
        return serde_json::to_string_pretty(reports)
            .map_err(|e| format!("Failed serializing key boundary report: {}", e));
    }
    if reports.is_empty() {
        return Ok("No Parquet files inspected.".to_string());
    }
    let mut out = String::new();
    for report in reports {
        out.push_str(&format!(
            "File: {} (encrypted_footer={}, sidecar={})\n",
            report.file_uri,
            report.encrypted_footer,
            report.sidecar_uri.as_deref().unwrap_or("none")
        ));
        if let Some(fmt) = report.footer_key_format {
            out.push_str(&format!(
                "  Footer key: format={}, master_key_id={}\n",
                fmt.as_str(),
                report.footer_master_key_id.as_deref().unwrap_or("-")
            ));
        }
        let mut col_w = 6usize;
        let mut fmt_w = 6usize;
        let mut kid_w = 13usize;
        for c in &report.columns {
            col_w = col_w.max(c.column_name.len());
            fmt_w = fmt_w.max(c.key_format.as_str().len());
            kid_w = kid_w.max(c.master_key_id.as_deref().unwrap_or("-").len());
        }
        let sep = format!(
            "+{}+{}+{}+{}+",
            "-".repeat(col_w + 2),
            "-".repeat(11),
            "-".repeat(fmt_w + 2),
            "-".repeat(kid_w + 2)
        );
        out.push_str(&sep);
        out.push('\n');
        out.push_str(&format!(
            "| {:<col_w$} | {:<9} | {:<fmt_w$} | {:<kid_w$} |\n",
            "Column", "Encrypted", "Format", "master_key_id"
        ));
        out.push_str(&sep);
        out.push('\n');
        for c in &report.columns {
            let enc_label = if c.opaque {
                "opaque"
            } else if c.encrypted {
                "yes"
            } else {
                "no"
            };
            out.push_str(&format!(
                "| {:<col_w$} | {:<9} | {:<fmt_w$} | {:<kid_w$} |\n",
                c.column_name,
                enc_label,
                c.key_format.as_str(),
                c.master_key_id.as_deref().unwrap_or("-")
            ));
        }
        out.push_str(&sep);
        out.push('\n');
    }
    Ok(out)
}

/// Formats post-erasure verification reports as an ASCII summary or JSON.
pub fn format_erasure_report(
    report: &holonomy_core::schema::verify_erasure::ErasureVerificationReport,
    as_json: bool,
) -> Result<String, String> {
    if as_json {
        return serde_json::to_string_pretty(report)
            .map_err(|e| format!("Failed serializing erasure report: {}", e));
    }
    let verdict = if report.passed { "PASS" } else { "FAIL" };
    let mut out = format!(
        "Post-Erasure Verification: {} (target={}, files={}, columns={}, unavailable={}, decryptable={}, inconclusive={})\n",
        verdict,
        report.target_uri,
        report.files_checked,
        report.columns_checked,
        report.verified_unavailable,
        report.still_decryptable,
        report.inconclusive_errors
    );
    if let Some(ref reason) = report.failure_reason {
        out.push_str(&format!("Reason: {}\n", reason));
    }
    for r in &report.results {
        let status_label = match r.status {
            holonomy_core::schema::verify_erasure::ColumnErasureStatus::VerifiedUnavailable => {
                "verified_unavailable"
            }
            holonomy_core::schema::verify_erasure::ColumnErasureStatus::StillDecryptable => {
                "still_decryptable"
            }
            holonomy_core::schema::verify_erasure::ColumnErasureStatus::InconclusiveError => {
                "inconclusive_error"
            }
        };
        out.push_str(&format!(
            "  - {} :: {} [key={}] -> {}: {}\n",
            r.file_uri,
            r.column_name,
            r.master_key_id.as_deref().unwrap_or("-"),
            status_label,
            r.detail
        ));
    }
    Ok(out)
}
