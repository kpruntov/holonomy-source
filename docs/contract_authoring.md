# Contract Authoring Guide

The Holonomy Structural & Logical Quality Linter requires a Data Contract defined in a strict JSON format. This document describes the schema expected by the `Validator`.

## What is a Data Contract?

A **Data Contract** defines the **structural and semantic shape** of a dataset. It is evaluated at write-time (during data ingestion) to ensure that incoming data meets specific quality constraints before it is written to storage.

Unlike a Policy (which governs *who* can access the data), a Contract governs *what* the data is. Crucially, the Contract is where **Semantic Tags** (e.g., `"pii"`, `"sensitive"`) are assigned to physical columns.

## The `DataContract` Object

The root object describes the dataset and its schema.

| Field | Type | Description |
|---|---|---|
| `name` | String | The name of the dataset (e.g., `EmployeeData`). |
| `version` | String | Semantic version of the contract. |
| `columns` | Array of `ColumnPolicy` | The array defining the exact structure and rules of the DataFrame. |

## The `ColumnPolicy` Object

Each column must be explicitly defined. If an incoming DataFrame has columns not defined here, it will be rejected as **Structural Drift**.

| Field | Type | Description |
|---|---|---|
| `name` | String | The exact column name. |
| `type` | String | A logical data type identifier validated against exact Arrow types (see **Supported Contract Types** below). |
| `required` | Boolean | If `true`, the column must exist AND no null values are permitted in this column. |
| `regex` | String (Optional) | A regular expression that every string in this column must match. |
| `allowed_values` | Array of Strings (Optional) | A predefined list of categorical string values allowed for this column. |
| `range` | Object (Optional) | Numeric boundary checks. See `RangeRule`. |
| `tags` | Array of Strings (Optional) | Semantic tags assigned to this column (e.g., `["pii", "confidential"]`). These tags are used by the PolicyManifest to dynamically apply masking rules. |

### Supported Contract Types (`expected_data_type`)

| Contract `type` String | Apache Arrow `DataType` |
|---|---|
| `"string"`, `"utf8"` | `Utf8` |
| `"int8"`, `"int16"`, `"int32"`, `"int64"` | `Int8`, `Int16`, `Int32`, `Int64` |
| `"uint8"`, `"uint16"`, `"uint32"`, `"uint64"` | `UInt8`, `UInt16`, `UInt32`, `UInt64` |
| `"float32"`, `"float64"` | `Float32`, `Float64` |
| `"boolean"` | `Boolean` |
| `"binary"`, `"large_binary"` | `Binary`, `LargeBinary` |
| `"date32"`, `"date64"` | `Date32`, `Date64` |
| `"timestamp_s"` | `Timestamp(Second, None)` |
| `"timestamp_ms"` | `Timestamp(Millisecond, None)` |
| `"timestamp"`, `"timestamp_us"` | `Timestamp(Microsecond, None)` |
| `"timestamptz"`, `"timestamp_tz"` | `Timestamp(Microsecond, Some("UTC"))` |
| `"timestamp_ns"` | `Timestamp(Nanosecond, None)` |

## The `RangeRule` Object

Defines numeric bounds for any integer or floating-point type.

| Field | Type | Description |
|---|---|---|
| `min` | Float (Optional) | Minimum allowed value (inclusive). |
| `max` | Float (Optional) | Maximum allowed value (inclusive). |

## Example Contract (JSON)

```json
{
  "name": "EmployeeData",
  "version": "1.0",
  "columns": [
    {
      "name": "email",
      "type": "string",
      "required": true,
      "regex": "^[\\w\\.-]+@[\\w\\.-]+\\.\\w+$",
      "tags": ["pii"]
    },
    {
      "name": "age",
      "type": "int32",
      "required": false,
      "range": { "min": 0, "max": 120 }
    },
    {
      "name": "salary",
      "type": "float64",
      "required": true,
      "range": { "min": 30000.0 },
      "tags": ["sensitive", "finance"]
    }
  ]
}
```

## Validation Errors (`Vec<LinterError>`)

When a batch is passed through `Validator::validate`, it returns an exhaustive list of all violations. Data Engineers will receive complete error vectors instead of single failures to accelerate debugging.

Errors include:

*   `MissingColumn`: A required column was not present in the dataset.
*   `ExtraColumn`: An undocumented column was found in the dataset.
*   `NullViolation`: A required column contained a null value. *(Note: in PyArrow, placing a `None` inside a field whose Arrow schema is `nullable=False` fails inside Arrow itself before Holonomy's `NullViolation` linter executes; use `nullable=True` when testing linter rejection or allowing runtime null checks.)*
*   `RegexViolation`: A string did not match the required regex pattern.
*   `RangeViolation`: A numeric value fell outside the allowed `min` or `max`.
*   `EnumViolation`: A string value was not in the column's `allowed_values` list.
*   `TypeMismatch`: The underlying Arrow physical type could not be validated against the rule.

## Contracts for Apache Iceberg Tables

When writing to catalog-managed Iceberg tables via `holonomy.write_iceberg()`, `holonomy.iceberg.append()`, or `holonomy.iceberg.overwrite()`, `S3SchemaRegistryProvider` searches your central policy bucket by table location first (`s3://warehouse/analytics/users`, with or without trailing `/`) and then by table identifier (`analytics.users` or `iceberg://analytics.users`) before falling back to explicit `contract_json` or `.holonomy_contract.json`.

- **Publish by location or identifier:** Register canonical table contracts with `holonomy contract publish s3://warehouse/analytics/users --file users_contract.json` (or `holonomy contract publish analytics.users --file users_contract.json`).
- **Schema evolution compatibility:** When renaming an encrypted Iceberg column via `table.update_schema()`, update your contract so both legacy and renamed column names (or the active table schema's column names and `"tags"`) are mapped cleanly to the required semantic tags such as `["pii"]`. Mark evolved nullable/optional columns `"required": false` so appending batches with historical nulls or evolved schemas validates accurately. See [Cookbook: Apache Iceberg & Catalogs](cookbook_iceberg_catalogs.md) for a worked schema-evolution example.
