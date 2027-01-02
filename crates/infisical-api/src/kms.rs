use std::collections::HashSet;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use thiserror::Error;

use crate::{
    InfisicalClient, MutationOperation, ObservableReadOperation, Page, PageRequest, ProjectId,
    ResourceError, SecretValue,
    client::{ApiVersion, Endpoint, sealed},
    reply::{require, upstream_page},
    resources::is_uuid,
};

// Limits of Infisical's own KMS routes (`cmek-router.ts`).
/// Largest decoded payload of one encrypt, sign or verify request.
pub const MAX_KMS_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_KMS_CIPHERTEXT_BYTES: usize = MAX_KMS_PAYLOAD_BYTES + 1024;
const MAX_KMS_SIGNATURE_BYTES: usize = 8192;
const MAX_KMS_KEY_NAME_BYTES: usize = 32;
const MAX_KMS_DESCRIPTION_BYTES: usize = 500;
/// Most keys in one import or private-key export request.
pub const MAX_KMS_BULK_KEYS: usize = 100;
/// Input validation failures for the closed KMS contract.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum KmsInputError {
    #[error("KMS key ID must be a UUID")]
    InvalidKeyId,
    #[error(
        "KMS key name must contain 1 to 32 lowercase letters or numbers separated by single hyphens"
    )]
    InvalidKeyName,
    #[error(
        "KMS key description must contain at most 500 characters without surrounding whitespace or control characters"
    )]
    InvalidDescription,
    #[error("KMS key usage and algorithm do not match")]
    AlgorithmUsageMismatch,
    #[error("KMS key material was validated for a different algorithm")]
    KeyMaterialAlgorithmMismatch,
    #[error("KMS key update must change at least one field")]
    EmptyChange,
    #[error("KMS data must use canonical padded base64")]
    InvalidBase64,
    #[error("KMS data exceeds the 1 MiB Infisical accepts in one request")]
    PayloadTooLarge,
    #[error("KMS signing algorithm is incompatible with the selected key algorithm")]
    SigningAlgorithmMismatch,
    #[error("KMS digest mode or decoded digest length is incompatible with the signing algorithm")]
    InvalidDigest,
    #[error("KMS key material must not be empty")]
    EmptyKeyMaterial,
    #[error("KMS bulk requests must contain between 1 and 100 keys")]
    InvalidBulkSize,
    #[error("KMS bulk requests must not contain duplicate key IDs or names")]
    DuplicateBulkKey,
    #[error("KMS search text must have no surrounding whitespace or control characters")]
    InvalidSearch,
}

/// A validated Infisical KMS key identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct KmsKeyId(String);

impl KmsKeyId {
    /// Validate a UUID before it reaches a KMS URL path.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not a UUID.
    pub fn new(value: impl Into<String>) -> Result<Self, KmsInputError> {
        let value = value.into();
        if !is_uuid(&value) {
            return Err(KmsInputError::InvalidKeyId);
        }
        Ok(Self(value))
    }

    /// Borrow the validated identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated lowercase Infisical KMS key name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct KmsKeyName(String);

impl KmsKeyName {
    /// Validate the pinned key-name slug contract.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty, oversized, or non-canonical slug.
    pub fn new(value: impl Into<String>) -> Result<Self, KmsInputError> {
        let value = value.into();
        if value.len() > MAX_KMS_KEY_NAME_BYTES
            || value.is_empty()
            || !value.split('-').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
        {
            return Err(KmsInputError::InvalidKeyName);
        }
        Ok(Self(value))
    }

    /// Borrow the validated name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Fixed purpose assigned to one KMS key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum KmsKeyUsage {
    /// Symmetric encryption and decryption.
    #[serde(rename = "encrypt-decrypt")]
    EncryptDecrypt,
    /// Asymmetric signing and verification.
    #[serde(rename = "sign-verify")]
    SignVerify,
}

/// Algorithms accepted by the pinned KMS key lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum KmsKeyAlgorithm {
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "RSA_4096")]
    Rsa4096,
    #[serde(rename = "ECC_NIST_P256")]
    EccNistP256,
    #[serde(rename = "ECC_NIST_P384")]
    EccNistP384,
    #[serde(rename = "ECC_NIST_P521")]
    EccNistP521,
    #[serde(rename = "ML_DSA_44")]
    MlDsa44,
    #[serde(rename = "ML_DSA_65")]
    MlDsa65,
    #[serde(rename = "ML_DSA_87")]
    MlDsa87,
}

impl KmsKeyAlgorithm {
    const fn usage(self) -> KmsKeyUsage {
        match self {
            Self::Aes256Gcm | Self::Aes128Gcm => KmsKeyUsage::EncryptDecrypt,
            Self::Rsa4096
            | Self::EccNistP256
            | Self::EccNistP384
            | Self::EccNistP521
            | Self::MlDsa44
            | Self::MlDsa65
            | Self::MlDsa87 => KmsKeyUsage::SignVerify,
        }
    }
}

/// Signature algorithms exposed by the pinned KMS signing routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[allow(clippy::enum_variant_names)]
pub enum KmsSigningAlgorithm {
    #[serde(rename = "RSASSA_PSS_SHA_512")]
    RsaPssSha512,
    #[serde(rename = "RSASSA_PSS_SHA_384")]
    RsaPssSha384,
    #[serde(rename = "RSASSA_PSS_SHA_256")]
    RsaPssSha256,
    #[serde(rename = "RSASSA_PKCS1_V1_5_SHA_512")]
    RsaPkcs1V15Sha512,
    #[serde(rename = "RSASSA_PKCS1_V1_5_SHA_384")]
    RsaPkcs1V15Sha384,
    #[serde(rename = "RSASSA_PKCS1_V1_5_SHA_256")]
    RsaPkcs1V15Sha256,
    #[serde(rename = "ECDSA_SHA_512")]
    EcdsaSha512,
    #[serde(rename = "ECDSA_SHA_384")]
    EcdsaSha384,
    #[serde(rename = "ECDSA_SHA_256")]
    EcdsaSha256,
    #[serde(rename = "ML_DSA_44")]
    MlDsa44,
    #[serde(rename = "ML_DSA_65")]
    MlDsa65,
    #[serde(rename = "ML_DSA_87")]
    MlDsa87,
}

impl KmsSigningAlgorithm {
    const fn digest_bytes(self) -> Option<usize> {
        match self {
            Self::RsaPkcs1V15Sha512 | Self::EcdsaSha512 => Some(64),
            Self::RsaPkcs1V15Sha384 | Self::EcdsaSha384 => Some(48),
            Self::RsaPkcs1V15Sha256 | Self::EcdsaSha256 => Some(32),
            Self::RsaPssSha512
            | Self::RsaPssSha384
            | Self::RsaPssSha256
            | Self::MlDsa44
            | Self::MlDsa65
            | Self::MlDsa87 => None,
        }
    }

    fn validate_digest(self, data_bytes: usize, is_digest: bool) -> Result<(), KmsInputError> {
        if !is_digest {
            return Ok(());
        }
        if self.digest_bytes() != Some(data_bytes) {
            return Err(KmsInputError::InvalidDigest);
        }
        Ok(())
    }
}

/// Validated settings for one new KMS key.
#[derive(Debug)]
pub struct KmsKeyCreation {
    name: KmsKeyName,
    description: Option<String>,
    key_usage: KmsKeyUsage,
    algorithm: KmsKeyAlgorithm,
}

impl KmsKeyCreation {
    /// Construct a key with a usage-compatible algorithm.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid description text or an algorithm mismatch.
    pub fn new(
        name: KmsKeyName,
        description: Option<String>,
        key_usage: KmsKeyUsage,
        algorithm: KmsKeyAlgorithm,
    ) -> Result<Self, KmsInputError> {
        validate_description(description.as_deref())?;
        if algorithm.usage() != key_usage {
            return Err(KmsInputError::AlgorithmUsageMismatch);
        }
        Ok(Self {
            name,
            description,
            key_usage,
            algorithm,
        })
    }
}

/// Partial KMS key metadata and status change.
#[derive(Debug)]
pub struct KmsKeyChange {
    name: Option<KmsKeyName>,
    description: Option<String>,
    disabled: Option<bool>,
}

impl KmsKeyChange {
    /// Construct a non-empty key change.
    ///
    /// `Some("")` clears the display description because the pinned API does
    /// not accept JSON null for this field.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty change or invalid description text.
    pub fn new(
        name: Option<KmsKeyName>,
        description: Option<String>,
        disabled: Option<bool>,
    ) -> Result<Self, KmsInputError> {
        validate_description(description.as_deref())?;
        if name.is_none() && description.is_none() && disabled.is_none() {
            return Err(KmsInputError::EmptyChange);
        }
        Ok(Self {
            name,
            description,
            disabled,
        })
    }
}

/// Bounded list and search coordinates for project KMS keys.
#[derive(Debug)]
pub struct KmsKeyListRequest {
    project_id: ProjectId,
    page: PageRequest,
    descending: bool,
    search: Option<String>,
}

impl KmsKeyListRequest {
    /// Construct a bounded server-side list request.
    ///
    /// # Errors
    ///
    /// Returns an error for unbounded or control-bearing search text.
    pub fn new(
        project_id: ProjectId,
        page: PageRequest,
        descending: bool,
        search: Option<String>,
    ) -> Result<Self, KmsInputError> {
        if search
            .as_deref()
            .is_some_and(|value| value.trim() != value || value.chars().any(char::is_control))
        {
            return Err(KmsInputError::InvalidSearch);
        }
        Ok(Self {
            project_id,
            page,
            descending,
            search,
        })
    }
}

/// Base64 data sent to an encrypt, sign, or verify operation.
#[derive(Debug)]
pub struct KmsData(SecretValue, usize);

impl KmsData {
    /// Validate and wrap sensitive operation data.
    ///
    /// # Errors
    ///
    /// Returns an error for non-base64 or oversized decoded data.
    pub fn new(value: SecretValue) -> Result<Self, KmsInputError> {
        let decoded_bytes =
            validate_base64(value.expose_secret(), Some(MAX_KMS_PAYLOAD_BYTES), true)?;
        Ok(Self(value, decoded_bytes))
    }
}

/// Base64 key material accepted only at the import boundary.
#[derive(Debug)]
pub struct KmsKeyMaterial(SecretValue, KmsKeyAlgorithm);

impl KmsKeyMaterial {
    /// Validate bounded base64 key material for the selected algorithm.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, malformed, oversized, or wrongly-sized
    /// symmetric key material.
    pub fn new(value: SecretValue, algorithm: KmsKeyAlgorithm) -> Result<Self, KmsInputError> {
        let decoded = validate_base64(value.expose_secret(), None, false)?;
        let valid_size = match algorithm {
            KmsKeyAlgorithm::Aes256Gcm => decoded == 32,
            KmsKeyAlgorithm::Aes128Gcm => decoded == 16,
            _ => decoded > 0,
        };
        if !valid_size {
            return Err(KmsInputError::EmptyKeyMaterial);
        }
        Ok(Self(value, algorithm))
    }
}

/// One validated key import entry.
#[derive(Debug)]
pub struct KmsBulkImportEntry {
    name: KmsKeyName,
    key_usage: KmsKeyUsage,
    algorithm: KmsKeyAlgorithm,
    key_material: KmsKeyMaterial,
}

impl KmsBulkImportEntry {
    /// Bind imported material to one key name, usage, and algorithm.
    ///
    /// # Errors
    ///
    /// Returns an error when the usage, algorithm, or material binding disagree.
    pub fn new(
        name: KmsKeyName,
        key_usage: KmsKeyUsage,
        algorithm: KmsKeyAlgorithm,
        key_material: KmsKeyMaterial,
    ) -> Result<Self, KmsInputError> {
        if algorithm.usage() != key_usage {
            return Err(KmsInputError::AlgorithmUsageMismatch);
        }
        if algorithm != key_material.1 {
            return Err(KmsInputError::KeyMaterialAlgorithmMismatch);
        }
        Ok(Self {
            name,
            key_usage,
            algorithm,
            key_material,
        })
    }
}

fn validate_description(value: Option<&str>) -> Result<(), KmsInputError> {
    if value.is_some_and(|value| {
        value.trim() != value
            || crate::resources::text_length(value) > MAX_KMS_DESCRIPTION_BYTES
            || value.chars().any(char::is_control)
    }) {
        return Err(KmsInputError::InvalidDescription);
    }
    Ok(())
}

fn validate_base64(
    value: &str,
    max_decoded_bytes: Option<usize>,
    allow_empty: bool,
) -> Result<usize, KmsInputError> {
    if !allow_empty && value.is_empty() {
        return Err(KmsInputError::EmptyKeyMaterial);
    }
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| KmsInputError::InvalidBase64)?;
    if max_decoded_bytes.is_some_and(|maximum| decoded.len() > maximum) {
        return Err(KmsInputError::PayloadTooLarge);
    }
    if STANDARD.encode(&decoded) != value {
        return Err(KmsInputError::InvalidBase64);
    }
    Ok(decoded.len())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListKmsKeysQuery {
    project_id: String,
    offset: u32,
    limit: usize,
    order_by: KmsOrderBy,
    order_direction: KmsOrderDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    search: Option<String>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
enum KmsOrderBy {
    Name,
}

#[derive(Clone, Copy, Serialize)]
enum KmsOrderDirection {
    #[serde(rename = "asc")]
    Asc,
    #[serde(rename = "desc")]
    Desc,
}

#[derive(Serialize)]
struct GetKmsKeyQuery {
    #[serde(skip_serializing)]
    key_id: KmsKeyId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GetKmsKeyByNameQuery {
    #[serde(skip_serializing)]
    key_name: KmsKeyName,
    project_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateKmsKeyRequest {
    project_id: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    key_usage: KmsKeyUsage,
    encryption_algorithm: KmsKeyAlgorithm,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateKmsKeyRequest {
    #[serde(skip_serializing)]
    key_id: KmsKeyId,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_disabled: Option<bool>,
}

#[derive(Serialize)]
struct DeleteKmsKeyRequest {
    #[serde(skip_serializing)]
    key_id: KmsKeyId,
}

#[derive(Serialize)]
struct KeyActionQuery {
    #[serde(skip_serializing)]
    key_id: KmsKeyId,
}

#[derive(Serialize)]
struct EncryptRequest {
    #[serde(skip_serializing)]
    key_id: KmsKeyId,
    #[serde(serialize_with = "serialize_secret")]
    plaintext: SecretValue,
}

#[derive(Serialize)]
struct DecryptRequest {
    #[serde(skip_serializing)]
    key_id: KmsKeyId,
    #[serde(serialize_with = "serialize_secret")]
    ciphertext: SecretValue,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BulkImportRequest {
    project_id: String,
    keys: Vec<BulkImportEntryWire>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BulkImportEntryWire {
    name: String,
    key_usage: KmsKeyUsage,
    encryption_algorithm: KmsKeyAlgorithm,
    #[serde(serialize_with = "serialize_secret")]
    key_material: SecretValue,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BulkPrivateKeyRequest {
    key_ids: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignRequest {
    #[serde(skip_serializing)]
    key_id: KmsKeyId,
    signing_algorithm: KmsSigningAlgorithm,
    is_digest: bool,
    #[serde(serialize_with = "serialize_secret")]
    data: SecretValue,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyRequest {
    #[serde(skip_serializing)]
    key_id: KmsKeyId,
    signing_algorithm: KmsSigningAlgorithm,
    is_digest: bool,
    #[serde(serialize_with = "serialize_secret")]
    data: SecretValue,
    signature: String,
}

fn serialize_secret<S>(value: &SecretValue, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(value.expose_secret())
}

struct ListKmsKeys;
impl sealed::Sealed for ListKmsKeys {}
impl ObservableReadOperation for ListKmsKeys {
    type Query = ListKmsKeysQuery;
    type Output = Value;

    fn endpoint(_query: &Self::Query) -> Endpoint {
        Endpoint::from_static(ApiVersion::V1, "kms/keys")
    }
}

struct GetKmsKey;
impl sealed::Sealed for GetKmsKey {}
impl ObservableReadOperation for GetKmsKey {
    type Query = GetKmsKeyQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(ApiVersion::V1, ["kms", "keys", query.key_id.as_str()])
    }
}

struct GetKmsKeyByName;
impl sealed::Sealed for GetKmsKeyByName {}
impl ObservableReadOperation for GetKmsKeyByName {
    type Query = GetKmsKeyByNameQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["kms", "keys", "key-name", query.key_name.as_str()],
        )
    }
}

macro_rules! kms_mutation {
    ($operation:ident, $input:ty, $output:ty, $method:expr, $suffix:expr) => {
        struct $operation;
        impl sealed::Sealed for $operation {}
        impl MutationOperation for $operation {
            type Input = $input;
            type Output = $output;

            fn method() -> Method {
                $method
            }

            fn endpoint(input: &Self::Input) -> Endpoint {
                let mut segments = vec!["kms".to_owned(), "keys".to_owned()];
                segments.extend(($suffix)(input));
                Endpoint::from_segments(ApiVersion::V1, segments)
            }
        }
    };
}

kms_mutation!(
    CreateKmsKey,
    CreateKmsKeyRequest,
    Value,
    Method::POST,
    |_input: &CreateKmsKeyRequest| Vec::<String>::new()
);
kms_mutation!(
    UpdateKmsKey,
    UpdateKmsKeyRequest,
    Value,
    Method::PATCH,
    |input: &UpdateKmsKeyRequest| vec![input.key_id.as_str().to_owned()]
);
kms_mutation!(
    DeleteKmsKey,
    DeleteKmsKeyRequest,
    Value,
    Method::DELETE,
    |input: &DeleteKmsKeyRequest| vec![input.key_id.as_str().to_owned()]
);
kms_mutation!(
    Encrypt,
    EncryptRequest,
    Value,
    Method::POST,
    |input: &EncryptRequest| vec![input.key_id.as_str().to_owned(), "encrypt".to_owned()]
);
kms_mutation!(
    Decrypt,
    DecryptRequest,
    Value,
    Method::POST,
    |input: &DecryptRequest| vec![input.key_id.as_str().to_owned(), "decrypt".to_owned()]
);
kms_mutation!(
    BulkImport,
    BulkImportRequest,
    Value,
    Method::POST,
    |_input: &BulkImportRequest| vec!["bulk-import".to_owned()]
);
kms_mutation!(
    BulkPrivateKeyReveal,
    BulkPrivateKeyRequest,
    Value,
    Method::POST,
    |_input: &BulkPrivateKeyRequest| vec!["bulk-export-private-keys".to_owned()]
);
kms_mutation!(
    Sign,
    SignRequest,
    Value,
    Method::POST,
    |input: &SignRequest| vec![input.key_id.as_str().to_owned(), "sign".to_owned()]
);
kms_mutation!(
    Verify,
    VerifyRequest,
    Value,
    Method::POST,
    |input: &VerifyRequest| vec![input.key_id.as_str().to_owned(), "verify".to_owned()]
);

struct GetPublicKey;
impl sealed::Sealed for GetPublicKey {}
impl ObservableReadOperation for GetPublicKey {
    type Query = KeyActionQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["kms", "keys", query.key_id.as_str(), "public-key"],
        )
    }
}

struct GetPrivateKey;
impl sealed::Sealed for GetPrivateKey {}
impl ObservableReadOperation for GetPrivateKey {
    type Query = KeyActionQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["kms", "keys", query.key_id.as_str(), "private-key"],
        )
    }
}

struct ListSigningAlgorithms;
impl sealed::Sealed for ListSigningAlgorithms {}
impl ObservableReadOperation for ListSigningAlgorithms {
    type Query = KeyActionQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["kms", "keys", query.key_id.as_str(), "signing-algorithms"],
        )
    }
}

impl InfisicalClient {
    /// List one bounded, audited page of project KMS keys.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_kms_keys(
        &self,
        mut request: KmsKeyListRequest,
    ) -> Result<Page<Value>, ResourceError> {
        request.page = request.page.clamped_to(100);
        let reply = self
            .execute_observable_read::<ListKmsKeys>(&ListKmsKeysQuery {
                project_id: request.project_id.as_str().to_owned(),
                offset: request.page.offset(),
                limit: request.page.limit(),
                order_by: KmsOrderBy::Name,
                order_direction: if request.descending {
                    KmsOrderDirection::Desc
                } else {
                    KmsOrderDirection::Asc
                },
                search: request.search,
            })
            .await?;
        upstream_page("kms.keys.list", reply, "keys", request.page)
    }

    /// Get one exact, audited KMS key by ID.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_kms_key(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
    ) -> Result<Value, ResourceError> {
        let reply = self
            .execute_observable_read::<GetKmsKey>(&GetKmsKeyQuery {
                key_id: key_id.clone(),
            })
            .await?;
        require(
            "kms.keys.get",
            &reply,
            "/key/projectId",
            project_id.as_str(),
        )?;
        Ok(reply)
    }

    /// Get one exact, audited KMS key by project and name.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_kms_key_by_name(
        &self,
        project_id: &ProjectId,
        key_name: &KmsKeyName,
    ) -> Result<Value, ResourceError> {
        Ok(self
            .execute_observable_read::<GetKmsKeyByName>(&GetKmsKeyByNameQuery {
                key_name: key_name.clone(),
                project_id: project_id.as_str().to_owned(),
            })
            .await?)
    }

    /// Create one project KMS key.
    ///
    /// # Errors
    ///
    /// Returns a scope, typed client, or response-contract error. The mutation
    /// is sent exactly once.
    pub async fn create_kms_key(
        &self,
        project_id: &ProjectId,
        creation: KmsKeyCreation,
    ) -> Result<Value, ResourceError> {
        Ok(self
            .execute_mutation::<CreateKmsKey>(&CreateKmsKeyRequest {
                project_id: project_id.as_str().to_owned(),
                name: creation.name.as_str().to_owned(),
                description: creation.description,
                key_usage: creation.key_usage,
                encryption_algorithm: creation.algorithm,
            })
            .await?)
    }

    /// Update one exact KMS key, after checking its project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn update_kms_key(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
        change: KmsKeyChange,
    ) -> Result<Value, ResourceError> {
        self.get_kms_key(project_id, key_id).await?;
        Ok(self
            .execute_mutation::<UpdateKmsKey>(&UpdateKmsKeyRequest {
                key_id: key_id.clone(),
                name: change.name.map(|name| name.as_str().to_owned()),
                description: change.description,
                is_disabled: change.disabled,
            })
            .await?)
    }

    /// Delete one exact KMS key, after checking its project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn delete_kms_key(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
    ) -> Result<Value, ResourceError> {
        self.get_kms_key(project_id, key_id).await?;
        Ok(self
            .execute_mutation::<DeleteKmsKey>(&DeleteKmsKeyRequest {
                key_id: key_id.clone(),
            })
            .await?)
    }

    /// Encrypt base64 data with one exact symmetric KMS key.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn kms_encrypt(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
        data: KmsData,
    ) -> Result<Value, ResourceError> {
        self.get_kms_key(project_id, key_id).await?;
        Ok(self
            .execute_mutation::<Encrypt>(&EncryptRequest {
                key_id: key_id.clone(),
                plaintext: data.0,
            })
            .await?)
    }

    /// Decrypt one base64 ciphertext through the explicit reveal boundary.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn kms_decrypt(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
        ciphertext: SecretValue,
    ) -> Result<Value, ResourceError> {
        validate_base64(
            ciphertext.expose_secret(),
            Some(MAX_KMS_CIPHERTEXT_BYTES),
            false,
        )?;
        self.get_kms_key(project_id, key_id).await?;
        Ok(self
            .execute_mutation::<Decrypt>(&DecryptRequest {
                key_id: key_id.clone(),
                ciphertext,
            })
            .await?)
    }

    /// Get the public key for one exact asymmetric KMS key.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_kms_public_key(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
    ) -> Result<Value, ResourceError> {
        self.get_kms_key(project_id, key_id).await?;
        Ok(self
            .execute_observable_read::<GetPublicKey>(&KeyActionQuery {
                key_id: key_id.clone(),
            })
            .await?)
    }

    /// Reveal private key material for one exact KMS key.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn reveal_kms_private_key(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
    ) -> Result<Value, ResourceError> {
        self.get_kms_key(project_id, key_id).await?;
        Ok(self
            .execute_observable_read::<GetPrivateKey>(&KeyActionQuery {
                key_id: key_id.clone(),
            })
            .await?)
    }

    /// Import one to one hundred typed keys within the aggregate material bound.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn bulk_import_kms_keys(
        &self,
        project_id: &ProjectId,
        entries: Vec<KmsBulkImportEntry>,
    ) -> Result<Value, ResourceError> {
        validate_bulk_import_entries(&entries)?;
        Ok(self
            .execute_mutation::<BulkImport>(&BulkImportRequest {
                project_id: project_id.as_str().to_owned(),
                keys: entries
                    .into_iter()
                    .map(|entry| BulkImportEntryWire {
                        name: entry.name.as_str().to_owned(),
                        key_usage: entry.key_usage,
                        encryption_algorithm: entry.algorithm,
                        key_material: entry.key_material.0,
                    })
                    .collect(),
            })
            .await?)
    }

    /// Reveal the private material of several keys of one project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn bulk_reveal_kms_private_keys(
        &self,
        project_id: &ProjectId,
        key_ids: Vec<KmsKeyId>,
    ) -> Result<Value, ResourceError> {
        validate_bulk_key_ids(&key_ids)?;
        // Infisical refuses keys of different projects, so one key settles the project.
        self.get_kms_key(project_id, &key_ids[0]).await?;
        Ok(self
            .execute_mutation::<BulkPrivateKeyReveal>(&BulkPrivateKeyRequest {
                key_ids: key_ids
                    .iter()
                    .map(|key_id| key_id.as_str().to_owned())
                    .collect(),
            })
            .await?)
    }

    /// List signing algorithms for one exact asymmetric KMS key.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_kms_signing_algorithms(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
    ) -> Result<Value, ResourceError> {
        self.get_kms_key(project_id, key_id).await?;
        Ok(self
            .execute_observable_read::<ListSigningAlgorithms>(&KeyActionQuery {
                key_id: key_id.clone(),
            })
            .await?)
    }

    /// Sign base64 data with one exact asymmetric KMS key.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn kms_sign(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
        data: KmsData,
        signing_algorithm: KmsSigningAlgorithm,
        is_digest: bool,
    ) -> Result<Value, ResourceError> {
        signing_algorithm.validate_digest(data.1, is_digest)?;
        self.get_kms_key(project_id, key_id).await?;
        Ok(self
            .execute_mutation::<Sign>(&SignRequest {
                key_id: key_id.clone(),
                signing_algorithm,
                is_digest,
                data: data.0,
            })
            .await?)
    }

    /// Verify a base64 signature with one exact asymmetric KMS key.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    #[allow(clippy::too_many_arguments)]
    pub async fn kms_verify(
        &self,
        project_id: &ProjectId,
        key_id: &KmsKeyId,
        data: KmsData,
        signature: String,
        signing_algorithm: KmsSigningAlgorithm,
        is_digest: bool,
    ) -> Result<Value, ResourceError> {
        validate_base64(&signature, Some(MAX_KMS_SIGNATURE_BYTES), false)?;
        signing_algorithm.validate_digest(data.1, is_digest)?;
        self.get_kms_key(project_id, key_id).await?;
        Ok(self
            .execute_mutation::<Verify>(&VerifyRequest {
                key_id: key_id.clone(),
                signing_algorithm,
                is_digest,
                data: data.0,
                signature,
            })
            .await?)
    }
}

fn validate_bulk_import_entries(entries: &[KmsBulkImportEntry]) -> Result<(), KmsInputError> {
    if entries.is_empty() || entries.len() > MAX_KMS_BULK_KEYS {
        return Err(KmsInputError::InvalidBulkSize);
    }
    let mut names = HashSet::new();
    if entries
        .iter()
        .any(|entry| !names.insert(entry.name.as_str()))
    {
        return Err(KmsInputError::DuplicateBulkKey);
    }
    Ok(())
}

fn validate_bulk_key_ids(key_ids: &[KmsKeyId]) -> Result<(), KmsInputError> {
    if key_ids.is_empty() || key_ids.len() > MAX_KMS_BULK_KEYS {
        return Err(KmsInputError::InvalidBulkSize);
    }
    let mut ids = HashSet::new();
    if key_ids.iter().any(|key_id| !ids.insert(key_id.as_str())) {
        return Err(KmsInputError::DuplicateBulkKey);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path, query_param},
    };

    use crate::{
        InfisicalClient, KmsBulkImportEntry, KmsData, KmsInputError, KmsKeyAlgorithm, KmsKeyChange,
        KmsKeyCreation, KmsKeyId, KmsKeyListRequest, KmsKeyMaterial, KmsKeyName, KmsKeyUsage,
        KmsSigningAlgorithm, PageRequest, ProjectId, SecretValue,
        test_support::{mount_login, settings},
    };

    use super::{
        MAX_KMS_CIPHERTEXT_BYTES, MAX_KMS_PAYLOAD_BYTES, MAX_KMS_SIGNATURE_BYTES, validate_base64,
        validate_bulk_import_entries, validate_bulk_key_ids, validate_description,
    };

    const KMS_SIGNING_ALGORITHM_COUNT: usize = 12;
    const PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const KEY_ID: &str = "22222222-2222-4222-8222-222222222222";
    const SIGNING_KEY_ID: &str = "33333333-3333-4333-8333-333333333333";

    fn key_fixture(id: &str, name: &str, usage: &str, algorithm: &str) -> Value {
        json!({
            "id": id,
            "name": name,
            "description": "application key",
            "isDisabled": false,
            "orgId": "44444444-4444-4444-8444-444444444444",
            "projectId": PROJECT_ID,
            "keyUsage": usage,
            "encryptionAlgorithm": algorithm,
            "version": 1,
            "createdAt": "2026-07-20T01:02:03.000Z",
            "updatedAt": "2026-07-20T01:02:03.000Z"
        })
    }

    fn project_id() -> ProjectId {
        ProjectId::new(PROJECT_ID).unwrap()
    }

    fn key_id() -> KmsKeyId {
        KmsKeyId::new(KEY_ID).unwrap()
    }

    fn import_entry_with_material(
        name: &str,
        algorithm: KmsKeyAlgorithm,
        decoded_bytes: usize,
    ) -> KmsBulkImportEntry {
        KmsBulkImportEntry::new(
            KmsKeyName::new(name).unwrap(),
            algorithm.usage(),
            algorithm,
            KmsKeyMaterial::new(
                SecretValue::new(STANDARD.encode(vec![7_u8; decoded_bytes])),
                algorithm,
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn import_entry(name: &str) -> KmsBulkImportEntry {
        import_entry_with_material(name, KmsKeyAlgorithm::Aes256Gcm, 32)
    }

    fn import_entries(count: usize) -> Vec<KmsBulkImportEntry> {
        (0..count)
            .map(|index| import_entry(&format!("key-{index}")))
            .collect()
    }

    fn key_ids(count: usize) -> Vec<KmsKeyId> {
        (0..count)
            .map(|index| {
                KmsKeyId::new(format!("00000000-0000-4000-8000-{index:012}"))
                    .expect("generated key ID must be a UUID")
            })
            .collect()
    }

    fn signing_algorithms() -> [KmsSigningAlgorithm; KMS_SIGNING_ALGORITHM_COUNT] {
        [
            KmsSigningAlgorithm::RsaPssSha512,
            KmsSigningAlgorithm::RsaPssSha384,
            KmsSigningAlgorithm::RsaPssSha256,
            KmsSigningAlgorithm::RsaPkcs1V15Sha512,
            KmsSigningAlgorithm::RsaPkcs1V15Sha384,
            KmsSigningAlgorithm::RsaPkcs1V15Sha256,
            KmsSigningAlgorithm::EcdsaSha512,
            KmsSigningAlgorithm::EcdsaSha384,
            KmsSigningAlgorithm::EcdsaSha256,
            KmsSigningAlgorithm::MlDsa44,
            KmsSigningAlgorithm::MlDsa65,
            KmsSigningAlgorithm::MlDsa87,
        ]
    }

    async fn mount_key(
        server: &MockServer,
        token: &str,
        id: &str,
        usage: &str,
        algorithm: &str,
        count: u64,
    ) {
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/kms/keys/{id}")))
            .and(header("authorization", format!("Bearer {token}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key": key_fixture(id, "application-key", usage, algorithm)
            })))
            .expect(count)
            .mount(server)
            .await;
    }

    #[test]
    fn kms_inputs_are_closed_and_bounded() {
        assert_eq!(
            KmsKeyId::new("not-a-uuid").unwrap_err(),
            KmsInputError::InvalidKeyId
        );
        for invalid in ["", "Application", "application--key", "-application"] {
            assert_eq!(
                KmsKeyName::new(invalid).unwrap_err(),
                KmsInputError::InvalidKeyName
            );
        }
        assert_eq!(
            KmsKeyCreation::new(
                KmsKeyName::new("application-key").unwrap(),
                None,
                KmsKeyUsage::EncryptDecrypt,
                KmsKeyAlgorithm::Rsa4096,
            )
            .unwrap_err(),
            KmsInputError::AlgorithmUsageMismatch
        );
        assert_eq!(
            KmsKeyChange::new(None, None, None).unwrap_err(),
            KmsInputError::EmptyChange
        );
        assert_eq!(
            KmsData::new(SecretValue::new("not base64")).unwrap_err(),
            KmsInputError::InvalidBase64
        );
        assert_eq!(
            KmsKeyMaterial::new(
                SecretValue::new(STANDARD.encode([0_u8; 31])),
                KmsKeyAlgorithm::Aes256Gcm,
            )
            .unwrap_err(),
            KmsInputError::EmptyKeyMaterial
        );

        let material = KmsKeyMaterial::new(
            SecretValue::new(STANDARD.encode([7_u8; 32])),
            KmsKeyAlgorithm::Aes256Gcm,
        )
        .unwrap();
        KmsBulkImportEntry::new(
            KmsKeyName::new("imported-key").unwrap(),
            KmsKeyUsage::EncryptDecrypt,
            KmsKeyAlgorithm::Aes256Gcm,
            material,
        )
        .unwrap();

        let rsa_material = KmsKeyMaterial::new(
            SecretValue::new(STANDARD.encode([9_u8; 32])),
            KmsKeyAlgorithm::Rsa4096,
        )
        .unwrap();
        assert_eq!(
            KmsBulkImportEntry::new(
                KmsKeyName::new("rebound-key").unwrap(),
                KmsKeyUsage::EncryptDecrypt,
                KmsKeyAlgorithm::Aes256Gcm,
                rsa_material,
            )
            .unwrap_err(),
            KmsInputError::KeyMaterialAlgorithmMismatch
        );
    }

    #[test]
    fn kms_byte_bounds_and_boundary_validation_are_exact() {
        assert_eq!(MAX_KMS_PAYLOAD_BYTES / 1024, 1024);
        assert_eq!(MAX_KMS_CIPHERTEXT_BYTES - MAX_KMS_PAYLOAD_BYTES, 1024);
        assert_eq!(MAX_KMS_SIGNATURE_BYTES / 1024, 8);

        assert_eq!(validate_description(None), Ok(()));
        assert_eq!(validate_description(Some(&"a".repeat(500))), Ok(()));
        for invalid in [
            "a".repeat(501),
            " leading".to_owned(),
            "trailing ".to_owned(),
            "line\nbreak".to_owned(),
        ] {
            assert_eq!(
                validate_description(Some(&invalid)),
                Err(KmsInputError::InvalidDescription)
            );
        }

        assert_eq!(
            validate_base64("", Some(2), false),
            Err(KmsInputError::EmptyKeyMaterial)
        );
        assert_eq!(validate_base64("", Some(2), true), Ok(0));
        assert_eq!(
            validate_base64("YQ", Some(1), false),
            Err(KmsInputError::InvalidBase64)
        );
        assert_eq!(
            validate_base64(&STANDARD.encode([0_u8; 4]), Some(4), false),
            Ok(4)
        );
        assert_eq!(
            validate_base64(&STANDARD.encode([0_u8; 2]), Some(2), false),
            Ok(2)
        );
        assert_eq!(
            validate_base64(&STANDARD.encode([0_u8; 3]), Some(2), false),
            Err(KmsInputError::PayloadTooLarge)
        );
    }

    #[test]
    fn digests_need_an_algorithm_that_accepts_them_and_its_length() {
        for signing_algorithm in signing_algorithms() {
            let expected_digest_bytes = match signing_algorithm {
                KmsSigningAlgorithm::RsaPkcs1V15Sha512 | KmsSigningAlgorithm::EcdsaSha512 => {
                    Some(64)
                }
                KmsSigningAlgorithm::RsaPkcs1V15Sha384 | KmsSigningAlgorithm::EcdsaSha384 => {
                    Some(48)
                }
                KmsSigningAlgorithm::RsaPkcs1V15Sha256 | KmsSigningAlgorithm::EcdsaSha256 => {
                    Some(32)
                }
                KmsSigningAlgorithm::RsaPssSha512
                | KmsSigningAlgorithm::RsaPssSha384
                | KmsSigningAlgorithm::RsaPssSha256
                | KmsSigningAlgorithm::MlDsa44
                | KmsSigningAlgorithm::MlDsa65
                | KmsSigningAlgorithm::MlDsa87 => None,
            };
            assert_eq!(signing_algorithm.digest_bytes(), expected_digest_bytes);
            assert_eq!(signing_algorithm.validate_digest(0, false), Ok(()));
            match expected_digest_bytes {
                Some(expected_bytes) => {
                    assert_eq!(
                        signing_algorithm.validate_digest(expected_bytes, true),
                        Ok(())
                    );
                    assert_eq!(
                        signing_algorithm.validate_digest(expected_bytes - 1, true),
                        Err(KmsInputError::InvalidDigest)
                    );
                }
                None => assert_eq!(
                    signing_algorithm.validate_digest(32, true),
                    Err(KmsInputError::InvalidDigest)
                ),
            }
        }
    }

    #[test]
    fn bulk_request_boundaries_and_duplicates_are_rejected_locally() {
        assert_eq!(
            validate_bulk_import_entries(&[]),
            Err(KmsInputError::InvalidBulkSize)
        );
        assert_eq!(validate_bulk_import_entries(&import_entries(1)), Ok(()));
        assert_eq!(validate_bulk_import_entries(&import_entries(100)), Ok(()));
        assert_eq!(
            validate_bulk_import_entries(&import_entries(101)),
            Err(KmsInputError::InvalidBulkSize)
        );
        assert_eq!(
            validate_bulk_import_entries(&[
                import_entry("duplicate-key"),
                import_entry("duplicate-key"),
            ]),
            Err(KmsInputError::DuplicateBulkKey)
        );

        assert_eq!(
            validate_bulk_key_ids(&[]),
            Err(KmsInputError::InvalidBulkSize)
        );
        assert_eq!(validate_bulk_key_ids(&key_ids(1)), Ok(()));
        assert_eq!(validate_bulk_key_ids(&key_ids(100)), Ok(()));
        assert_eq!(
            validate_bulk_key_ids(&key_ids(101)),
            Err(KmsInputError::InvalidBulkSize)
        );
        assert_eq!(
            validate_bulk_key_ids(&[key_id(), key_id()]),
            Err(KmsInputError::DuplicateBulkKey)
        );
    }

    #[tokio::test]
    async fn list_and_exact_gets_use_audited_pinned_routes_and_validate_scope() {
        let server = MockServer::start().await;
        mount_login(&server, "kms-read-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v1/kms/keys"))
            .and(query_param("projectId", PROJECT_ID))
            .and(query_param("offset", "0"))
            .and(query_param("limit", "1"))
            .and(query_param("orderBy", "name"))
            .and(query_param("orderDirection", "asc"))
            .and(query_param("search", "application"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "keys": [key_fixture(KEY_ID, "application-key", "encrypt-decrypt", "aes-256-gcm")],
                "totalCount": 1
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/kms/keys/{KEY_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key": key_fixture(KEY_ID, "application-key", "encrypt-decrypt", "aes-256-gcm")
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/kms/keys/key-name/application-key"))
            .and(query_param("projectId", PROJECT_ID))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key": key_fixture(KEY_ID, "application-key", "encrypt-decrypt", "aes-256-gcm")
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let list = client
            .list_kms_keys(
                KmsKeyListRequest::new(
                    project_id(),
                    PageRequest::new(0, 1).unwrap(),
                    false,
                    Some("application".to_owned()),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list.items[0]["id"], KEY_ID);
        assert!(list.next.is_none());
        assert_eq!(
            client.get_kms_key(&project_id(), &key_id()).await.unwrap()["key"]["name"],
            "application-key"
        );
        assert_eq!(
            client
                .get_kms_key_by_name(&project_id(), &KmsKeyName::new("application-key").unwrap(),)
                .await
                .unwrap()["key"]["id"],
            KEY_ID
        );
    }

    #[tokio::test]
    async fn management_mutations_preflight_scope_and_are_never_replayed() {
        let server = MockServer::start().await;
        mount_login(&server, "kms-admin-token").await;
        mount_key(
            &server,
            "kms-admin-token",
            KEY_ID,
            "encrypt-decrypt",
            "aes-256-gcm",
            2,
        )
        .await;
        let mut updated_key = key_fixture(KEY_ID, "renamed-key", "encrypt-decrypt", "aes-256-gcm");
        updated_key["isDisabled"] = json!(true);
        Mock::given(method("POST"))
            .and(path("/api/v1/kms/keys"))
            .and(body_json(json!({
                "projectId": PROJECT_ID,
                "name": "application-key",
                "description": "application key",
                "keyUsage": "encrypt-decrypt",
                "encryptionAlgorithm": "aes-256-gcm"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key": key_fixture(KEY_ID, "application-key", "encrypt-decrypt", "aes-256-gcm")
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/kms/keys/{KEY_ID}")))
            .and(body_json(
                json!({ "name": "renamed-key", "isDisabled": true }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key": updated_key
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("/api/v1/kms/keys/{KEY_ID}")))
            .and(body_json(json!({})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "key": key_fixture(KEY_ID, "application-key", "encrypt-decrypt", "aes-256-gcm")
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        client
            .create_kms_key(
                &project_id(),
                KmsKeyCreation::new(
                    KmsKeyName::new("application-key").unwrap(),
                    Some("application key".to_owned()),
                    KmsKeyUsage::EncryptDecrypt,
                    KmsKeyAlgorithm::Aes256Gcm,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let updated = client
            .update_kms_key(
                &project_id(),
                &key_id(),
                KmsKeyChange::new(
                    Some(KmsKeyName::new("renamed-key").unwrap()),
                    None,
                    Some(true),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(updated["key"]["name"], "renamed-key");
        client
            .delete_kms_key(&project_id(), &key_id())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn encrypt_and_decrypt_preserve_secret_and_non_replay_boundaries() {
        let server = MockServer::start().await;
        mount_login(&server, "kms-crypto-token").await;
        mount_key(
            &server,
            "kms-crypto-token",
            KEY_ID,
            "encrypt-decrypt",
            "aes-256-gcm",
            2,
        )
        .await;
        let plaintext = STANDARD.encode("plaintext-canary");
        let ciphertext = STANDARD.encode("ciphertext-canary");
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/kms/keys/{KEY_ID}/encrypt")))
            .and(body_json(json!({ "plaintext": plaintext })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "ciphertext": ciphertext
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/kms/keys/{KEY_ID}/decrypt")))
            .and(body_json(json!({ "ciphertext": ciphertext })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "plaintext": plaintext
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let encrypted = client
            .kms_encrypt(
                &project_id(),
                &key_id(),
                KmsData::new(SecretValue::new(plaintext)).unwrap(),
            )
            .await
            .unwrap();
        let decrypted = client
            .kms_decrypt(
                &project_id(),
                &key_id(),
                SecretValue::new(encrypted["ciphertext"].as_str().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(decrypted["plaintext"], STANDARD.encode("plaintext-canary"));
    }

    async fn mount_signing_routes(
        server: &MockServer,
        public_key: &str,
        private_key: &str,
        data: &str,
        signature: &str,
    ) {
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/kms/keys/{SIGNING_KEY_ID}/public-key"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "publicKey": public_key
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/kms/keys/{SIGNING_KEY_ID}/private-key"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "privateKey": private_key
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/kms/keys/{SIGNING_KEY_ID}/signing-algorithms"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signingAlgorithms": [
                    "RSASSA_PSS_SHA_512",
                    "RSASSA_PSS_SHA_384",
                    "RSASSA_PSS_SHA_256",
                    "RSASSA_PKCS1_V1_5_SHA_512",
                    "RSASSA_PKCS1_V1_5_SHA_384",
                    "RSASSA_PKCS1_V1_5_SHA_256"
                ]
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/kms/keys/{SIGNING_KEY_ID}/sign")))
            .and(body_json(json!({
                "signingAlgorithm": "RSASSA_PSS_SHA_256",
                "isDigest": false,
                "data": data
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signature": signature,
                "keyId": SIGNING_KEY_ID,
                "signingAlgorithm": "RSASSA_PSS_SHA_256"
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/kms/keys/{SIGNING_KEY_ID}/verify")))
            .and(body_json(json!({
                "signingAlgorithm": "RSASSA_PSS_SHA_256",
                "isDigest": false,
                "data": data,
                "signature": signature
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signatureValid": true,
                "keyId": SIGNING_KEY_ID,
                "signingAlgorithm": "RSASSA_PSS_SHA_256"
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn signing_routes_reflect_exact_key_algorithm_and_return_private_material() {
        let server = MockServer::start().await;
        mount_login(&server, "kms-sign-token").await;
        mount_key(
            &server,
            "kms-sign-token",
            SIGNING_KEY_ID,
            "sign-verify",
            "RSA_4096",
            5,
        )
        .await;
        let public_key = STANDARD.encode("public-key");
        let private_key = STANDARD.encode("private-key-canary");
        let data = STANDARD.encode("signed-data");
        let signature = STANDARD.encode("signature");
        mount_signing_routes(&server, &public_key, &private_key, &data, &signature).await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let signing_key_id = KmsKeyId::new(SIGNING_KEY_ID).unwrap();
        assert_eq!(
            client
                .get_kms_public_key(&project_id(), &signing_key_id)
                .await
                .unwrap()["publicKey"],
            public_key
        );
        client
            .reveal_kms_private_key(&project_id(), &signing_key_id)
            .await
            .unwrap();
        let algorithms = client
            .list_kms_signing_algorithms(&project_id(), &signing_key_id)
            .await
            .unwrap();
        assert_eq!(
            algorithms["signingAlgorithms"][5],
            "RSASSA_PKCS1_V1_5_SHA_256"
        );
        let signed = client
            .kms_sign(
                &project_id(),
                &signing_key_id,
                KmsData::new(SecretValue::new(data.clone())).unwrap(),
                KmsSigningAlgorithm::RsaPssSha256,
                false,
            )
            .await
            .unwrap();
        assert_eq!(signed["signature"], signature);
        let verified = client
            .kms_verify(
                &project_id(),
                &signing_key_id,
                KmsData::new(SecretValue::new(data)).unwrap(),
                signature,
                KmsSigningAlgorithm::RsaPssSha256,
                false,
            )
            .await
            .unwrap();
        assert_eq!(verified["signatureValid"], true);
    }

    #[tokio::test]
    async fn bulk_requests_return_the_reply_and_check_the_project_first() {
        let server = MockServer::start().await;
        mount_login(&server, "kms-bulk-token").await;
        mount_key(
            &server,
            "kms-bulk-token",
            KEY_ID,
            "encrypt-decrypt",
            "aes-256-gcm",
            2,
        )
        .await;
        let imported = json!({
            "keys": [{"id": KEY_ID, "name": "key-0", "new": 1}],
            "errors": [{"name": "key-1", "message": "already exists"}]
        });
        Mock::given(method("POST"))
            .and(path("/api/v1/kms/keys/bulk-import"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&imported))
            .expect(1)
            .mount(&server)
            .await;
        let revealed = json!({"keys": [{"keyId": KEY_ID, "privateKey": "a2V5", "new": 1}]});
        Mock::given(method("POST"))
            .and(path("/api/v1/kms/keys/bulk-export-private-keys"))
            .and(body_json(json!({ "keyIds": [KEY_ID] })))
            .respond_with(ResponseTemplate::new(200).set_body_json(&revealed))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        assert_eq!(
            client
                .bulk_import_kms_keys(&project_id(), import_entries(2))
                .await
                .unwrap(),
            imported
        );
        assert_eq!(
            client
                .bulk_reveal_kms_private_keys(&project_id(), vec![key_id()])
                .await
                .unwrap(),
            revealed
        );
        let other = ProjectId::new("55555555-5555-4555-8555-555555555555").unwrap();
        let error = client
            .bulk_reveal_kms_private_keys(&other, vec![key_id()])
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("`/key/projectId`"), "{error}");
    }
}
