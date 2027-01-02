use std::collections::HashSet;

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P521_SHA512_ASN1_SIGNING,
    EcdsaKeyPair, Ed25519KeyPair, KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING,
    PqdsaKeyPair, RsaKeyPair,
};
use fips205::traits::{SerDes, Signer};
use pkcs8::der::Decode;
use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use thiserror::Error;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::time::ASN1Time;
use zeroize::Zeroizing;

use crate::{
    CertificateAuthorityId, CertificateAuthorityProjectId, CertificateKeyAlgorithm,
    InfisicalClient, MutationOperation, ObservableReadOperation, Page, PageRequest, ResourceError,
    SecretValue,
    certificate::{
        certificate_bundle_der, is_valid_ca_signing_certificate_bundle, normalize_pem,
        verify_certificate_signature_with_algorithm_fallback,
    },
    client::{ApiVersion, Endpoint, sealed},
    reply::{require, upstream_page, withhold_credential},
    resources::is_uuid,
};

// Infisical's own limits (`certificate-profiles-router.ts`).
const MAX_PROFILE_SLUG_BYTES: usize = 255;
const MAX_PROFILE_DESCRIPTION_BYTES: usize = 1_000;

macro_rules! slh_private_key_matches_public_key {
    ($module:ident, $expected:expr, $private_key:expr) => {{
        <&[u8; fips205::$module::SK_LEN]>::try_from($private_key).is_ok_and(|private_key| {
            fips205::$module::PrivateKey::try_from_bytes(private_key).is_ok_and(|private_key| {
                private_key.get_public_key().into_bytes().as_ref() == $expected
            })
        })
    }};
}

macro_rules! match_slh_private_key_parameter_set {
    ($key_oid:expr, $expected:expr, $private_key:expr, {$($oid:literal => $module:ident),+ $(,)?}) => {
        match $key_oid {
            $(
                $oid => slh_private_key_matches_public_key!(
                    $module,
                    $expected,
                    $private_key
                ),
            )+
            _ => false,
        }
    };
}

/// Input validation failures for the pinned certificate-profile contract.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CertificateProfileInputError {
    #[error("certificate-profile ID must be a UUID")]
    InvalidId,
    #[error("certificate-policy ID must be a UUID")]
    InvalidPolicyId,
    #[error("certificate-profile application ID must be a UUID")]
    InvalidApplicationId,
    #[error(
        "certificate-profile slug must contain 1 to 255 lowercase letters, numbers, or hyphens"
    )]
    InvalidSlug,
    #[error(
        "certificate-profile description must be trimmed, control-free, and at most 1000 bytes"
    )]
    InvalidDescription,
    #[error("certificate-profile text fields must be trimmed, and control-free")]
    InvalidText,
    #[error("certificate-profile search must be trimmed, and control-free")]
    InvalidSearch,
    #[error("certificate-profile TTL must be at least 1 day")]
    InvalidTtl,
    #[error("certificate-profile basic-constraints path length must be between 0 and 100")]
    InvalidPathLength,
    #[error("certificate-profile key usages must be unique")]
    DuplicateKeyUsage,
    #[error("certificate-profile extended key usages must be unique")]
    DuplicateExtendedKeyUsage,
    #[error("certificate-profile CA issuer requires one CA and self-signed issuer forbids it")]
    InvalidIssuer,
    #[error("self-signed certificate profiles only support API enrollment")]
    InvalidSelfSignedEnrollment,
    #[error("certificate-profile renewal days must be between 1 and 30 and require auto-renewal")]
    InvalidRenewal,
    #[error("EST passphrase must not be empty")]
    InvalidEstPassphrase,
    #[error("EST CA chain must be a bounded PEM CA certificate bundle")]
    InvalidEstCaChain,
    #[error("ACME cannot skip both EAB binding and DNS ownership verification")]
    InvalidAcmeConfiguration,
    #[error("SCEP static challenges require a password of at least 8 bytes")]
    InvalidScepPassword,
    #[error("SCEP dynamic-challenge limits are outside the pinned bounds")]
    InvalidScepLimits,
    #[error("Azure AD CS template must be non-empty text")]
    InvalidExternalTemplate,
    #[error("Azure AD CS templates require an Azure AD CS-backed CA issuer")]
    InvalidExternalProvider,
    #[error("certificate-profile update must change at least one field")]
    EmptyChange,
}

macro_rules! uuid_id {
    ($name:ident, $error:expr) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Validate a UUID before it reaches a profile route.
            ///
            /// # Errors
            ///
            /// Returns an error when the value is not a UUID.
            pub fn new(value: impl Into<String>) -> Result<Self, CertificateProfileInputError> {
                let value = value.into();
                if !is_uuid(&value) {
                    return Err($error);
                }
                Ok(Self(value.to_ascii_lowercase()))
            }

            /// Borrow the canonical identifier.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

uuid_id!(
    CertificateProfileId,
    CertificateProfileInputError::InvalidId
);
uuid_id!(
    CertificatePolicyId,
    CertificateProfileInputError::InvalidPolicyId
);
uuid_id!(
    CertificateProfileApplicationId,
    CertificateProfileInputError::InvalidApplicationId
);

/// Validated project-local certificate-profile slug.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct CertificateProfileSlug(String);

impl CertificateProfileSlug {
    /// Validate the exact public route slug grammar.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, oversized, or non-canonical values.
    pub fn new(value: impl Into<String>) -> Result<Self, CertificateProfileInputError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_PROFILE_SLUG_BYTES
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(CertificateProfileInputError::InvalidSlug);
        }
        Ok(Self(value))
    }

    /// Borrow the validated slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Certificate enrollment protocol selected by one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CertificateProfileEnrollmentType {
    Api,
    Est,
    Acme,
    Scep,
}

/// Certificate issuer category selected by one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CertificateProfileIssuerType {
    #[serde(rename = "ca")]
    CertificateAuthority,
    #[serde(rename = "self-signed")]
    SelfSigned,
}

/// Validated issuer selection for profile creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateProfileIssuer {
    CertificateAuthority(CertificateAuthorityId),
    SelfSigned,
}

/// Key usages supported by certificate-profile defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificateKeyUsage {
    DigitalSignature,
    KeyEncipherment,
    NonRepudiation,
    DataEncipherment,
    KeyAgreement,
    KeyCertSign,
    CrlSign,
    EncipherOnly,
    DecipherOnly,
}

/// Extended key usages supported by certificate-profile defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificateExtendedKeyUsage {
    ClientAuth,
    ServerAuth,
    CodeSigning,
    EmailProtection,
    OcspSigning,
    TimeStamping,
}

/// Signature algorithms accepted by the pinned certificate-profile API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CertificateSignatureAlgorithm {
    #[serde(rename = "RSA-SHA256")]
    RsaSha256,
    #[serde(rename = "RSA-SHA384")]
    RsaSha384,
    #[serde(rename = "RSA-SHA512")]
    RsaSha512,
    #[serde(rename = "ECDSA-SHA256")]
    EcdsaSha256,
    #[serde(rename = "ECDSA-SHA384")]
    EcdsaSha384,
    #[serde(rename = "ECDSA-SHA512")]
    EcdsaSha512,
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
    #[serde(rename = "SLH-DSA-SHA2-128f")]
    SlhDsaSha2_128f,
    #[serde(rename = "SLH-DSA-SHA2-128s")]
    SlhDsaSha2_128s,
    #[serde(rename = "SLH-DSA-SHA2-192f")]
    SlhDsaSha2_192f,
    #[serde(rename = "SLH-DSA-SHA2-192s")]
    SlhDsaSha2_192s,
    #[serde(rename = "SLH-DSA-SHA2-256f")]
    SlhDsaSha2_256f,
    #[serde(rename = "SLH-DSA-SHA2-256s")]
    SlhDsaSha2_256s,
    #[serde(rename = "SLH-DSA-SHAKE-128f")]
    SlhDsaShake128f,
    #[serde(rename = "SLH-DSA-SHAKE-128s")]
    SlhDsaShake128s,
    #[serde(rename = "SLH-DSA-SHAKE-192f")]
    SlhDsaShake192f,
    #[serde(rename = "SLH-DSA-SHAKE-192s")]
    SlhDsaShake192s,
    #[serde(rename = "SLH-DSA-SHAKE-256f")]
    SlhDsaShake256f,
    #[serde(rename = "SLH-DSA-SHAKE-256s")]
    SlhDsaShake256s,
}

/// Optional profile defaults applied to certificate requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CertificateProfileDefaults {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_algorithm: Option<CertificateKeyAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<CertificateSignatureAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_usages: Option<Vec<CertificateKeyUsage>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extended_key_usages: Option<Vec<CertificateExtendedKeyUsage>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic_constraints: Option<CertificateProfileBasicConstraints>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organizational_unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
}

/// Basic constraints used by profile defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CertificateProfileBasicConstraints {
    #[serde(rename = "isCA")]
    pub is_ca: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_length: Option<u8>,
}

impl CertificateProfileDefaults {
    /// Validate bounded default fields and unique usage collections.
    ///
    /// # Errors
    ///
    /// Returns an error when any default violates the pinned request schema.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ttl_days: Option<u32>,
        common_name: Option<String>,
        key_algorithm: Option<CertificateKeyAlgorithm>,
        signature_algorithm: Option<CertificateSignatureAlgorithm>,
        key_usages: Option<Vec<CertificateKeyUsage>>,
        extended_key_usages: Option<Vec<CertificateExtendedKeyUsage>>,
        basic_constraints: Option<(bool, Option<u8>)>,
        organization: Option<String>,
        organizational_unit: Option<String>,
        country: Option<String>,
        state: Option<String>,
        locality: Option<String>,
    ) -> Result<Self, CertificateProfileInputError> {
        if ttl_days.is_some_and(|days| days == 0) {
            return Err(CertificateProfileInputError::InvalidTtl);
        }
        for value in [
            common_name.as_deref(),
            organization.as_deref(),
            organizational_unit.as_deref(),
            country.as_deref(),
            state.as_deref(),
            locality.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_profile_text(value)?;
        }
        if key_usages.as_ref().is_some_and(|values| {
            values.iter().copied().collect::<HashSet<_>>().len() != values.len()
        }) {
            return Err(CertificateProfileInputError::DuplicateKeyUsage);
        }
        if extended_key_usages.as_ref().is_some_and(|values| {
            values.iter().copied().collect::<HashSet<_>>().len() != values.len()
        }) {
            return Err(CertificateProfileInputError::DuplicateExtendedKeyUsage);
        }
        let basic_constraints = basic_constraints
            .map(|(is_ca, path_length)| {
                if path_length.is_some_and(|length| length > 100) {
                    return Err(CertificateProfileInputError::InvalidPathLength);
                }
                Ok(CertificateProfileBasicConstraints { is_ca, path_length })
            })
            .transpose()?;
        Ok(Self {
            ttl_days,
            common_name,
            key_algorithm,
            signature_algorithm,
            key_usages,
            extended_key_usages,
            basic_constraints,
            organization,
            organizational_unit,
            country,
            state,
            locality,
        })
    }

    fn validate(self) -> Result<Self, CertificateProfileInputError> {
        Self::new(
            self.ttl_days,
            self.common_name,
            self.key_algorithm,
            self.signature_algorithm,
            self.key_usages,
            self.extended_key_usages,
            self.basic_constraints
                .map(|value| (value.is_ca, value.path_length)),
            self.organization,
            self.organizational_unit,
            self.country,
            self.state,
            self.locality,
        )
    }
}

/// Provider-specific public profile configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateProfileExternalConfig {
    pub template: Option<String>,
}

impl CertificateProfileExternalConfig {
    /// Validate an empty provider configuration or one Azure AD CS template.
    ///
    /// # Errors
    ///
    /// Returns an error when the template is empty or unbounded.
    pub fn new(template: Option<String>) -> Result<Self, CertificateProfileInputError> {
        if let Some(value) = template.as_deref() {
            validate_profile_text(value)
                .map_err(|_| CertificateProfileInputError::InvalidExternalTemplate)?;
        }
        Ok(Self { template })
    }

    fn has_azure_template(&self) -> bool {
        self.template.is_some()
    }
}

/// SCEP challenge mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CertificateProfileScepChallengeType {
    Static,
    Dynamic,
}

/// Complete enrollment configuration for profile creation.
#[derive(Debug)]
pub enum CertificateProfileEnrollmentConfiguration {
    Api {
        auto_renew: bool,
        renew_before_days: Option<u8>,
    },
    Est {
        disable_bootstrap_ca_validation: bool,
        passphrase: SecretValue,
        ca_chain: Option<String>,
    },
    Acme {
        skip_dns_ownership_verification: bool,
        skip_eab_binding: bool,
    },
    Scep {
        challenge_type: CertificateProfileScepChallengeType,
        challenge_password: Option<SecretValue>,
        include_ca_cert_in_response: bool,
        allow_cert_based_renewal: bool,
        dynamic_challenge_expiry_minutes: u16,
        dynamic_challenge_max_pending: u16,
    },
}

impl CertificateProfileEnrollmentConfiguration {
    fn enrollment_type(&self) -> CertificateProfileEnrollmentType {
        match self {
            Self::Api { .. } => CertificateProfileEnrollmentType::Api,
            Self::Est { .. } => CertificateProfileEnrollmentType::Est,
            Self::Acme { .. } => CertificateProfileEnrollmentType::Acme,
            Self::Scep { .. } => CertificateProfileEnrollmentType::Scep,
        }
    }

    fn validate(&self) -> Result<(), CertificateProfileInputError> {
        match self {
            Self::Api {
                auto_renew,
                renew_before_days,
            } => validate_renewal(*auto_renew, *renew_before_days),
            Self::Est {
                passphrase,
                ca_chain,
                ..
            } => {
                validate_secret(
                    passphrase,
                    1,
                    CertificateProfileInputError::InvalidEstPassphrase,
                )?;
                if ca_chain
                    .as_deref()
                    .is_some_and(|chain| normalized_est_ca_chain(chain).is_none())
                {
                    return Err(CertificateProfileInputError::InvalidEstCaChain);
                }
                Ok(())
            }
            Self::Acme {
                skip_dns_ownership_verification,
                skip_eab_binding,
            } => validate_acme(*skip_dns_ownership_verification, *skip_eab_binding),
            Self::Scep {
                challenge_type,
                challenge_password,
                dynamic_challenge_expiry_minutes,
                dynamic_challenge_max_pending,
                ..
            } => validate_scep(
                *challenge_type,
                challenge_password.as_ref(),
                *dynamic_challenge_expiry_minutes,
                *dynamic_challenge_max_pending,
            ),
        }
    }
}

/// ACME flags changed as one coherent pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateProfileAcmeChange {
    pub skip_dns_ownership_verification: Option<bool>,
    pub skip_eab_binding: Option<bool>,
}

/// Same-family enrollment configuration update.
#[derive(Debug)]
pub enum CertificateProfileEnrollmentChange {
    Api {
        auto_renew: bool,
        renew_before_days: Option<u8>,
    },
    Est {
        disable_bootstrap_ca_validation: bool,
        passphrase: Option<SecretValue>,
        ca_chain: Option<String>,
    },
    Acme(CertificateProfileAcmeChange),
    Scep {
        challenge_type: Option<CertificateProfileScepChallengeType>,
        challenge_password: Option<SecretValue>,
        include_ca_cert_in_response: Option<bool>,
        allow_cert_based_renewal: Option<bool>,
        dynamic_challenge_expiry_minutes: Option<u16>,
        dynamic_challenge_max_pending: Option<u16>,
    },
}

impl CertificateProfileEnrollmentChange {
    fn enrollment_type(&self) -> CertificateProfileEnrollmentType {
        match self {
            Self::Api { .. } => CertificateProfileEnrollmentType::Api,
            Self::Est { .. } => CertificateProfileEnrollmentType::Est,
            Self::Acme(_) => CertificateProfileEnrollmentType::Acme,
            Self::Scep { .. } => CertificateProfileEnrollmentType::Scep,
        }
    }

    fn validate(&self) -> Result<(), CertificateProfileInputError> {
        match self {
            Self::Api {
                auto_renew,
                renew_before_days,
            } => validate_renewal(*auto_renew, *renew_before_days),
            Self::Est {
                passphrase,
                ca_chain,
                ..
            } => {
                if let Some(passphrase) = passphrase.as_ref() {
                    validate_secret(
                        passphrase,
                        1,
                        CertificateProfileInputError::InvalidEstPassphrase,
                    )?;
                }
                if ca_chain
                    .as_deref()
                    .is_some_and(|chain| normalized_est_ca_chain(chain).is_none())
                {
                    return Err(CertificateProfileInputError::InvalidEstCaChain);
                }
                Ok(())
            }
            Self::Acme(change)
                if change.skip_dns_ownership_verification.is_none()
                    && change.skip_eab_binding.is_none() =>
            {
                Err(CertificateProfileInputError::EmptyChange)
            }
            Self::Acme(_) => Ok(()),
            Self::Scep {
                challenge_type,
                challenge_password,
                include_ca_cert_in_response,
                allow_cert_based_renewal,
                dynamic_challenge_expiry_minutes,
                dynamic_challenge_max_pending,
            } => {
                if challenge_type.is_none()
                    && challenge_password.is_none()
                    && include_ca_cert_in_response.is_none()
                    && allow_cert_based_renewal.is_none()
                    && dynamic_challenge_expiry_minutes.is_none()
                    && dynamic_challenge_max_pending.is_none()
                {
                    return Err(CertificateProfileInputError::EmptyChange);
                }
                if challenge_password
                    .as_ref()
                    .is_some_and(|password| password.expose_secret().len() < 8)
                {
                    return Err(CertificateProfileInputError::InvalidScepPassword);
                }
                if dynamic_challenge_expiry_minutes
                    .is_some_and(|value| !(1..=1_440).contains(&value))
                    || dynamic_challenge_max_pending
                        .is_some_and(|value| !(1..=1_000).contains(&value))
                {
                    return Err(CertificateProfileInputError::InvalidScepLimits);
                }
                if *challenge_type == Some(CertificateProfileScepChallengeType::Dynamic)
                    && challenge_password.is_some()
                {
                    return Err(CertificateProfileInputError::InvalidScepPassword);
                }
                Ok(())
            }
        }
    }
}

/// Description update that distinguishes replacement from clearing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateProfileDescriptionChange {
    Set(String),
    Clear,
}

/// External provider configuration update that distinguishes replacement from clearing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateProfileExternalConfigChange {
    Set(CertificateProfileExternalConfig),
    Clear,
}

/// Profile-default update that distinguishes replacement from clearing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateProfileDefaultsChange {
    Set(Box<CertificateProfileDefaults>),
    Clear,
}

/// Validated profile creation request.
#[derive(Debug)]
pub struct CertificateProfileCreation {
    certificate_policy_id: CertificatePolicyId,
    slug: CertificateProfileSlug,
    description: Option<String>,
    issuer: CertificateProfileIssuer,
    enrollment: CertificateProfileEnrollmentConfiguration,
    external_configs: Option<CertificateProfileExternalConfig>,
    defaults: Option<CertificateProfileDefaults>,
}

impl CertificateProfileCreation {
    /// Validate a complete profile creation before authentication.
    ///
    /// # Errors
    ///
    /// Returns an error when profile fields or issuer/enrollment constraints are invalid.
    pub fn new(
        certificate_policy_id: CertificatePolicyId,
        slug: CertificateProfileSlug,
        description: Option<String>,
        issuer: CertificateProfileIssuer,
        enrollment: CertificateProfileEnrollmentConfiguration,
        external_configs: Option<CertificateProfileExternalConfig>,
        defaults: Option<CertificateProfileDefaults>,
    ) -> Result<Self, CertificateProfileInputError> {
        validate_description(description.as_deref())?;
        enrollment.validate()?;
        if matches!(issuer, CertificateProfileIssuer::SelfSigned)
            && enrollment.enrollment_type() != CertificateProfileEnrollmentType::Api
        {
            return Err(CertificateProfileInputError::InvalidSelfSignedEnrollment);
        }
        let external_configs = external_configs
            .map(|value| CertificateProfileExternalConfig::new(value.template))
            .transpose()?;
        if matches!(issuer, CertificateProfileIssuer::SelfSigned)
            && external_configs
                .as_ref()
                .is_some_and(CertificateProfileExternalConfig::has_azure_template)
        {
            return Err(CertificateProfileInputError::InvalidExternalProvider);
        }
        let defaults = defaults
            .map(CertificateProfileDefaults::validate)
            .transpose()?;
        Ok(Self {
            certificate_policy_id,
            slug,
            description,
            issuer,
            enrollment,
            external_configs,
            defaults,
        })
    }
}

/// Validated non-empty profile update.
#[derive(Debug)]
pub struct CertificateProfileChange {
    slug: Option<CertificateProfileSlug>,
    description: Option<CertificateProfileDescriptionChange>,
    enrollment: Option<CertificateProfileEnrollmentChange>,
    external_configs: Option<CertificateProfileExternalConfigChange>,
    defaults: Option<CertificateProfileDefaultsChange>,
}

impl CertificateProfileChange {
    /// Validate a non-empty, same-family profile update.
    ///
    /// # Errors
    ///
    /// Returns an error when no field changes or any supplied value is invalid.
    pub fn new(
        slug: Option<CertificateProfileSlug>,
        description: Option<CertificateProfileDescriptionChange>,
        enrollment: Option<CertificateProfileEnrollmentChange>,
        external_configs: Option<CertificateProfileExternalConfigChange>,
        defaults: Option<CertificateProfileDefaultsChange>,
    ) -> Result<Self, CertificateProfileInputError> {
        if slug.is_none()
            && description.is_none()
            && enrollment.is_none()
            && external_configs.is_none()
            && defaults.is_none()
        {
            return Err(CertificateProfileInputError::EmptyChange);
        }
        if let Some(CertificateProfileDescriptionChange::Set(value)) = description.as_ref() {
            validate_description(Some(value))?;
        }
        if let Some(enrollment) = enrollment.as_ref() {
            enrollment.validate()?;
        }
        let external_configs = external_configs
            .map(|change| match change {
                CertificateProfileExternalConfigChange::Set(value) => {
                    CertificateProfileExternalConfig::new(value.template)
                        .map(CertificateProfileExternalConfigChange::Set)
                }
                CertificateProfileExternalConfigChange::Clear => {
                    Ok(CertificateProfileExternalConfigChange::Clear)
                }
            })
            .transpose()?;
        let defaults = defaults
            .map(|change| match change {
                CertificateProfileDefaultsChange::Set(value) => (*value)
                    .validate()
                    .map(Box::new)
                    .map(CertificateProfileDefaultsChange::Set),
                CertificateProfileDefaultsChange::Clear => {
                    Ok(CertificateProfileDefaultsChange::Clear)
                }
            })
            .transpose()?;
        Ok(Self {
            slug,
            description,
            enrollment,
            external_configs,
            defaults,
        })
    }
}

/// One profile list request with bounded pagination and filters.
///
/// Validated fields cannot be replaced after construction.
///
/// ```compile_fail
/// use infisical_api::CertificateProfileListRequest;
///
/// fn replace_search(mut request: CertificateProfileListRequest) {
///     request.search = Some(String::new());
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateProfileListRequest {
    project_id: CertificateAuthorityProjectId,
    page: PageRequest,
    search: Option<String>,
    enrollment_type: Option<CertificateProfileEnrollmentType>,
    issuer_type: Option<CertificateProfileIssuerType>,
    ca_id: Option<CertificateAuthorityId>,
    application_id: Option<CertificateProfileApplicationId>,
}

impl CertificateProfileListRequest {
    /// Validate bounded text filters for one list request.
    ///
    /// # Errors
    ///
    /// Returns an error for an unbounded or ambiguous search term.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        project_id: CertificateAuthorityProjectId,
        page: PageRequest,
        search: Option<String>,
        enrollment_type: Option<CertificateProfileEnrollmentType>,
        issuer_type: Option<CertificateProfileIssuerType>,
        ca_id: Option<CertificateAuthorityId>,
        application_id: Option<CertificateProfileApplicationId>,
    ) -> Result<Self, CertificateProfileInputError> {
        validate_search(search.as_deref())?;
        Ok(Self {
            project_id,
            page,
            search,
            enrollment_type,
            issuer_type,
            ca_id,
            application_id,
        })
    }
}

/// Certificate lifecycle state exposed by profile certificate listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CertificateProfileCertificateStatus {
    Active,
    Expired,
    Revoked,
}

/// One bounded profile-certificate list request.
///
/// Validated fields cannot be replaced after construction.
///
/// ```compile_fail
/// use infisical_api::CertificateProfileCertificateListRequest;
///
/// fn replace_search(mut request: CertificateProfileCertificateListRequest) {
///     request.search = Some(String::new());
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateProfileCertificateListRequest {
    project_id: CertificateAuthorityProjectId,
    profile_id: CertificateProfileId,
    page: PageRequest,
    status: Option<CertificateProfileCertificateStatus>,
    search: Option<String>,
}

impl CertificateProfileCertificateListRequest {
    /// Validate one profile-certificate query.
    ///
    /// # Errors
    ///
    /// Returns an error for an unbounded or ambiguous search term.
    pub fn new(
        project_id: CertificateAuthorityProjectId,
        profile_id: CertificateProfileId,
        page: PageRequest,
        status: Option<CertificateProfileCertificateStatus>,
        search: Option<String>,
    ) -> Result<Self, CertificateProfileInputError> {
        validate_search(search.as_deref())?;
        Ok(Self {
            project_id,
            profile_id,
            page,
            status,
            search,
        })
    }
}

fn validate_description(value: Option<&str>) -> Result<(), CertificateProfileInputError> {
    if value.is_some_and(|value| {
        crate::resources::text_length(value) > MAX_PROFILE_DESCRIPTION_BYTES
            || value.trim() != value
            || value.chars().any(char::is_control)
    }) {
        return Err(CertificateProfileInputError::InvalidDescription);
    }
    Ok(())
}

fn validate_profile_text(value: &str) -> Result<(), CertificateProfileInputError> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(CertificateProfileInputError::InvalidText);
    }
    Ok(())
}

fn validate_search(value: Option<&str>) -> Result<(), CertificateProfileInputError> {
    if value.is_some_and(|value| {
        value.is_empty() || value.trim() != value || value.chars().any(char::is_control)
    }) {
        return Err(CertificateProfileInputError::InvalidSearch);
    }
    Ok(())
}

fn validate_secret(
    value: &SecretValue,
    minimum: usize,
    error: CertificateProfileInputError,
) -> Result<(), CertificateProfileInputError> {
    let length = value.expose_secret().len();
    if length < minimum {
        return Err(error);
    }
    Ok(())
}

fn validate_renewal(
    auto_renew: bool,
    renew_before_days: Option<u8>,
) -> Result<(), CertificateProfileInputError> {
    if renew_before_days.is_some_and(|days| !(1..=30).contains(&days))
        || (!auto_renew && renew_before_days.is_some())
    {
        return Err(CertificateProfileInputError::InvalidRenewal);
    }
    Ok(())
}

fn validate_acme(
    skip_dns_ownership_verification: bool,
    skip_eab_binding: bool,
) -> Result<(), CertificateProfileInputError> {
    if skip_dns_ownership_verification && skip_eab_binding {
        return Err(CertificateProfileInputError::InvalidAcmeConfiguration);
    }
    Ok(())
}

fn validate_scep(
    challenge_type: CertificateProfileScepChallengeType,
    challenge_password: Option<&SecretValue>,
    expiry: u16,
    maximum_pending: u16,
) -> Result<(), CertificateProfileInputError> {
    if !(1..=1_440).contains(&expiry) || !(1..=1_000).contains(&maximum_pending) {
        return Err(CertificateProfileInputError::InvalidScepLimits);
    }
    match challenge_type {
        CertificateProfileScepChallengeType::Static => {
            let Some(password) = challenge_password else {
                return Err(CertificateProfileInputError::InvalidScepPassword);
            };
            validate_secret(
                password,
                8,
                CertificateProfileInputError::InvalidScepPassword,
            )
        }
        CertificateProfileScepChallengeType::Dynamic if challenge_password.is_some() => {
            Err(CertificateProfileInputError::InvalidScepPassword)
        }
        CertificateProfileScepChallengeType::Dynamic => Ok(()),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListProfilesQuery {
    project_id: String,
    offset: u32,
    limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    search: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrollment_type: Option<CertificateProfileEnrollmentType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_type: Option<CertificateProfileIssuerType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    application_id: Option<String>,
}

#[derive(Serialize)]
struct ExactProfileQuery {
    #[serde(skip_serializing)]
    profile_id: CertificateProfileId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileBySlugQuery {
    #[serde(skip_serializing)]
    slug: CertificateProfileSlug,
    project_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileCertificatesQuery {
    #[serde(skip_serializing)]
    profile_id: CertificateProfileId,
    offset: u32,
    limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<CertificateProfileCertificateStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    search: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateProfileRequest {
    project_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_id: Option<String>,
    certificate_policy_id: String,
    slug: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    enrollment_type: CertificateProfileEnrollmentType,
    issuer_type: CertificateProfileIssuerType,
    #[serde(skip_serializing_if = "Option::is_none")]
    est_config: Option<EstCreateRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    api_config: Option<ApiConfigRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acme_config: Option<AcmeConfigRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scep_config: Option<ScepCreateRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_configs: Option<CertificateProfileExternalConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    defaults: Option<CertificateProfileDefaults>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EstCreateRequest {
    disable_bootstrap_ca_validation: bool,
    #[serde(serialize_with = "serialize_secret")]
    passphrase: SecretValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_chain: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApiConfigRequest {
    auto_renew: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    renew_before_days: Option<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AcmeConfigRequest {
    skip_dns_ownership_verification: bool,
    skip_eab_binding: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScepCreateRequest {
    challenge_type: CertificateProfileScepChallengeType,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_secret"
    )]
    challenge_password: Option<SecretValue>,
    include_ca_cert_in_response: bool,
    allow_cert_based_renewal: bool,
    dynamic_challenge_expiry_minutes: u16,
    dynamic_challenge_max_pending: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateProfileRequest {
    #[serde(skip_serializing)]
    profile_id: CertificateProfileId,
    #[serde(skip_serializing_if = "Option::is_none")]
    slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<NullableUpdate<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    est_config: Option<EstUpdateRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    api_config: Option<ApiConfigRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acme_config: Option<AcmeUpdateRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scep_config: Option<ScepUpdateRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_configs: Option<NullableUpdate<CertificateProfileExternalConfig>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    defaults: Option<NullableUpdate<CertificateProfileDefaults>>,
}

enum NullableUpdate<T> {
    Value(T),
    Null,
}

impl<T> Serialize for NullableUpdate<T>
where
    T: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Value(value) => value.serialize(serializer),
            Self::Null => serializer.serialize_none(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EstUpdateRequest {
    disable_bootstrap_ca_validation: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_secret"
    )]
    passphrase: Option<SecretValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_chain: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AcmeUpdateRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    skip_dns_ownership_verification: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skip_eab_binding: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScepUpdateRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    challenge_type: Option<CertificateProfileScepChallengeType>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_secret"
    )]
    challenge_password: Option<SecretValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    include_ca_cert_in_response: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_cert_based_renewal: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dynamic_challenge_expiry_minutes: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dynamic_challenge_max_pending: Option<u16>,
}

#[derive(Serialize)]
struct DeleteProfileRequest {
    #[serde(skip_serializing)]
    profile_id: CertificateProfileId,
}

fn serialize_secret<S>(value: &SecretValue, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(value.expose_secret())
}

#[allow(clippy::ref_option)]
fn serialize_optional_secret<S>(
    value: &Option<SecretValue>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match value {
        Some(value) => serializer.serialize_some(value.expose_secret()),
        None => serializer.serialize_none(),
    }
}

macro_rules! profile_read {
    ($operation:ident, $query:ty, $output:ty, $segments:expr) => {
        struct $operation;
        impl sealed::Sealed for $operation {}
        impl ObservableReadOperation for $operation {
            type Query = $query;
            type Output = $output;

            fn endpoint(query: &Self::Query) -> Endpoint {
                Endpoint::from_segments(ApiVersion::V1, ($segments)(query))
            }
        }
    };
}

profile_read!(
    ListProfiles,
    ListProfilesQuery,
    Value,
    |_query: &ListProfilesQuery| ["cert-manager".to_owned(), "certificate-profiles".to_owned()]
);
profile_read!(
    GetProfile,
    ExactProfileQuery,
    Value,
    |query: &ExactProfileQuery| [
        "cert-manager".to_owned(),
        "certificate-profiles".to_owned(),
        query.profile_id.as_str().to_owned()
    ]
);
profile_read!(
    GetProfileBySlug,
    ProfileBySlugQuery,
    Value,
    |query: &ProfileBySlugQuery| [
        "cert-manager".to_owned(),
        "certificate-profiles".to_owned(),
        "slug".to_owned(),
        query.slug.as_str().to_owned()
    ]
);
profile_read!(
    ListProfileCertificates,
    ProfileCertificatesQuery,
    Value,
    |query: &ProfileCertificatesQuery| [
        "cert-manager".to_owned(),
        "certificate-profiles".to_owned(),
        query.profile_id.as_str().to_owned(),
        "certificates".to_owned()
    ]
);
profile_read!(
    GetLatestBundle,
    ExactProfileQuery,
    Value,
    |query: &ExactProfileQuery| [
        "cert-manager".to_owned(),
        "certificate-profiles".to_owned(),
        query.profile_id.as_str().to_owned(),
        "certificates".to_owned(),
        "latest-active-bundle".to_owned()
    ]
);
profile_read!(
    RevealEabSecret,
    ExactProfileQuery,
    Value,
    |query: &ExactProfileQuery| [
        "cert-manager".to_owned(),
        "certificate-profiles".to_owned(),
        query.profile_id.as_str().to_owned(),
        "acme".to_owned(),
        "eab-secret".to_owned(),
        "reveal".to_owned()
    ]
);
macro_rules! profile_mutation {
    ($operation:ident, $input:ty, $method:expr, $segments:expr) => {
        struct $operation;
        impl sealed::Sealed for $operation {}
        impl MutationOperation for $operation {
            type Input = $input;
            type Output = Value;

            fn method() -> Method {
                $method
            }

            fn endpoint(input: &Self::Input) -> Endpoint {
                Endpoint::from_segments(ApiVersion::V1, ($segments)(input))
            }
        }
    };
}

profile_mutation!(
    CreateProfile,
    CreateProfileRequest,
    Method::POST,
    |_input: &CreateProfileRequest| ["cert-manager".to_owned(), "certificate-profiles".to_owned()]
);
profile_mutation!(
    UpdateProfile,
    UpdateProfileRequest,
    Method::PATCH,
    |input: &UpdateProfileRequest| [
        "cert-manager".to_owned(),
        "certificate-profiles".to_owned(),
        input.profile_id.as_str().to_owned()
    ]
);
profile_mutation!(
    DeleteProfile,
    DeleteProfileRequest,
    Method::DELETE,
    |input: &DeleteProfileRequest| [
        "cert-manager".to_owned(),
        "certificate-profiles".to_owned(),
        input.profile_id.as_str().to_owned()
    ]
);

fn normalized_est_ca_chain(value: &str) -> Option<String> {
    let normalized = normalize_pem(value)?;
    (is_valid_ca_signing_certificate_bundle(&normalized)).then_some(normalized)
}

fn private_key_der(value: &str) -> Option<Zeroizing<Vec<u8>>> {
    if value.is_empty() || value.trim() != value {
        return None;
    }
    let (label, der) = pem_rfc7468::decode_vec(value.as_bytes()).ok()?;
    let der = Zeroizing::new(der);
    (label == "PRIVATE KEY").then_some(der)
}

fn is_slh_dsa_oid(value: &str) -> bool {
    value
        .strip_prefix("2.16.840.1.101.3.4.3.")
        .and_then(|suffix| suffix.parse::<u8>().ok())
        .is_some_and(|suffix| (20..=31).contains(&suffix))
}

pub(crate) fn private_key_matches_certificate(
    certificate: &X509Certificate<'_>,
    value: &str,
) -> bool {
    let Some(der) = private_key_der(value) else {
        return false;
    };
    let Ok(private_key) = pkcs8::PrivateKeyInfo::from_der(&der) else {
        return false;
    };
    let public_key = certificate.public_key();
    let key_oid = private_key.algorithm.oid.to_string();
    if key_oid != public_key.algorithm.algorithm.to_id_string() {
        return false;
    }
    if is_slh_dsa_oid(&key_oid)
        && (private_key.algorithm.parameters.is_some() || public_key.algorithm.parameters.is_some())
    {
        return false;
    }
    private_key_der_matches_public_key(&key_oid, public_key.subject_public_key.data.as_ref(), &der)
}

fn private_key_der_matches_public_key(key_oid: &str, expected: &[u8], der: &[u8]) -> bool {
    match key_oid {
        "1.2.840.113549.1.1.1" => {
            RsaKeyPair::from_pkcs8(der).is_ok_and(|key| key.public_key().as_ref() == expected)
        }
        "1.2.840.10045.2.1" => [
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &ECDSA_P384_SHA384_ASN1_SIGNING,
            &ECDSA_P521_SHA512_ASN1_SIGNING,
        ]
        .into_iter()
        .any(|algorithm| {
            EcdsaKeyPair::from_pkcs8(algorithm, der)
                .is_ok_and(|key| key.public_key().as_ref() == expected)
        }),
        "1.3.101.112" => {
            Ed25519KeyPair::from_pkcs8(der).is_ok_and(|key| key.public_key().as_ref() == expected)
        }
        "2.16.840.1.101.3.4.3.17" => PqdsaKeyPair::from_pkcs8(&ML_DSA_44_SIGNING, der)
            .is_ok_and(|key| key.public_key().as_ref() == expected),
        "2.16.840.1.101.3.4.3.18" => PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der)
            .is_ok_and(|key| key.public_key().as_ref() == expected),
        "2.16.840.1.101.3.4.3.19" => PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, der)
            .is_ok_and(|key| key.public_key().as_ref() == expected),
        oid @ ("2.16.840.1.101.3.4.3.20"
        | "2.16.840.1.101.3.4.3.21"
        | "2.16.840.1.101.3.4.3.22"
        | "2.16.840.1.101.3.4.3.23"
        | "2.16.840.1.101.3.4.3.24"
        | "2.16.840.1.101.3.4.3.25"
        | "2.16.840.1.101.3.4.3.26"
        | "2.16.840.1.101.3.4.3.27"
        | "2.16.840.1.101.3.4.3.28"
        | "2.16.840.1.101.3.4.3.29"
        | "2.16.840.1.101.3.4.3.30"
        | "2.16.840.1.101.3.4.3.31") => slh_private_key_der_matches_public_key(oid, expected, der),
        _ => false,
    }
}

fn slh_private_key_der_matches_public_key(key_oid: &str, expected: &[u8], der: &[u8]) -> bool {
    let Ok(private_key) = pkcs8::PrivateKeyInfo::from_der(der) else {
        return false;
    };
    if private_key.algorithm.oid.to_string() != key_oid
        || private_key.algorithm.parameters.is_some()
    {
        return false;
    }
    match_slh_private_key_parameter_set!(key_oid, expected, private_key.private_key, {
        "2.16.840.1.101.3.4.3.20" => slh_dsa_sha2_128s,
        "2.16.840.1.101.3.4.3.21" => slh_dsa_sha2_128f,
        "2.16.840.1.101.3.4.3.22" => slh_dsa_sha2_192s,
        "2.16.840.1.101.3.4.3.23" => slh_dsa_sha2_192f,
        "2.16.840.1.101.3.4.3.24" => slh_dsa_sha2_256s,
        "2.16.840.1.101.3.4.3.25" => slh_dsa_sha2_256f,
        "2.16.840.1.101.3.4.3.26" => slh_dsa_shake_128s,
        "2.16.840.1.101.3.4.3.27" => slh_dsa_shake_128f,
        "2.16.840.1.101.3.4.3.28" => slh_dsa_shake_192s,
        "2.16.840.1.101.3.4.3.29" => slh_dsa_shake_192f,
        "2.16.840.1.101.3.4.3.30" => slh_dsa_shake_256s,
        "2.16.840.1.101.3.4.3.31" => slh_dsa_shake_256f,
    })
}

pub(crate) fn certificate_signature_is_valid(
    certificate: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> bool {
    if certificate
        .verify_signature(Some(issuer.public_key()))
        .is_ok()
    {
        return true;
    }
    if certificate.signature_value.unused_bits != 0 {
        return false;
    }
    let signature_oid = certificate.signature_algorithm.algorithm.to_id_string();
    let issuer_key_oid = issuer.public_key().algorithm.algorithm.to_id_string();
    let curve_oid = issuer
        .public_key()
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok())
        .map(|oid| oid.to_id_string());
    verify_certificate_signature_with_algorithm_fallback(
        &signature_oid,
        &issuer_key_oid,
        curve_oid.as_deref(),
        issuer.public_key().subject_public_key.data.as_ref(),
        certificate.tbs_certificate.as_ref(),
        certificate.signature_value.data.as_ref(),
    )
}

pub(crate) fn certificate_chain_is_linked_to_leaf(leaf: &X509Certificate<'_>, value: &str) -> bool {
    certificate_chain_matches_leaf(leaf, value, None)
}

fn certificate_chain_matches_leaf(
    leaf: &X509Certificate<'_>,
    value: &str,
    validation_time: Option<ASN1Time>,
) -> bool {
    if validation_time.is_some_and(|time| !leaf.validity().is_valid_at(time)) {
        return false;
    }
    if value.is_empty() {
        return leaf.issuer() == leaf.subject() && certificate_signature_is_valid(leaf, leaf);
    }
    if value.trim() != value {
        return false;
    }
    let Some(chain_der) = certificate_bundle_der(value) else {
        return false;
    };
    let Some(chain) = chain_der
        .iter()
        .map(|der| {
            X509Certificate::from_der(der)
                .ok()
                .and_then(|(remainder, certificate)| remainder.is_empty().then_some(certificate))
        })
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let mut child = leaf;
    for issuer in &chain {
        if validation_time.is_some_and(|time| !issuer.validity().is_valid_at(time))
            || !issuer.is_ca()
            || !issuer
                .key_usage()
                .is_ok_and(|usage| usage.is_none_or(|usage| usage.value.key_cert_sign()))
            || child.issuer() != issuer.subject()
            || !certificate_signature_is_valid(child, issuer)
        {
            return false;
        }
        child = issuer;
    }
    child.issuer() != child.subject() || certificate_signature_is_valid(child, child)
}

fn create_request(
    project_id: &CertificateAuthorityProjectId,
    creation: CertificateProfileCreation,
) -> CreateProfileRequest {
    let (issuer_type, ca_id) = match creation.issuer {
        CertificateProfileIssuer::CertificateAuthority(ca_id) => (
            CertificateProfileIssuerType::CertificateAuthority,
            Some(ca_id.as_str().to_owned()),
        ),
        CertificateProfileIssuer::SelfSigned => (CertificateProfileIssuerType::SelfSigned, None),
    };
    let enrollment_type = creation.enrollment.enrollment_type();
    let (est_config, api_config, acme_config, scep_config) = match creation.enrollment {
        CertificateProfileEnrollmentConfiguration::Api {
            auto_renew,
            renew_before_days,
        } => (
            None,
            Some(ApiConfigRequest {
                auto_renew,
                renew_before_days,
            }),
            None,
            None,
        ),
        CertificateProfileEnrollmentConfiguration::Est {
            disable_bootstrap_ca_validation,
            passphrase,
            ca_chain,
        } => (
            Some(EstCreateRequest {
                disable_bootstrap_ca_validation,
                passphrase,
                ca_chain: ca_chain.map(|chain| {
                    normalized_est_ca_chain(&chain)
                        .expect("validated EST CA chain must remain canonicalizable")
                }),
            }),
            None,
            None,
            None,
        ),
        CertificateProfileEnrollmentConfiguration::Acme {
            skip_dns_ownership_verification,
            skip_eab_binding,
        } => (
            None,
            None,
            Some(AcmeConfigRequest {
                skip_dns_ownership_verification,
                skip_eab_binding,
            }),
            None,
        ),
        CertificateProfileEnrollmentConfiguration::Scep {
            challenge_type,
            challenge_password,
            include_ca_cert_in_response,
            allow_cert_based_renewal,
            dynamic_challenge_expiry_minutes,
            dynamic_challenge_max_pending,
        } => (
            None,
            None,
            None,
            Some(ScepCreateRequest {
                challenge_type,
                challenge_password,
                include_ca_cert_in_response,
                allow_cert_based_renewal,
                dynamic_challenge_expiry_minutes,
                dynamic_challenge_max_pending,
            }),
        ),
    };
    CreateProfileRequest {
        project_id: project_id.as_str().to_owned(),
        ca_id,
        certificate_policy_id: creation.certificate_policy_id.as_str().to_owned(),
        slug: creation.slug.as_str().to_owned(),
        description: creation.description,
        enrollment_type,
        issuer_type,
        est_config,
        api_config,
        acme_config,
        scep_config,
        external_configs: creation.external_configs,
        defaults: creation.defaults,
    }
}

fn update_request(
    profile_id: &CertificateProfileId,
    change: CertificateProfileChange,
) -> UpdateProfileRequest {
    let (est_config, api_config, acme_config, scep_config) = match change.enrollment {
        Some(CertificateProfileEnrollmentChange::Api {
            auto_renew,
            renew_before_days,
        }) => (
            None,
            Some(ApiConfigRequest {
                auto_renew,
                renew_before_days,
            }),
            None,
            None,
        ),
        Some(CertificateProfileEnrollmentChange::Est {
            disable_bootstrap_ca_validation,
            passphrase,
            ca_chain,
        }) => (
            Some(EstUpdateRequest {
                disable_bootstrap_ca_validation,
                passphrase,
                ca_chain: ca_chain.map(|chain| {
                    normalized_est_ca_chain(&chain)
                        .expect("validated EST CA chain must remain canonicalizable")
                }),
            }),
            None,
            None,
            None,
        ),
        Some(CertificateProfileEnrollmentChange::Acme(value)) => (
            None,
            None,
            Some(AcmeUpdateRequest {
                skip_dns_ownership_verification: value.skip_dns_ownership_verification,
                skip_eab_binding: value.skip_eab_binding,
            }),
            None,
        ),
        Some(CertificateProfileEnrollmentChange::Scep {
            challenge_type,
            challenge_password,
            include_ca_cert_in_response,
            allow_cert_based_renewal,
            dynamic_challenge_expiry_minutes,
            dynamic_challenge_max_pending,
        }) => (
            None,
            None,
            None,
            Some(ScepUpdateRequest {
                challenge_type,
                challenge_password,
                include_ca_cert_in_response,
                allow_cert_based_renewal,
                dynamic_challenge_expiry_minutes,
                dynamic_challenge_max_pending,
            }),
        ),
        None => (None, None, None, None),
    };
    let description = change.description.map(|value| match value {
        CertificateProfileDescriptionChange::Set(value) => NullableUpdate::Value(value),
        CertificateProfileDescriptionChange::Clear => NullableUpdate::Null,
    });
    let external_configs = change.external_configs.map(|value| match value {
        CertificateProfileExternalConfigChange::Set(value) => NullableUpdate::Value(value),
        CertificateProfileExternalConfigChange::Clear => NullableUpdate::Null,
    });
    let defaults = change.defaults.map(|value| match value {
        CertificateProfileDefaultsChange::Set(value) => NullableUpdate::Value(*value),
        CertificateProfileDefaultsChange::Clear => NullableUpdate::Null,
    });
    UpdateProfileRequest {
        profile_id: profile_id.clone(),
        slug: change.slug.map(|value| value.as_str().to_owned()),
        description,
        est_config,
        api_config,
        acme_config,
        scep_config,
        external_configs,
        defaults,
    }
}

impl InfisicalClient {
    /// List one page of profiles in a Certificate Manager project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_certificate_profiles(
        &self,
        mut request: CertificateProfileListRequest,
    ) -> Result<Page<Value>, ResourceError> {
        request.page = request.page.clamped_to(100);
        let reply = self
            .execute_observable_read::<ListProfiles>(&ListProfilesQuery {
                project_id: request.project_id.as_str().to_owned(),
                offset: request.page.offset(),
                limit: request.page.limit(),
                search: request.search.clone(),
                enrollment_type: request.enrollment_type,
                issuer_type: request.issuer_type,
                ca_id: request
                    .ca_id
                    .as_ref()
                    .map(|value| value.as_str().to_owned()),
                application_id: request
                    .application_id
                    .as_ref()
                    .map(|value| value.as_str().to_owned()),
            })
            .await?;
        let mut page = upstream_page(
            "certificateProfiles.list",
            reply,
            "certificateProfiles",
            request.page,
        )?;
        // Only this list carries the stored hash of the EST passphrase.
        for profile in &mut page.items {
            *profile = withhold_credential(profile.take(), "/estConfig", "passphrase");
        }
        Ok(page)
    }

    /// Get one profile by ID and check its project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_certificate_profile(
        &self,
        project_id: &CertificateAuthorityProjectId,
        profile_id: &CertificateProfileId,
    ) -> Result<Value, ResourceError> {
        let reply = self
            .execute_observable_read::<GetProfile>(&ExactProfileQuery {
                profile_id: profile_id.clone(),
            })
            .await?;
        require(
            "certificateProfiles.get",
            &reply,
            "/certificateProfile/projectId",
            project_id.as_str(),
        )?;
        Ok(reply)
    }

    /// Get one profile by project-local slug.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_certificate_profile_by_slug(
        &self,
        project_id: &CertificateAuthorityProjectId,
        slug: &CertificateProfileSlug,
    ) -> Result<Value, ResourceError> {
        Ok(self
            .execute_observable_read::<GetProfileBySlug>(&ProfileBySlugQuery {
                slug: slug.clone(),
                project_id: project_id.as_str().to_owned(),
            })
            .await?)
    }

    /// Create one profile.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn create_certificate_profile(
        &self,
        project_id: &CertificateAuthorityProjectId,
        creation: CertificateProfileCreation,
    ) -> Result<Value, ResourceError> {
        Ok(self
            .execute_mutation::<CreateProfile>(&create_request(project_id, creation))
            .await?)
    }

    /// Change one profile after checking its project and enrollment type.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn update_certificate_profile(
        &self,
        project_id: &CertificateAuthorityProjectId,
        profile_id: &CertificateProfileId,
        change: CertificateProfileChange,
    ) -> Result<Value, ResourceError> {
        let reply = self.get_certificate_profile(project_id, profile_id).await?;
        if let Some(enrollment) = &change.enrollment {
            // Infisical ignores settings of another enrollment type without an error.
            require(
                "certificateProfiles.update",
                &reply,
                "/certificateProfile/enrollmentType",
                serde_json::json!(enrollment.enrollment_type())
                    .as_str()
                    .unwrap_or_default(),
            )?;
        }
        if let Some(CertificateProfileEnrollmentChange::Scep {
            challenge_type: None,
            challenge_password: Some(_),
            ..
        }) = &change.enrollment
        {
            // Infisical stores the password but never uses it with dynamic challenges.
            require(
                "certificateProfiles.update",
                &reply,
                "/certificateProfile/scepConfig/challengeType",
                "static",
            )?;
        }
        Ok(self
            .execute_mutation::<UpdateProfile>(&update_request(profile_id, change))
            .await?)
    }

    /// Permanently delete one profile after checking its project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn delete_certificate_profile(
        &self,
        project_id: &CertificateAuthorityProjectId,
        profile_id: &CertificateProfileId,
    ) -> Result<Value, ResourceError> {
        self.get_certificate_profile(project_id, profile_id).await?;
        Ok(self
            .execute_mutation::<DeleteProfile>(&DeleteProfileRequest {
                profile_id: profile_id.clone(),
            })
            .await?)
    }

    /// List one page of certificates issued through a profile.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_certificate_profile_certificates(
        &self,
        mut request: CertificateProfileCertificateListRequest,
    ) -> Result<Page<Value>, ResourceError> {
        request.page = request.page.clamped_to(100);
        self.get_certificate_profile(&request.project_id, &request.profile_id)
            .await?;
        let reply = self
            .execute_observable_read::<ListProfileCertificates>(&ProfileCertificatesQuery {
                profile_id: request.profile_id.clone(),
                offset: request.page.offset(),
                limit: request.page.limit(),
                status: request.status,
                search: request.search,
            })
            .await?;
        upstream_page(
            "certificateProfiles.certificates.list",
            reply,
            "certificates",
            request.page,
        )
    }

    /// Reveal the latest active certificate bundle of one profile.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn reveal_certificate_profile_latest_bundle(
        &self,
        project_id: &CertificateAuthorityProjectId,
        profile_id: &CertificateProfileId,
    ) -> Result<Value, ResourceError> {
        self.get_certificate_profile(project_id, profile_id).await?;
        Ok(self
            .execute_observable_read::<GetLatestBundle>(&ExactProfileQuery {
                profile_id: profile_id.clone(),
            })
            .await?)
    }

    /// Reveal the ACME EAB secret of one ACME profile.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn reveal_certificate_profile_eab_secret(
        &self,
        project_id: &CertificateAuthorityProjectId,
        profile_id: &CertificateProfileId,
    ) -> Result<Value, ResourceError> {
        self.get_certificate_profile(project_id, profile_id).await?;
        Ok(self
            .execute_observable_read::<RevealEabSecret>(&ExactProfileQuery {
                profile_id: profile_id.clone(),
            })
            .await?)
    }
}

#[cfg(test)]
mod tests {

    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path, query_param},
    };

    use super::{
        CertificatePolicyId, CertificateProfileAcmeChange,
        CertificateProfileCertificateListRequest, CertificateProfileChange,
        CertificateProfileCreation, CertificateProfileDefaults, CertificateProfileDefaultsChange,
        CertificateProfileDescriptionChange, CertificateProfileEnrollmentChange,
        CertificateProfileEnrollmentConfiguration, CertificateProfileExternalConfig,
        CertificateProfileId, CertificateProfileInputError, CertificateProfileIssuer,
        CertificateProfileListRequest, CertificateProfileScepChallengeType, CertificateProfileSlug,
        MAX_PROFILE_DESCRIPTION_BYTES, create_request, normalized_est_ca_chain, update_request,
        validate_acme, validate_description, validate_profile_text, validate_renewal,
        validate_scep, validate_search, validate_secret,
    };
    use crate::{
        CertificateAuthorityId, CertificateAuthorityProjectId, InfisicalClient, PageRequest,
        test_support::{CA_CERT, mount_login, settings},
    };

    const PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const CA_ID: &str = "22222222-2222-4222-8222-222222222222";
    const PROFILE_ID: &str = "33333333-3333-4333-8333-333333333333";
    const POLICY_ID: &str = "44444444-4444-4444-8444-444444444444";
    const CONFIG_ID: &str = "55555555-5555-4555-8555-555555555555";
    const CERTIFICATE_ID: &str = "66666666-6666-4666-8666-666666666666";

    fn profile_certificate_fixture() -> &'static str {
        include_str!("../test-fixtures/profile-cert.txt")
            .strip_suffix('\n')
            .expect("profile certificate fixture must have one final line feed")
    }

    fn profile_issuer_certificate_fixture() -> &'static str {
        include_str!("../test-fixtures/profile-issuer-cert.txt")
            .strip_suffix('\n')
            .expect("profile issuer fixture must have one final line feed")
    }

    fn profile_private_key_fixture() -> &'static str {
        include_str!("../test-fixtures/profile-private-key.txt")
            .strip_suffix('\n')
            .expect("profile private-key fixture must have one final line feed")
    }

    fn ca_without_key_cert_sign_fixture() -> &'static str {
        include_str!("../test-fixtures/ca-without-keycertsign.txt")
            .strip_suffix('\n')
            .expect("CA fixture must have one final line feed")
    }

    fn profile_value(
        slug: &str,
        enrollment_type: &str,
        description: Option<&str>,
        include_config: bool,
    ) -> Value {
        let mut profile = json!({
            "id": PROFILE_ID,
            "projectId": PROJECT_ID,
            "caId": CA_ID,
            "certificatePolicyId": POLICY_ID,
            "slug": slug,
            "description": description,
            "enrollmentType": enrollment_type,
            "estConfigId": null,
            "apiConfigId": null,
            "acmeConfigId": null,
            "scepConfigId": null,
            "createdAt": "2026-07-21T12:00:00.000Z",
            "updatedAt": "2026-07-21T12:00:01.000Z",
            "issuerType": "ca",
            "externalConfigs": null,
            "defaults": null
        });
        let id_field = match enrollment_type {
            "api" => "apiConfigId",
            "est" => "estConfigId",
            "acme" => "acmeConfigId",
            "scep" => "scepConfigId",
            _ => unreachable!(),
        };
        profile[id_field] = json!(CONFIG_ID);
        if include_config {
            match enrollment_type {
                "api" => {
                    profile["apiConfig"] = json!({
                        "id": CONFIG_ID,
                        "autoRenew": true,
                        "renewBeforeDays": 10
                    });
                }
                "est" => {
                    profile["estConfig"] = json!({
                        "id": CONFIG_ID,
                        "disableBootstrapCaValidation": false,
                        "passphrase": "profile-passphrase-canary"
                    });
                }
                "acme" => {
                    profile["acmeConfig"] = json!({
                        "id": CONFIG_ID,
                        "directoryUrl": "https://server.example.test/api/v1/cert-manager/certificate-profiles/acme/directory",
                        "skipDnsOwnershipVerification": false,
                        "skipEabBinding": false
                    });
                }
                _ => unreachable!(),
            }
        }
        profile
    }

    #[test]
    fn inputs_enforce_issuer_enrollment_and_non_empty_change_invariants() {
        assert_eq!(
            CertificateProfileSlug::new("Bad_Slug").unwrap_err(),
            CertificateProfileInputError::InvalidSlug
        );
        let policy_id = CertificatePolicyId::new(POLICY_ID).unwrap();
        let slug = CertificateProfileSlug::new("self-signed-est").unwrap();
        let invalid = CertificateProfileCreation::new(
            policy_id,
            slug,
            None,
            CertificateProfileIssuer::SelfSigned,
            CertificateProfileEnrollmentConfiguration::Est {
                disable_bootstrap_ca_validation: false,
                passphrase: crate::SecretValue::new("passphrase"),
                ca_chain: None,
            },
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(
            invalid,
            CertificateProfileInputError::InvalidSelfSignedEnrollment
        );
        assert_eq!(
            CertificateProfileCreation::new(
                CertificatePolicyId::new(POLICY_ID).unwrap(),
                CertificateProfileSlug::new("self-signed-api").unwrap(),
                None,
                CertificateProfileIssuer::SelfSigned,
                CertificateProfileEnrollmentConfiguration::Api {
                    auto_renew: false,
                    renew_before_days: None,
                },
                Some(CertificateProfileExternalConfig::new(Some("template".to_owned())).unwrap(),),
                None,
            )
            .unwrap_err(),
            CertificateProfileInputError::InvalidExternalProvider
        );
        assert_eq!(
            CertificateProfileCreation::new(
                CertificatePolicyId::new(POLICY_ID).unwrap(),
                CertificateProfileSlug::new("acme").unwrap(),
                None,
                CertificateProfileIssuer::CertificateAuthority(
                    CertificateAuthorityId::new(CA_ID).unwrap(),
                ),
                CertificateProfileEnrollmentConfiguration::Acme {
                    skip_dns_ownership_verification: true,
                    skip_eab_binding: true,
                },
                None,
                None,
            )
            .unwrap_err(),
            CertificateProfileInputError::InvalidAcmeConfiguration
        );
        assert_eq!(
            CertificateProfileChange::new(None, None, None, None, None).unwrap_err(),
            CertificateProfileInputError::EmptyChange
        );
        assert_eq!(
            CertificateProfileChange::new(
                None,
                None,
                Some(CertificateProfileEnrollmentChange::Acme(
                    CertificateProfileAcmeChange {
                        skip_dns_ownership_verification: None,
                        skip_eab_binding: None,
                    },
                )),
                None,
                None,
            )
            .unwrap_err(),
            CertificateProfileInputError::EmptyChange
        );
    }

    #[test]
    // The pinned limits and every independent text predicate are externally observable input contracts.
    fn profile_input_boundaries_reject_each_invalid_dimension() {
        assert_eq!(validate_description(None), Ok(()));
        assert_eq!(validate_description(Some("")), Ok(()));
        assert_eq!(
            validate_description(Some(&"a".repeat(MAX_PROFILE_DESCRIPTION_BYTES))),
            Ok(())
        );
        for description in [
            format!("{}a", "a".repeat(MAX_PROFILE_DESCRIPTION_BYTES)),
            " leading".to_owned(),
            "trailing ".to_owned(),
            "control\ncharacter".to_owned(),
        ] {
            assert_eq!(
                validate_description(Some(&description)),
                Err(CertificateProfileInputError::InvalidDescription)
            );
        }

        assert_eq!(validate_profile_text("a"), Ok(()));
        for text in [
            String::new(),
            " leading".to_owned(),
            "trailing ".to_owned(),
            "control\ncharacter".to_owned(),
        ] {
            assert_eq!(
                validate_profile_text(&text),
                Err(CertificateProfileInputError::InvalidText)
            );
        }

        assert_eq!(validate_search(None), Ok(()));
        assert_eq!(validate_search(Some("a")), Ok(()));
        for search in ["", " leading", "trailing ", "control\ncharacter"] {
            assert_eq!(
                validate_search(Some(search)),
                Err(CertificateProfileInputError::InvalidSearch)
            );
        }
    }

    #[test]
    // Enrollment validation treats each flag, limit, and secret bound as an independent invariant.
    #[allow(clippy::too_many_lines)]
    fn enrollment_boundaries_reject_each_invalid_dimension() {
        let secret = |value: &str| crate::SecretValue::new(value.to_owned());
        assert_eq!(
            validate_secret(
                &secret("a"),
                1,
                CertificateProfileInputError::InvalidEstPassphrase,
            ),
            Ok(())
        );
        assert_eq!(
            validate_secret(
                &secret(""),
                1,
                CertificateProfileInputError::InvalidEstPassphrase,
            ),
            Err(CertificateProfileInputError::InvalidEstPassphrase)
        );

        for (auto_renew, days) in [
            (false, None),
            (true, None),
            (true, Some(1)),
            (true, Some(30)),
        ] {
            assert_eq!(validate_renewal(auto_renew, days), Ok(()));
        }
        for (auto_renew, days) in [(false, Some(1)), (true, Some(0)), (true, Some(31))] {
            assert_eq!(
                validate_renewal(auto_renew, days),
                Err(CertificateProfileInputError::InvalidRenewal)
            );
        }

        for (skip_dns, skip_eab) in [(false, false), (true, false), (false, true)] {
            assert_eq!(validate_acme(skip_dns, skip_eab), Ok(()));
        }
        assert_eq!(
            validate_acme(true, true),
            Err(CertificateProfileInputError::InvalidAcmeConfiguration)
        );

        let static_password = secret("12345678");
        assert_eq!(
            validate_scep(
                CertificateProfileScepChallengeType::Static,
                Some(&static_password),
                1,
                1,
            ),
            Ok(())
        );
        for (expiry, maximum_pending) in [(0, 1), (1_441, 1), (1, 0), (1, 1_001)] {
            assert_eq!(
                validate_scep(
                    CertificateProfileScepChallengeType::Static,
                    Some(&static_password),
                    expiry,
                    maximum_pending,
                ),
                Err(CertificateProfileInputError::InvalidScepLimits)
            );
        }
        for password in [None, Some(secret("1234567"))] {
            assert_eq!(
                validate_scep(
                    CertificateProfileScepChallengeType::Static,
                    password.as_ref(),
                    60,
                    100,
                ),
                Err(CertificateProfileInputError::InvalidScepPassword)
            );
        }
        assert_eq!(
            validate_scep(CertificateProfileScepChallengeType::Dynamic, None, 60, 100,),
            Ok(())
        );
        assert_eq!(
            validate_scep(
                CertificateProfileScepChallengeType::Dynamic,
                Some(&static_password),
                60,
                100,
            ),
            Err(CertificateProfileInputError::InvalidScepPassword)
        );
    }

    #[test]
    fn est_input_pem_accepts_and_canonicalizes_one_terminal_line_ending() {
        assert!(normalized_est_ca_chain("not-a-certificate").is_none());
        let project_id = CertificateAuthorityProjectId::new(PROJECT_ID).unwrap();
        let profile_id = CertificateProfileId::new(PROFILE_ID).unwrap();
        for terminal in ["\n", "\r\n"] {
            let creation = CertificateProfileCreation::new(
                CertificatePolicyId::new(POLICY_ID).unwrap(),
                CertificateProfileSlug::new("est-profile").unwrap(),
                None,
                CertificateProfileIssuer::CertificateAuthority(
                    CertificateAuthorityId::new(CA_ID).unwrap(),
                ),
                CertificateProfileEnrollmentConfiguration::Est {
                    disable_bootstrap_ca_validation: false,
                    passphrase: crate::SecretValue::new("passphrase"),
                    ca_chain: Some(format!("{CA_CERT}{terminal}")),
                },
                None,
                None,
            )
            .unwrap();
            let create = create_request(&project_id, creation);
            assert_eq!(
                create.est_config.unwrap().ca_chain.as_deref(),
                Some(CA_CERT)
            );

            let change = CertificateProfileChange::new(
                None,
                None,
                Some(CertificateProfileEnrollmentChange::Est {
                    disable_bootstrap_ca_validation: false,
                    passphrase: None,
                    ca_chain: Some(format!("{CA_CERT}{terminal}")),
                }),
                None,
                None,
            )
            .unwrap();
            let update = update_request(&profile_id, change);
            assert_eq!(
                update.est_config.unwrap().ca_chain.as_deref(),
                Some(CA_CERT)
            );
        }
    }

    #[test]
    // Creation and partial updates apply the shared enrollment rules before any request is built.
    #[allow(clippy::too_many_lines)]
    fn enrollment_configuration_and_change_validate_every_optional_field() {
        let est_configuration = |ca_chain| CertificateProfileEnrollmentConfiguration::Est {
            disable_bootstrap_ca_validation: false,
            passphrase: crate::SecretValue::new("passphrase"),
            ca_chain,
        };
        for invalid_chain in [
            String::new(),
            format!(" {CA_CERT}"),
            format!("{CA_CERT}\n\n"),
            "not-a-certificate".to_owned(),
            profile_certificate_fixture().to_owned(),
            ca_without_key_cert_sign_fixture().to_owned(),
        ] {
            assert_eq!(
                est_configuration(Some(invalid_chain)).validate(),
                Err(CertificateProfileInputError::InvalidEstCaChain)
            );
        }

        let est_change = |ca_chain| CertificateProfileEnrollmentChange::Est {
            disable_bootstrap_ca_validation: false,
            passphrase: None,
            ca_chain,
        };
        for invalid_chain in [
            String::new(),
            format!("{CA_CERT} "),
            format!("{CA_CERT}\r\n\r\n"),
            "not-a-certificate".to_owned(),
            profile_certificate_fixture().to_owned(),
            ca_without_key_cert_sign_fixture().to_owned(),
        ] {
            assert_eq!(
                est_change(Some(invalid_chain)).validate(),
                Err(CertificateProfileInputError::InvalidEstCaChain)
            );
        }

        for change in [
            CertificateProfileEnrollmentChange::Acme(CertificateProfileAcmeChange {
                skip_dns_ownership_verification: Some(true),
                skip_eab_binding: None,
            }),
            CertificateProfileEnrollmentChange::Acme(CertificateProfileAcmeChange {
                skip_dns_ownership_verification: None,
                skip_eab_binding: Some(true),
            }),
        ] {
            assert_eq!(change.validate(), Ok(()));
        }

        for change in [
            CertificateProfileEnrollmentChange::Scep {
                challenge_type: None,
                challenge_password: Some(crate::SecretValue::new("12345678")),
                include_ca_cert_in_response: None,
                allow_cert_based_renewal: None,
                dynamic_challenge_expiry_minutes: None,
                dynamic_challenge_max_pending: None,
            },
            CertificateProfileEnrollmentChange::Scep {
                challenge_type: Some(CertificateProfileScepChallengeType::Dynamic),
                challenge_password: None,
                include_ca_cert_in_response: None,
                allow_cert_based_renewal: None,
                dynamic_challenge_expiry_minutes: None,
                dynamic_challenge_max_pending: None,
            },
            CertificateProfileEnrollmentChange::Scep {
                challenge_type: None,
                challenge_password: None,
                include_ca_cert_in_response: Some(true),
                allow_cert_based_renewal: None,
                dynamic_challenge_expiry_minutes: None,
                dynamic_challenge_max_pending: None,
            },
            CertificateProfileEnrollmentChange::Scep {
                challenge_type: None,
                challenge_password: None,
                include_ca_cert_in_response: None,
                allow_cert_based_renewal: Some(true),
                dynamic_challenge_expiry_minutes: None,
                dynamic_challenge_max_pending: None,
            },
            CertificateProfileEnrollmentChange::Scep {
                challenge_type: None,
                challenge_password: None,
                include_ca_cert_in_response: None,
                allow_cert_based_renewal: None,
                dynamic_challenge_expiry_minutes: Some(1),
                dynamic_challenge_max_pending: None,
            },
            CertificateProfileEnrollmentChange::Scep {
                challenge_type: None,
                challenge_password: None,
                include_ca_cert_in_response: None,
                allow_cert_based_renewal: None,
                dynamic_challenge_expiry_minutes: None,
                dynamic_challenge_max_pending: Some(1_000),
            },
        ] {
            assert_eq!(change.validate(), Ok(()));
        }
        for change in [
            CertificateProfileEnrollmentChange::Scep {
                challenge_type: None,
                challenge_password: Some(crate::SecretValue::new("1234567")),
                include_ca_cert_in_response: None,
                allow_cert_based_renewal: None,
                dynamic_challenge_expiry_minutes: None,
                dynamic_challenge_max_pending: None,
            },
            CertificateProfileEnrollmentChange::Scep {
                challenge_type: None,
                challenge_password: None,
                include_ca_cert_in_response: None,
                allow_cert_based_renewal: None,
                dynamic_challenge_expiry_minutes: Some(0),
                dynamic_challenge_max_pending: None,
            },
            CertificateProfileEnrollmentChange::Scep {
                challenge_type: None,
                challenge_password: None,
                include_ca_cert_in_response: None,
                allow_cert_based_renewal: None,
                dynamic_challenge_expiry_minutes: None,
                dynamic_challenge_max_pending: Some(1_001),
            },
        ] {
            assert!(change.validate().is_err());
        }
    }

    fn profile_defaults() -> CertificateProfileDefaults {
        CertificateProfileDefaults::new(
            Some(30),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn partial_defaults_omit_absent_fields_but_clearing_remains_explicit() {
        let profile_id = CertificateProfileId::new(PROFILE_ID).unwrap();
        let change = CertificateProfileChange::new(
            None,
            None,
            None,
            None,
            Some(CertificateProfileDefaultsChange::Set(Box::new(
                profile_defaults(),
            ))),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(update_request(&profile_id, change)).unwrap(),
            json!({"defaults": {"ttlDays": 30}})
        );
        let clear = CertificateProfileChange::new(
            None,
            None,
            None,
            None,
            Some(CertificateProfileDefaultsChange::Clear),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(update_request(&profile_id, clear)).unwrap(),
            json!({"defaults": null})
        );
        let mut defaults = profile_defaults();
        defaults.basic_constraints = Some(super::CertificateProfileBasicConstraints {
            is_ca: false,
            path_length: None,
        });
        assert_eq!(
            serde_json::to_value(defaults).unwrap(),
            json!({"ttlDays": 30, "basicConstraints": {"isCA": false}})
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn create_update_and_delete_send_one_typed_request() {
        let server = MockServer::start().await;
        mount_login(&server, "profile-lifecycle-token").await;
        let created = profile_value("api-profile", "api", Some("initial"), true);
        Mock::given(method("POST"))
            .and(path("/api/v1/cert-manager/certificate-profiles"))
            .and(body_json(json!({
                "projectId": PROJECT_ID,
                "caId": CA_ID,
                "certificatePolicyId": POLICY_ID,
                "slug": "api-profile",
                "description": "initial",
                "enrollmentType": "api",
                "issuerType": "ca",
                "apiConfig": { "autoRenew": true, "renewBeforeDays": 10 }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificateProfile": created
            })))
            .expect(1)
            .mount(&server)
            .await;

        let updated = profile_value("api-profile", "api", Some("updated"), true);
        Mock::given(method("PATCH"))
            .and(path(format!(
                "/api/v1/cert-manager/certificate-profiles/{PROFILE_ID}"
            )))
            .and(body_json(json!({
                "description": "updated",
                "apiConfig": { "autoRenew": true, "renewBeforeDays": 10 }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificateProfile": updated.clone()
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/certificate-profiles/{PROFILE_ID}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificateProfile": profile_value("api-profile", "api", Some("updated"), true)
            })))
            .expect(3)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/api/v1/cert-manager/certificate-profiles/{PROFILE_ID}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificateProfile": updated
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = CertificateAuthorityProjectId::new(PROJECT_ID).unwrap();
        let profile_id = CertificateProfileId::new(PROFILE_ID).unwrap();
        let creation = CertificateProfileCreation::new(
            CertificatePolicyId::new(POLICY_ID).unwrap(),
            CertificateProfileSlug::new("api-profile").unwrap(),
            Some("initial".to_owned()),
            CertificateProfileIssuer::CertificateAuthority(
                CertificateAuthorityId::new(CA_ID).unwrap(),
            ),
            CertificateProfileEnrollmentConfiguration::Api {
                auto_renew: true,
                renew_before_days: Some(10),
            },
            None,
            None,
        )
        .unwrap();
        let created = client
            .create_certificate_profile(&project_id, creation)
            .await
            .unwrap();
        assert_eq!(created["certificateProfile"]["id"], PROFILE_ID);

        let change = CertificateProfileChange::new(
            None,
            Some(CertificateProfileDescriptionChange::Set(
                "updated".to_owned(),
            )),
            Some(CertificateProfileEnrollmentChange::Api {
                auto_renew: true,
                renew_before_days: Some(10),
            }),
            None,
            None,
        )
        .unwrap();
        let updated = client
            .update_certificate_profile(&project_id, &profile_id, change)
            .await
            .unwrap();
        assert_eq!(updated["certificateProfile"]["description"], "updated");
        let deleted = client
            .delete_certificate_profile(&project_id, &profile_id)
            .await
            .unwrap();
        assert_eq!(deleted["certificateProfile"]["description"], "updated");

        let change = CertificateProfileChange::new(
            None,
            None,
            Some(CertificateProfileEnrollmentChange::Acme(
                CertificateProfileAcmeChange {
                    skip_dns_ownership_verification: Some(false),
                    skip_eab_binding: None,
                },
            )),
            None,
            None,
        )
        .unwrap();
        let error = client
            .update_certificate_profile(&project_id, &profile_id, change)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("needs acme"), "{error}");
    }

    #[tokio::test]
    async fn a_scep_password_is_refused_while_challenges_are_dynamic() {
        let server = MockServer::start().await;
        mount_login(&server, "profile-scep-token").await;
        let mut profile = profile_value("scep-profile", "api", None, true);
        profile["enrollmentType"] = json!("scep");
        profile["scepConfig"] = json!({ "challengeType": "dynamic" });
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "certificateProfile": profile })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let change = CertificateProfileChange::new(
            None,
            None,
            Some(CertificateProfileEnrollmentChange::Scep {
                challenge_type: None,
                challenge_password: Some(crate::SecretValue::new("fixture-password")),
                include_ca_cert_in_response: None,
                allow_cert_based_renewal: None,
                dynamic_challenge_expiry_minutes: None,
                dynamic_challenge_max_pending: None,
            }),
            None,
            None,
        )
        .unwrap();
        let error = InfisicalClient::new(settings(&server))
            .unwrap()
            .update_certificate_profile(
                &CertificateAuthorityProjectId::new(PROJECT_ID).unwrap(),
                &CertificateProfileId::new(PROFILE_ID).unwrap(),
                change,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("needs static"), "{error}");
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn every_read_returns_the_reply_except_the_stored_passphrase_hash() {
        let server = MockServer::start().await;
        mount_login(&server, "profile-read-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v1/cert-manager/certificate-profiles"))
            .and(query_param("projectId", PROJECT_ID))
            .and(query_param("offset", "0"))
            .and(query_param("limit", "20"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificateProfiles": [profile_value("est-profile", "est", None, true)],
                "totalCount": 1
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v1/cert-manager/certificate-profiles/slug/acme-profile",
            ))
            .and(query_param("projectId", PROJECT_ID))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificateProfile": profile_value("acme-profile", "acme", None, false)
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/certificate-profiles/{PROFILE_ID}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificateProfile": profile_value("acme-profile", "acme", None, true)
            })))
            .expect(3)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/certificate-profiles/{PROFILE_ID}/certificates"
            )))
            .and(query_param("offset", "0"))
            .and(query_param("limit", "20"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificates": [{
                    "id": CERTIFICATE_ID,
                    "serialNumber": "A1B2",
                    "cn": "service.example.test",
                    "status": "active",
                    "notBefore": "2026-07-21T12:00:00.000Z",
                    "notAfter": "2027-07-21T12:00:00.000Z",
                    "revokedAt": null,
                    "createdAt": "2026-07-21T12:00:00.000Z"
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/certificate-profiles/{PROFILE_ID}/certificates/latest-active-bundle"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificate": profile_certificate_fixture(),
                "certificateChain": profile_issuer_certificate_fixture(),
                "privateKey": profile_private_key_fixture(),
                "serialNumber": "A1B2"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/certificate-profiles/{PROFILE_ID}/acme/eab-secret/reveal"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "eabKid": "kid-123",
                "eabSecret": "eab-secret-canary"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = CertificateAuthorityProjectId::new(PROJECT_ID).unwrap();
        let profile_id = CertificateProfileId::new(PROFILE_ID).unwrap();
        let profiles = client
            .list_certificate_profiles(
                CertificateProfileListRequest::new(
                    project_id.clone(),
                    PageRequest::new(0, 20).unwrap(),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let serialized = serde_json::to_string(&profiles).unwrap();
        assert!(!serialized.contains("profile-passphrase-canary"));
        assert_eq!(
            profiles.items[0]["estConfig"],
            json!({
                "id": CONFIG_ID,
                "disableBootstrapCaValidation": false,
                "passphraseConfigured": true
            })
        );
        let by_slug = client
            .get_certificate_profile_by_slug(
                &project_id,
                &CertificateProfileSlug::new("acme-profile").unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(by_slug["certificateProfile"]["id"], PROFILE_ID);
        let certificates = client
            .list_certificate_profile_certificates(
                CertificateProfileCertificateListRequest::new(
                    project_id.clone(),
                    profile_id.clone(),
                    PageRequest::new(0, 20).unwrap(),
                    None,
                    None,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(certificates.items[0]["serialNumber"], "A1B2");
        let bundle = client
            .reveal_certificate_profile_latest_bundle(&project_id, &profile_id)
            .await
            .unwrap();
        assert_eq!(bundle["privateKey"], profile_private_key_fixture());
        let eab = client
            .reveal_certificate_profile_eab_secret(&project_id, &profile_id)
            .await
            .unwrap();
        assert_eq!(eab["eabKid"], "kid-123");
        assert_eq!(eab["eabSecret"], "eab-secret-canary");
    }
}
