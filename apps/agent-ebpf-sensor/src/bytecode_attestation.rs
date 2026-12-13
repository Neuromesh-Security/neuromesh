//! Signed eBPF bytecode manifest verification (Issue #44 Phase 1).
//!
//! # What this protects against
//!
//! Fail-closed startup attestation detects silent supply-chain / on-disk swaps of
//! the embedded BPF objects (`sys_exec.bpf.o`, `network_filter.bpf.o`, and the
//! Ring-0 LSM enforcement ELF) before any of those objects are loaded into the
//! kernel. Accidental or scripted tampering of those artifacts is fail-closed.
//!
//! # What this does NOT protect against
//!
//! This is **tamper evidence / detection**, not prevention against a fully
//! determined root attacker. A root-privileged adversary who can also suppress
//! or rewrite the alert channel, replace the orchestrator binary and its baked
//! manifest+signature together (and re-sign with a stolen key), or attack
//! in-kernel / direct memory after load, is out of scope for Phase 1. Do not
//! document or market this control as "root cannot tamper."
//!
//! # Trust boundaries
//!
//! - **Covered here:** digests of the three `include_bytes!` BPF payloads that
//!   this process is about to load, matched against a Cosign-static-key-signed
//!   JSON manifest baked into the container image at build time.
//! - **Not covered here (by design):** the agent binary itself — embedding a
//!   self-digest of the running executable into a manifest that is itself
//!   packaged inside that executable is circular.
//! - **Binary / image layer (documented dependency, not a closed control in
//!   this repo):** CI produces Cosign image signatures (PR #47 signing step).
//!   Admission-time enforcement via `k8s-admission-webhook` is **not** shipped
//!   as a deployable `ValidatingWebhookConfiguration` / Deployment / Service
//!   under `deploy/` — only a README example exists. Until that wiring is
//!   shipped and installed, do **not** claim the agent binary is gated by
//!   webhook Cosign verification before the pod starts. Treat image Cosign +
//!   webhook admission as an operational dependency to close separately.
//! - **Public key delivery:** mounted at runtime (Secret), mirroring the
//!   webhook's `NEUROMESH_COSIGN_PUBLIC_KEY_PATH` *env-var name* pattern — not
//!   baked into the image — so the trust root is not solely under the same
//!   writeable rootfs as the artifacts being attested.
//!
//! # Fail-closed contract
//!
//! The only environment variables consulted are absolute-path overrides for
//! the manifest, detached signature, and Cosign public key
//! (`NEUROMESH_BYTECODE_MANIFEST_PATH`, `NEUROMESH_BYTECODE_MANIFEST_SIG_PATH`,
//! `NEUROMESH_COSIGN_PUBLIC_KEY_PATH`). None of them disable verification,
//! skip checks, or fail-open. There is **no** feature flag or fallback that
//! allows startup to proceed after a verification failure. Any failure aborts
//! before `EbpfLoader::load` / `Ebpf::load` / `load_with_map_pinning`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::Engine;
// ed25519-dalek 3.x and p256 0.14 share one pkcs8 release, so this single trait
// serves both key types.
use ed25519_dalek::pkcs8::DecodePublicKey;
use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use p256::ecdsa::signature::Verifier as EcdsaVerifier;
use p256::ecdsa::{Signature as EcdsaSignature, VerifyingKey as P256VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Same env var name as `apps/k8s-admission-webhook` Cosign static-key mode.
pub const ENV_COSIGN_PUBLIC_KEY_PATH: &str = "NEUROMESH_COSIGN_PUBLIC_KEY_PATH";

/// Absolute path to the baked-in signed bytecode JSON manifest.
pub const ENV_BYTECODE_MANIFEST_PATH: &str = "NEUROMESH_BYTECODE_MANIFEST_PATH";

/// Absolute path to the Cosign `sign-blob` detached signature over the manifest.
pub const ENV_BYTECODE_MANIFEST_SIG_PATH: &str = "NEUROMESH_BYTECODE_MANIFEST_SIG_PATH";

/// Default public-key mount path for the agent DaemonSet (webhook uses
/// `/etc/webhook/cosign/cosign.pub`; same Secret material, agent-specific mount).
pub const DEFAULT_COSIGN_PUBLIC_KEY_PATH: &str = "/etc/neuromesh/cosign/cosign.pub";

/// Default baked-in manifest path inside the agent container image.
pub const DEFAULT_BYTECODE_MANIFEST_PATH: &str = "/etc/neuromesh/bytecode-manifest.json";

/// Default baked-in Cosign detached signature path.
pub const DEFAULT_BYTECODE_MANIFEST_SIG_PATH: &str = "/etc/neuromesh/bytecode-manifest.sig";

/// Exact artifact names that must appear in every valid Phase 1 manifest.
pub const REQUIRED_ARTIFACT_NAMES: &[&str] = &[
    "sys_exec.bpf.o",
    "network_filter.bpf.o",
    "agent-ebpf-sensor-ebpf",
];

const EXPECTED_SCHEMA_VERSION: u32 = 1;

/// One embedded BPF artifact to attest (name must match the manifest entry).
#[derive(Debug, Clone, Copy)]
pub struct EmbeddedArtifact<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
}

/// Specific fail-closed failure reasons for the audit trail.
#[derive(Debug)]
pub enum AttestationError {
    ManifestMissing {
        path: PathBuf,
    },
    ManifestUnreadable {
        path: PathBuf,
        source: io::Error,
    },
    SignatureMissing {
        path: PathBuf,
    },
    SignatureUnreadable {
        path: PathBuf,
        source: io::Error,
    },
    PublicKeyMissing {
        path: PathBuf,
    },
    PublicKeyUnreadable {
        path: PathBuf,
        source: io::Error,
    },
    PublicKeyInvalid {
        reason: String,
    },
    PathNotAbsolute {
        env: &'static str,
        path: String,
    },
    SignatureInvalid {
        reason: String,
    },
    ManifestParse {
        reason: String,
    },
    ManifestSchema {
        reason: String,
    },
    ArtifactMissingFromManifest {
        name: String,
    },
    UnexpectedArtifactInManifest {
        name: String,
    },
    DigestMismatch {
        name: String,
        expected: String,
        actual: String,
    },
}

impl std::fmt::Display for AttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ManifestMissing { path } => {
                write!(f, "bytecode manifest missing at {}", path.display())
            }
            Self::ManifestUnreadable { path, source } => {
                write!(
                    f,
                    "bytecode manifest unreadable at {}: {source}",
                    path.display()
                )
            }
            Self::SignatureMissing { path } => {
                write!(
                    f,
                    "bytecode manifest signature missing at {}",
                    path.display()
                )
            }
            Self::SignatureUnreadable { path, source } => {
                write!(
                    f,
                    "bytecode manifest signature unreadable at {}: {source}",
                    path.display()
                )
            }
            Self::PublicKeyMissing { path } => {
                write!(f, "Cosign public key missing at {}", path.display())
            }
            Self::PublicKeyUnreadable { path, source } => {
                write!(
                    f,
                    "Cosign public key unreadable at {}: {source}",
                    path.display()
                )
            }
            Self::PublicKeyInvalid { reason } => {
                write!(f, "Cosign public key invalid: {reason}")
            }
            Self::PathNotAbsolute { env, path } => {
                write!(f, "{env} must be an absolute path, got {path:?}")
            }
            Self::SignatureInvalid { reason } => {
                write!(
                    f,
                    "bytecode manifest signature verification failed: {reason}"
                )
            }
            Self::ManifestParse { reason } => {
                write!(f, "bytecode manifest JSON parse failed: {reason}")
            }
            Self::ManifestSchema { reason } => {
                write!(f, "bytecode manifest schema invalid: {reason}")
            }
            Self::ArtifactMissingFromManifest { name } => {
                write!(f, "required artifact {name:?} missing from manifest")
            }
            Self::UnexpectedArtifactInManifest { name } => {
                write!(
                    f,
                    "unexpected artifact {name:?} in manifest (not in Phase 1 coverage set)"
                )
            }
            Self::DigestMismatch {
                name,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "digest mismatch for artifact {name:?}: manifest={expected} actual={actual}"
                )
            }
        }
    }
}

impl std::error::Error for AttestationError {}

#[derive(Debug, Deserialize)]
struct Manifest {
    schema_version: u32,
    #[allow(dead_code)]
    git_sha: String,
    #[allow(dead_code)]
    build_timestamp: String,
    artifacts: Vec<ManifestArtifact>,
}

#[derive(Debug, Deserialize)]
struct ManifestArtifact {
    name: String,
    digest: String,
}

/// Resolve attestation paths from the environment (absolute paths only).
pub fn paths_from_env() -> Result<(PathBuf, PathBuf, PathBuf), AttestationError> {
    let manifest = env_abs_path(ENV_BYTECODE_MANIFEST_PATH, DEFAULT_BYTECODE_MANIFEST_PATH)?;
    let signature = env_abs_path(
        ENV_BYTECODE_MANIFEST_SIG_PATH,
        DEFAULT_BYTECODE_MANIFEST_SIG_PATH,
    )?;
    let public_key = env_abs_path(ENV_COSIGN_PUBLIC_KEY_PATH, DEFAULT_COSIGN_PUBLIC_KEY_PATH)?;
    Ok((manifest, signature, public_key))
}

fn env_abs_path(env: &'static str, default: &str) -> Result<PathBuf, AttestationError> {
    let raw = std::env::var(env).unwrap_or_else(|_| default.to_string());
    let path = PathBuf::from(&raw);
    if !path.is_absolute() {
        return Err(AttestationError::PathNotAbsolute { env, path: raw });
    }
    Ok(path)
}

/// SHA-256 digest in OCI/`sha256:<hex>` form (lowercase hex).
pub fn sha256_digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    format!("sha256:{}", hex_encode(hash.as_ref()))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Verify Cosign static-key detached signature over `message`.
///
/// Matches `cosign sign-blob` / `cosign verify-blob` for ECDSA P-256 (Cosign
/// default) and Ed25519 PEM public keys — the same key types the admission
/// webhook accepts via `signature.LoadVerifier(..., SHA256)`.
pub fn verify_cosign_blob_signature(
    public_key_pem: &[u8],
    message: &[u8],
    signature_file_bytes: &[u8],
) -> Result<(), AttestationError> {
    let sig_b64 = std::str::from_utf8(signature_file_bytes)
        .map_err(|e| AttestationError::SignatureInvalid {
            reason: format!("signature file is not UTF-8: {e}"),
        })?
        .trim();
    if sig_b64.is_empty() {
        return Err(AttestationError::SignatureInvalid {
            reason: "signature file is empty".into(),
        });
    }
    let sig_raw = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .map_err(|e| AttestationError::SignatureInvalid {
            reason: format!("signature is not valid base64: {e}"),
        })?;

    let pem_str =
        std::str::from_utf8(public_key_pem).map_err(|e| AttestationError::PublicKeyInvalid {
            reason: format!("public key PEM is not UTF-8: {e}"),
        })?;

    if let Ok(key) = P256VerifyingKey::from_public_key_pem(pem_str) {
        let signature = parse_ecdsa_signature(&sig_raw)?;
        return key
            .verify(message, &signature)
            .map_err(|e| AttestationError::SignatureInvalid {
                reason: format!("ECDSA P-256 verification failed: {e}"),
            });
    }

    if let Ok(key) = Ed25519VerifyingKey::from_public_key_pem(pem_str) {
        if sig_raw.len() != ed25519_dalek::SIGNATURE_LENGTH {
            return Err(AttestationError::SignatureInvalid {
                reason: format!(
                    "Ed25519 signature length {}, expected {}",
                    sig_raw.len(),
                    ed25519_dalek::SIGNATURE_LENGTH
                ),
            });
        }
        let mut sig_bytes = [0u8; ed25519_dalek::SIGNATURE_LENGTH];
        sig_bytes.copy_from_slice(&sig_raw);
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        return key.verify_strict(message, &signature).map_err(|e| {
            AttestationError::SignatureInvalid {
                reason: format!("Ed25519 verification failed: {e}"),
            }
        });
    }

    Err(AttestationError::PublicKeyInvalid {
        reason: "PEM is neither Cosign ECDSA P-256 nor Ed25519 SubjectPublicKeyInfo".into(),
    })
}

fn parse_ecdsa_signature(sig_raw: &[u8]) -> Result<EcdsaSignature, AttestationError> {
    EcdsaSignature::from_der(sig_raw)
        .or_else(|_| EcdsaSignature::from_slice(sig_raw))
        .map_err(|e| AttestationError::SignatureInvalid {
            reason: format!("ECDSA signature neither DER nor raw fixed-size: {e}"),
        })
}

/// Core verification: signed manifest + digest match for every embedded artifact.
///
/// Callers must invoke this **before** any BPF load of covered objects.
pub fn verify_artifacts(
    manifest_path: &Path,
    signature_path: &Path,
    public_key_path: &Path,
    artifacts: &[EmbeddedArtifact<'_>],
) -> Result<(), AttestationError> {
    let public_key_pem = read_file(
        public_key_path,
        AttestationError::PublicKeyMissing {
            path: public_key_path.to_path_buf(),
        },
        |source| AttestationError::PublicKeyUnreadable {
            path: public_key_path.to_path_buf(),
            source,
        },
    )?;

    let manifest_bytes = read_file(
        manifest_path,
        AttestationError::ManifestMissing {
            path: manifest_path.to_path_buf(),
        },
        |source| AttestationError::ManifestUnreadable {
            path: manifest_path.to_path_buf(),
            source,
        },
    )?;

    let signature_bytes = read_file(
        signature_path,
        AttestationError::SignatureMissing {
            path: signature_path.to_path_buf(),
        },
        |source| AttestationError::SignatureUnreadable {
            path: signature_path.to_path_buf(),
            source,
        },
    )?;

    // Signature over the exact on-disk manifest bytes (no re-serialization).
    verify_cosign_blob_signature(&public_key_pem, &manifest_bytes, &signature_bytes)?;

    let manifest: Manifest =
        serde_json::from_slice(&manifest_bytes).map_err(|e| AttestationError::ManifestParse {
            reason: e.to_string(),
        })?;

    if manifest.schema_version != EXPECTED_SCHEMA_VERSION {
        return Err(AttestationError::ManifestSchema {
            reason: format!(
                "schema_version {} (expected {EXPECTED_SCHEMA_VERSION})",
                manifest.schema_version
            ),
        });
    }
    if manifest.git_sha.trim().is_empty() {
        return Err(AttestationError::ManifestSchema {
            reason: "git_sha is empty".into(),
        });
    }
    if manifest.build_timestamp.trim().is_empty() {
        return Err(AttestationError::ManifestSchema {
            reason: "build_timestamp is empty".into(),
        });
    }

    validate_artifact_set(&manifest, artifacts)?;

    for artifact in artifacts {
        let entry = manifest
            .artifacts
            .iter()
            .find(|a| a.name == artifact.name)
            .expect("validated set contains every required name");
        if artifact.bytes.is_empty() {
            return Err(AttestationError::DigestMismatch {
                name: artifact.name.to_string(),
                expected: entry.digest.clone(),
                actual: "sha256:<unreadable-or-empty-embedded-bytes>".into(),
            });
        }
        let actual = sha256_digest(artifact.bytes);
        if actual != entry.digest {
            return Err(AttestationError::DigestMismatch {
                name: artifact.name.to_string(),
                expected: entry.digest.clone(),
                actual,
            });
        }
    }

    Ok(())
}

fn validate_artifact_set(
    manifest: &Manifest,
    artifacts: &[EmbeddedArtifact<'_>],
) -> Result<(), AttestationError> {
    if artifacts.len() != REQUIRED_ARTIFACT_NAMES.len() {
        return Err(AttestationError::ManifestSchema {
            reason: format!(
                "caller supplied {} artifacts; Phase 1 requires exactly {}",
                artifacts.len(),
                REQUIRED_ARTIFACT_NAMES.len()
            ),
        });
    }
    for required in REQUIRED_ARTIFACT_NAMES {
        if !artifacts.iter().any(|a| a.name == *required) {
            return Err(AttestationError::ArtifactMissingFromManifest {
                name: (*required).to_string(),
            });
        }
        if !manifest.artifacts.iter().any(|a| a.name == *required) {
            return Err(AttestationError::ArtifactMissingFromManifest {
                name: (*required).to_string(),
            });
        }
    }
    for entry in &manifest.artifacts {
        if !REQUIRED_ARTIFACT_NAMES.contains(&entry.name.as_str()) {
            return Err(AttestationError::UnexpectedArtifactInManifest {
                name: entry.name.clone(),
            });
        }
        if !entry.digest.starts_with("sha256:") || entry.digest.len() != "sha256:".len() + 64 {
            return Err(AttestationError::ManifestSchema {
                reason: format!(
                    "artifact {:?} digest must be sha256:<64 lowercase hex>, got {:?}",
                    entry.name, entry.digest
                ),
            });
        }
    }
    if manifest.artifacts.len() != REQUIRED_ARTIFACT_NAMES.len() {
        return Err(AttestationError::ManifestSchema {
            reason: format!(
                "manifest has {} artifacts; expected exactly {}",
                manifest.artifacts.len(),
                REQUIRED_ARTIFACT_NAMES.len()
            ),
        });
    }
    Ok(())
}

fn read_file(
    path: &Path,
    missing: AttestationError,
    unreadable: impl FnOnce(io::Error) -> AttestationError,
) -> Result<Vec<u8>, AttestationError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(missing),
        Err(e) => Err(unreadable(e)),
    }
}

/// Startup entry point: resolve paths from env and verify all embedded artifacts.
pub fn verify_startup(artifacts: &[EmbeddedArtifact<'_>]) -> Result<(), AttestationError> {
    let (manifest, signature, public_key) = paths_from_env()?;
    verify_artifacts(&manifest, &signature, &public_key, artifacts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding as Ed25519LineEnding;
    use ed25519_dalek::pkcs8::EncodePublicKey;
    use ed25519_dalek::{Signer as Ed25519Signer, SigningKey as Ed25519SigningKey};
    use p256::ecdsa::signature::Signer as P256EcdsaSigner;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p256::pkcs8::LineEnding as P256LineEnding;
    use rand_core::{OsRng, RngCore};
    use std::sync::{Mutex, MutexGuard, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("neuromesh-attest-{nanos}"));
        fs::create_dir_all(&dir).expect("tmpdir");
        dir
    }

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(path, bytes).expect("write");
    }

    /// Serialize tests that mutate process-global attestation path env vars.
    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    /// Sets the three real path env vars used by `verify_startup`, restoring
    /// prior values on drop.
    struct StartupEnvGuard {
        _lock: MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl StartupEnvGuard {
        fn apply(manifest: &Path, signature: &Path, public_key: &Path) -> Self {
            let lock = env_lock().lock().expect("env lock");
            let keys = [
                ENV_BYTECODE_MANIFEST_PATH,
                ENV_BYTECODE_MANIFEST_SIG_PATH,
                ENV_COSIGN_PUBLIC_KEY_PATH,
            ];
            let values = [manifest, signature, public_key];
            let mut saved = Vec::with_capacity(keys.len());
            for (key, value) in keys.iter().zip(values.iter()) {
                saved.push((*key, std::env::var(key).ok()));
                assert!(
                    value.is_absolute(),
                    "{key} test path must be absolute: {}",
                    value.display()
                );
                std::env::set_var(key, value);
            }
            Self { _lock: lock, saved }
        }
    }

    impl Drop for StartupEnvGuard {
        fn drop(&mut self) {
            for (key, prev) in self.saved.drain(..) {
                match prev {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    /// Random P-256 signing key from the same `OsRng` the Ed25519 tests use.
    ///
    /// `ecdsa` 0.17 deprecates `SigningKey::random` and `ed25519-dalek` 3.x `generate` expects
    /// `rand_core` 0.10, while the dev-dependency `OsRng` is `rand_core` 0.6, so key material is
    /// drawn as raw bytes from the existing RNG (for P-256: a valid non-zero scalar below the
    /// group order, rejection sampling, negligible retries).
    fn random_p256_signing_key() -> P256SigningKey {
        loop {
            let mut scalar = [0u8; 32];
            OsRng.fill_bytes(&mut scalar);
            if let Ok(key) = P256SigningKey::from_slice(&scalar) {
                return key;
            }
        }
    }

    /// NIST P-256 group order n, big-endian.
    const P256_ORDER_BE: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    /// Returns the same ECDSA signature with `s` replaced by `n - s`.
    ///
    /// `(r, s)` and `(r, n - s)` verify identically; exactly one of them is "high-S". Cosign
    /// signs with Go's `ecdsa.SignASN1`, which does not normalise `s`, so roughly half of all
    /// real Cosign signatures are high-S and must stay acceptable.
    fn mirror_s(sig: &EcdsaSignature) -> EcdsaSignature {
        let bytes = sig.to_bytes();
        let raw: &[u8] = bytes.as_ref();
        assert_eq!(raw.len(), 64, "P-256 raw signature is r || s, 64 bytes");
        let (r, s) = raw.split_at(32);
        let mut mirrored_s = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let diff = i16::from(P256_ORDER_BE[i]) - i16::from(s[i]) - borrow;
            if diff < 0 {
                mirrored_s[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                mirrored_s[i] = diff as u8;
                borrow = 0;
            }
        }
        assert_eq!(borrow, 0, "s must be below the group order");
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(r);
        out[32..].copy_from_slice(&mirrored_s);
        EcdsaSignature::from_slice(&out).expect("mirrored signature is a valid (r, s) pair")
    }

    struct Fixture {
        dir: PathBuf,
        manifest: PathBuf,
        signature: PathBuf,
        public_key: PathBuf,
        signing_key: P256SigningKey,
        artifacts: Vec<(String, Vec<u8>)>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tmp_dir();
            let signing_key = random_p256_signing_key();
            let pem = signing_key
                .verifying_key()
                .to_public_key_pem(P256LineEnding::LF)
                .expect("pem");
            let public_key = dir.join("cosign.pub");
            write(&public_key, pem.as_bytes());

            let artifacts = vec![
                ("sys_exec.bpf.o".into(), b"sys-exec-bytecode-v1".to_vec()),
                (
                    "network_filter.bpf.o".into(),
                    b"network-filter-bytecode-v1".to_vec(),
                ),
                (
                    "agent-ebpf-sensor-ebpf".into(),
                    b"enforcement-elf-bytecode-v1".to_vec(),
                ),
            ];

            let mut f = Self {
                dir: dir.clone(),
                manifest: dir.join("bytecode-manifest.json"),
                signature: dir.join("bytecode-manifest.sig"),
                public_key,
                signing_key,
                artifacts,
            };
            f.write_signed_manifest();
            f
        }

        fn manifest_json(&self) -> String {
            let arts: Vec<String> = self
                .artifacts
                .iter()
                .map(|(name, bytes)| {
                    format!(r#"{{"name":"{name}","digest":"{}"}}"#, sha256_digest(bytes))
                })
                .collect();
            format!(
                r#"{{"schema_version":1,"git_sha":"deadbeef","build_timestamp":"2026-07-17T00:00:00Z","artifacts":[{}]}}"#,
                arts.join(",")
            )
        }

        fn write_signed_manifest(&mut self) {
            let json = self.manifest_json();
            write(&self.manifest, json.as_bytes());
            let sig: EcdsaSignature = P256EcdsaSigner::sign(&self.signing_key, json.as_bytes());
            let b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_der());
            write(&self.signature, b64.as_bytes());
        }

        fn embedded(&self) -> Vec<EmbeddedArtifact<'_>> {
            self.artifacts
                .iter()
                .map(|(n, b)| EmbeddedArtifact {
                    name: n.as_str(),
                    bytes: b.as_slice(),
                })
                .collect()
        }

        fn verify(&self) -> Result<(), AttestationError> {
            let embedded = self.embedded();
            verify_artifacts(&self.manifest, &self.signature, &self.public_key, &embedded)
        }

        /// Call the real `main.rs` entrypoint with path env vars set.
        fn verify_startup_via_env(&self) -> Result<(), AttestationError> {
            let _guard = StartupEnvGuard::apply(&self.manifest, &self.signature, &self.public_key);
            let embedded = self.embedded();
            verify_startup(&embedded)
        }
    }

    #[test]
    fn valid_manifest_signature_and_digests_succeeds() {
        let f = Fixture::new();
        f.verify().expect("valid attestation must succeed");
    }

    /// Cosign signs with Go's `ecdsa.SignASN1`, which does not normalise `s`. A verifier that
    /// rejected "high-S" signatures would refuse roughly half of all genuine Cosign signatures
    /// and the agent would fail closed at startup. Pin that both halves are accepted.
    #[test]
    fn high_s_and_low_s_ecdsa_signatures_both_verify() {
        let f = Fixture::new();
        let json = f.manifest_json();
        let sig: EcdsaSignature = P256EcdsaSigner::sign(&f.signing_key, json.as_bytes());
        let mirrored = mirror_s(&sig);
        assert_ne!(sig, mirrored, "mirroring s must change the signature");
        for candidate in [&sig, &mirrored] {
            let b64 = base64::engine::general_purpose::STANDARD.encode(candidate.to_der());
            write(&f.signature, b64.as_bytes());
            f.verify()
                .expect("ECDSA P-256 signature must verify whichever half s is in");
        }
    }

    #[test]
    fn missing_manifest_fails_closed() {
        let f = Fixture::new();
        fs::remove_file(&f.manifest).unwrap();
        let err = f.verify().expect_err("missing manifest");
        assert!(
            matches!(err, AttestationError::ManifestMissing { .. }),
            "got {err}"
        );
    }

    #[test]
    fn missing_signature_fails_closed() {
        let f = Fixture::new();
        fs::remove_file(&f.signature).unwrap();
        let err = f.verify().expect_err("missing signature");
        assert!(
            matches!(err, AttestationError::SignatureMissing { .. }),
            "got {err}"
        );
    }

    #[test]
    fn invalid_signature_bytes_fails_closed() {
        let f = Fixture::new();
        write(&f.signature, b"not-valid-base64-signature!!!");
        let err = f.verify().expect_err("invalid signature");
        assert!(
            matches!(err, AttestationError::SignatureInvalid { .. }),
            "got {err}"
        );
    }

    #[test]
    fn tampered_manifest_fails_closed() {
        let f = Fixture::new();
        // Alter signed content — Cosign detached signature must no longer verify.
        let mut json = fs::read_to_string(&f.manifest).unwrap();
        json = json.replace("deadbeef", "cafebabe");
        write(&f.manifest, json.as_bytes());
        let err = f.verify().expect_err("tampered manifest");
        assert!(
            matches!(err, AttestationError::SignatureInvalid { .. }),
            "got {err}"
        );
    }

    #[test]
    fn digest_mismatch_sys_exec_fails_closed() {
        let mut f = Fixture::new();
        f.artifacts[0].1 = b"tampered-sys-exec".to_vec();
        let err = f.verify().expect_err("sys_exec digest mismatch");
        match err {
            AttestationError::DigestMismatch { name, .. } => {
                assert_eq!(name, "sys_exec.bpf.o");
            }
            other => panic!("expected DigestMismatch, got {other}"),
        }
    }

    #[test]
    fn digest_mismatch_network_filter_fails_closed() {
        let mut f = Fixture::new();
        f.artifacts[1].1 = b"tampered-network-filter".to_vec();
        let err = f.verify().expect_err("network_filter digest mismatch");
        match err {
            AttestationError::DigestMismatch { name, .. } => {
                assert_eq!(name, "network_filter.bpf.o");
            }
            other => panic!("expected DigestMismatch, got {other}"),
        }
    }

    #[test]
    fn digest_mismatch_enforcement_fails_closed() {
        let mut f = Fixture::new();
        f.artifacts[2].1 = b"tampered-enforcement-elf".to_vec();
        let err = f.verify().expect_err("enforcement digest mismatch");
        match err {
            AttestationError::DigestMismatch { name, .. } => {
                assert_eq!(name, "agent-ebpf-sensor-ebpf");
            }
            other => panic!("expected DigestMismatch, got {other}"),
        }
    }

    #[test]
    fn empty_embedded_bytes_fails_closed() {
        let mut f = Fixture::new();
        f.artifacts[0].1.clear();
        let err = f.verify().expect_err("empty bytes");
        assert!(
            matches!(err, AttestationError::DigestMismatch { .. }),
            "got {err}"
        );
    }

    #[test]
    fn missing_public_key_fails_closed() {
        let f = Fixture::new();
        fs::remove_file(&f.public_key).unwrap();
        let err = f.verify().expect_err("missing pubkey");
        assert!(
            matches!(err, AttestationError::PublicKeyMissing { .. }),
            "got {err}"
        );
    }

    #[test]
    fn ed25519_cosign_compatible_signature_verifies() {
        let dir = tmp_dir();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let sk = Ed25519SigningKey::from_bytes(&seed);
        let pem = sk
            .verifying_key()
            .to_public_key_pem(Ed25519LineEnding::LF)
            .expect("ed25519 pem");
        let pub_path = dir.join("cosign.pub");
        write(&pub_path, pem.as_bytes());

        let artifacts = [
            EmbeddedArtifact {
                name: "sys_exec.bpf.o",
                bytes: b"a",
            },
            EmbeddedArtifact {
                name: "network_filter.bpf.o",
                bytes: b"b",
            },
            EmbeddedArtifact {
                name: "agent-ebpf-sensor-ebpf",
                bytes: b"c",
            },
        ];
        let json = format!(
            r#"{{"schema_version":1,"git_sha":"abc","build_timestamp":"t","artifacts":[
              {{"name":"sys_exec.bpf.o","digest":"{}"}},
              {{"name":"network_filter.bpf.o","digest":"{}"}},
              {{"name":"agent-ebpf-sensor-ebpf","digest":"{}"}}
            ]}}"#,
            sha256_digest(b"a"),
            sha256_digest(b"b"),
            sha256_digest(b"c"),
        );
        let manifest = dir.join("m.json");
        let signature = dir.join("m.sig");
        write(&manifest, json.as_bytes());
        let sig = Ed25519Signer::sign(&sk, json.as_bytes());
        let b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        write(&signature, b64.as_bytes());

        verify_artifacts(&manifest, &signature, &pub_path, &artifacts).expect("ed25519 ok");
    }

    // --- Ed25519 verification semantics -----------------------------------
    // Pinned before the ed25519-dalek 3.x migration: these tests must pass
    // unchanged on both sides of it. The keys are RFC 8032 section 7.1 TEST 1
    // and TEST 2; the TEST 2 signature was additionally reproduced with
    // OpenSSL 3, an independent implementation, so no constant below depends
    // on `ed25519-dalek` itself.

    /// RFC 8032 section 7.1 TEST 1 public key, SPKI PEM.
    const RFC8032_TEST1_PUBLIC_KEY_PEM: &str = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n",
        "-----END PUBLIC KEY-----\n",
    );

    /// RFC 8032 section 7.1 TEST 2 public key, SPKI PEM.
    const RFC8032_TEST2_PUBLIC_KEY_PEM: &str = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAPUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=\n",
        "-----END PUBLIC KEY-----\n",
    );

    /// RFC 8032 section 7.1 TEST 2 signature over the single byte 0x72 (`b"r"`), base64.
    const RFC8032_TEST2_SIGNATURE_B64: &str = concat!(
        "kqAJqfDUyrhyDoILX2QlQKKye1QWUD+Ps3YiI+vbadoIWsHkPhWZbkWPNhPQ8R2M",
        "OHsurrQwKu6wDSkWErsMAA==",
    );

    /// The TEST 2 signature with `S` replaced by `S + L` (L = group order): the same
    /// point equation holds, but the scalar is no longer canonical.
    const RFC8032_TEST2_SIGNATURE_NON_CANONICAL_S_B64: &str = concat!(
        "kqAJqfDUyrhyDoILX2QlQKKye1QWUD+Ps3YiI+vbadr1LbdBWXirxhssLrau6/yg",
        "OHsurrQwKu6wDSkWErsMEA==",
    );

    /// SPKI PEM of the Ed25519 identity point (a small-order public key).
    const SMALL_ORDER_PUBLIC_KEY_PEM: &str = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
        "-----END PUBLIC KEY-----\n",
    );

    /// `R` = identity point, `S` = 0: verifies for every message under the identity
    /// public key with a non-strict verifier, so it is the classic forgery that
    /// `verify_strict` exists to reject.
    const SMALL_ORDER_FORGED_SIGNATURE_B64: &str = concat!(
        "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAA==",
    );

    fn ed25519_verify(
        public_key_pem: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> Result<(), AttestationError> {
        verify_cosign_blob_signature(public_key_pem.as_bytes(), message, signature_b64.as_bytes())
    }

    #[test]
    fn ed25519_rfc8032_test_vector_verifies() {
        ed25519_verify(
            RFC8032_TEST2_PUBLIC_KEY_PEM,
            b"r",
            RFC8032_TEST2_SIGNATURE_B64,
        )
        .expect("RFC 8032 TEST 2 vector must verify");
    }

    #[test]
    fn ed25519_valid_signature_over_other_message_is_rejected() {
        let err = ed25519_verify(
            RFC8032_TEST2_PUBLIC_KEY_PEM,
            b"s",
            RFC8032_TEST2_SIGNATURE_B64,
        )
        .expect_err("message differs from the signed one");
        assert!(
            matches!(err, AttestationError::SignatureInvalid { .. }),
            "got {err}"
        );
    }

    #[test]
    fn ed25519_signature_under_other_key_is_rejected() {
        let err = ed25519_verify(
            RFC8032_TEST1_PUBLIC_KEY_PEM,
            b"r",
            RFC8032_TEST2_SIGNATURE_B64,
        )
        .expect_err("signature was made by a different key");
        assert!(
            matches!(err, AttestationError::SignatureInvalid { .. }),
            "got {err}"
        );
    }

    #[test]
    fn ed25519_wrong_length_signature_is_rejected() {
        // 63 zero bytes: one short of SIGNATURE_LENGTH, valid base64 without padding.
        let short = "A".repeat(84);
        let err = ed25519_verify(RFC8032_TEST2_PUBLIC_KEY_PEM, b"r", &short)
            .expect_err("63-byte signature");
        assert!(
            matches!(
                &err,
                AttestationError::SignatureInvalid { reason } if reason.contains("length")
            ),
            "got {err}"
        );
    }

    #[test]
    fn ed25519_non_canonical_s_signature_is_rejected() {
        let err = ed25519_verify(
            RFC8032_TEST2_PUBLIC_KEY_PEM,
            b"r",
            RFC8032_TEST2_SIGNATURE_NON_CANONICAL_S_B64,
        )
        .expect_err("S + L must not verify");
        assert!(
            matches!(err, AttestationError::SignatureInvalid { .. }),
            "got {err}"
        );
    }

    #[test]
    fn ed25519_small_order_public_key_forgery_is_rejected() {
        // Rejected either while parsing the key or by `verify_strict`; both
        // are fail-closed, and a forged signature must never verify.
        let err = ed25519_verify(
            SMALL_ORDER_PUBLIC_KEY_PEM,
            b"any message at all",
            SMALL_ORDER_FORGED_SIGNATURE_B64,
        )
        .expect_err("small-order key forgery must not verify");
        assert!(
            matches!(
                err,
                AttestationError::SignatureInvalid { .. }
                    | AttestationError::PublicKeyInvalid { .. }
            ),
            "got {err}"
        );
    }

    #[test]
    fn no_skip_env_bypass_is_consulted() {
        // Hypothetical bypass names are never read by production code. Setting
        // them must not change fail-closed behavior at verify_startup.
        let f = Fixture::new();
        fs::remove_file(&f.manifest).unwrap();
        let _guard = StartupEnvGuard::apply(&f.manifest, &f.signature, &f.public_key);
        std::env::set_var("NEUROMESH_SKIP_BYTECODE_ATTESTATION", "1");
        std::env::set_var("NEUROMESH_BYTECODE_ATTESTATION_FAIL_OPEN", "1");
        let err = verify_startup(&f.embedded()).expect_err("must still fail closed");
        assert!(matches!(err, AttestationError::ManifestMissing { .. }));
        std::env::remove_var("NEUROMESH_SKIP_BYTECODE_ATTESTATION");
        std::env::remove_var("NEUROMESH_BYTECODE_ATTESTATION_FAIL_OPEN");
    }

    // --- verify_startup entrypoint × real path env vars -------------------
    // These call verify_startup (same entrypoint as main.rs), not only
    // verify_artifacts. Each of the three path env vars is broken three ways.

    #[test]
    fn verify_startup_succeeds_with_real_path_env_vars() {
        let f = Fixture::new();
        f.verify_startup_via_env()
            .expect("verify_startup must succeed with valid paths via env");
    }

    #[test]
    fn verify_startup_manifest_env_nonexistent_fails_closed() {
        let f = Fixture::new();
        let missing = f.dir.join("does-not-exist-manifest.json");
        let _guard = StartupEnvGuard::apply(&missing, &f.signature, &f.public_key);
        let err = verify_startup(&f.embedded()).expect_err("nonexistent manifest");
        assert!(
            matches!(err, AttestationError::ManifestMissing { .. }),
            "got {err}"
        );
    }

    #[test]
    fn verify_startup_manifest_env_garbage_fails_closed() {
        let f = Fixture::new();
        let garbage = f.dir.join("garbage-manifest.json");
        write(&garbage, b"{this is not valid json!!!!");
        let _guard = StartupEnvGuard::apply(&garbage, &f.signature, &f.public_key);
        let err = verify_startup(&f.embedded()).expect_err("garbage manifest");
        // Signature is checked over raw bytes before JSON parse; garbage bytes
        // with a signature for the real manifest → SignatureInvalid.
        assert!(
            matches!(
                err,
                AttestationError::SignatureInvalid { .. } | AttestationError::ManifestParse { .. }
            ),
            "got {err}"
        );
    }

    #[test]
    fn verify_startup_manifest_env_wrong_valid_file_fails_closed() {
        let mut f = Fixture::new();
        // Well-formed JSON that looks like a Phase 1 manifest, but is not the
        // one matching the signature file still pointed to by SIG_PATH.
        let wrong = f.dir.join("wrong-but-valid-manifest.json");
        f.artifacts[0].1 = b"different-sys-exec-bytes".to_vec();
        write(&wrong, f.manifest_json().as_bytes());
        // Restore embedded bytes to the originals (matched by f.signature).
        f.artifacts[0].1 = b"sys-exec-bytecode-v1".to_vec();
        let _guard = StartupEnvGuard::apply(&wrong, &f.signature, &f.public_key);
        let err = verify_startup(&f.embedded()).expect_err("wrong valid manifest");
        assert!(
            matches!(err, AttestationError::SignatureInvalid { .. }),
            "got {err}"
        );
    }

    #[test]
    fn verify_startup_signature_env_nonexistent_fails_closed() {
        let f = Fixture::new();
        let missing = f.dir.join("does-not-exist.sig");
        let _guard = StartupEnvGuard::apply(&f.manifest, &missing, &f.public_key);
        let err = verify_startup(&f.embedded()).expect_err("nonexistent signature");
        assert!(
            matches!(err, AttestationError::SignatureMissing { .. }),
            "got {err}"
        );
    }

    #[test]
    fn verify_startup_signature_env_garbage_fails_closed() {
        let f = Fixture::new();
        let garbage = f.dir.join("garbage.sig");
        write(&garbage, b"%%%not-valid-base64-signature%%%");
        let _guard = StartupEnvGuard::apply(&f.manifest, &garbage, &f.public_key);
        let err = verify_startup(&f.embedded()).expect_err("garbage signature");
        assert!(
            matches!(err, AttestationError::SignatureInvalid { .. }),
            "got {err}"
        );
    }

    #[test]
    fn verify_startup_signature_env_wrong_valid_file_fails_closed() {
        let f = Fixture::new();
        // Cryptographically valid ECDSA signature over a different message.
        let other =
            br#"{"schema_version":1,"git_sha":"other","build_timestamp":"t","artifacts":[]}"#;
        let sig: EcdsaSignature = P256EcdsaSigner::sign(&f.signing_key, other);
        let wrong = f.dir.join("wrong-but-valid.sig");
        write(
            &wrong,
            base64::engine::general_purpose::STANDARD
                .encode(sig.to_der())
                .as_bytes(),
        );
        let _guard = StartupEnvGuard::apply(&f.manifest, &wrong, &f.public_key);
        let err = verify_startup(&f.embedded()).expect_err("wrong valid signature");
        assert!(
            matches!(err, AttestationError::SignatureInvalid { .. }),
            "got {err}"
        );
    }

    #[test]
    fn verify_startup_pubkey_env_nonexistent_fails_closed() {
        let f = Fixture::new();
        let missing = f.dir.join("does-not-exist.pub");
        let _guard = StartupEnvGuard::apply(&f.manifest, &f.signature, &missing);
        let err = verify_startup(&f.embedded()).expect_err("nonexistent pubkey");
        assert!(
            matches!(err, AttestationError::PublicKeyMissing { .. }),
            "got {err}"
        );
    }

    #[test]
    fn verify_startup_pubkey_env_garbage_fails_closed() {
        let f = Fixture::new();
        let garbage = f.dir.join("garbage.pub");
        write(
            &garbage,
            b"-----BEGIN PUBLIC KEY-----\nnot-a-real-key\n-----END PUBLIC KEY-----\n",
        );
        let _guard = StartupEnvGuard::apply(&f.manifest, &f.signature, &garbage);
        let err = verify_startup(&f.embedded()).expect_err("garbage pubkey");
        assert!(
            matches!(
                err,
                AttestationError::PublicKeyInvalid { .. }
                    | AttestationError::SignatureInvalid { .. }
            ),
            "got {err}"
        );
    }

    #[test]
    fn verify_startup_pubkey_env_wrong_valid_file_fails_closed() {
        let f = Fixture::new();
        // Different valid Cosign-style P-256 PEM (not the signing key).
        let other_key = random_p256_signing_key();
        let wrong_pem = other_key
            .verifying_key()
            .to_public_key_pem(P256LineEnding::LF)
            .expect("pem");
        let wrong = f.dir.join("wrong-but-valid.pub");
        write(&wrong, wrong_pem.as_bytes());
        let _guard = StartupEnvGuard::apply(&f.manifest, &f.signature, &wrong);
        let err = verify_startup(&f.embedded()).expect_err("wrong valid pubkey");
        assert!(
            matches!(err, AttestationError::SignatureInvalid { .. }),
            "got {err}"
        );
    }

    #[test]
    fn verify_startup_manifest_env_wrong_digests_signed_fails_closed() {
        // Alternate "wrong valid file": re-signed manifest with wrong digests
        // (signature verifies; digest compare fails). Exercises DigestMismatch
        // through verify_startup + env paths.
        let mut f = Fixture::new();
        let wrong = f.dir.join("wrong-digests-manifest.json");
        let wrong_sig = f.dir.join("wrong-digests.sig");
        f.artifacts[1].1 = b"network-filter-WRONG".to_vec();
        let wrong_json = f.manifest_json();
        let sig: EcdsaSignature = P256EcdsaSigner::sign(&f.signing_key, wrong_json.as_bytes());
        write(&wrong, wrong_json.as_bytes());
        write(
            &wrong_sig,
            base64::engine::general_purpose::STANDARD
                .encode(sig.to_der())
                .as_bytes(),
        );
        // Restore embedded bytes to originals so digests disagree with wrong manifest.
        f.artifacts[1].1 = b"network-filter-bytecode-v1".to_vec();
        let _guard = StartupEnvGuard::apply(&wrong, &wrong_sig, &f.public_key);
        let err = verify_startup(&f.embedded()).expect_err("digest mismatch via env");
        match err {
            AttestationError::DigestMismatch { name, .. } => {
                assert_eq!(name, "network_filter.bpf.o");
            }
            other => panic!("expected DigestMismatch, got {other}"),
        }
    }
}
