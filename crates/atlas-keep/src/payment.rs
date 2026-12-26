//! Persistent payment policy and one-use approved payment flow.
//!
//! Amounts are minor units and use two-digit tail groups (`50_00` is 50.00),
//! which clippy's digit-grouping lint misreads as inconsistent grouping.
#![allow(clippy::inconsistent_digit_grouping)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use nix::unistd::geteuid;

use crate::{ActionBinding, Origin, SecretAction, SecretKind, SecretPrompt, SecretVault};

const POLICY_FILE: &str = "policy.json";
const HISTORY_FILE: &str = "history.jsonl";
const POLICY_VERSION: u8 = 1;
const MAX_POLICY_BYTES: u64 = 64 * 1024;
const MAX_HISTORY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_HISTORY_LINE_BYTES: usize = 4 * 1024;
const MAX_AMOUNT_MINOR: u64 = 1_000_000_00;
const MAX_MERCHANT_BYTES: usize = 128;
const MAX_ID_BYTES: usize = 64;

#[derive(Debug, Error)]
pub enum PaymentError {
    #[error("payment store I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Secret(#[from] crate::SecretError),
    #[error("payment store directory or file is not private")]
    UnsafePath,
    #[error("payment request or policy field is invalid")]
    InvalidRequest,
    #[error("spending limits are not configured; the owner must set them first")]
    LimitsUnset,
    #[error("payment exceeds the per-payment spending limit")]
    PerPaymentLimitExceeded,
    #[error("payment exceeds the monthly spending limit")]
    MonthlyLimitExceeded,
    #[error("payments are stopped by the owner stop switch")]
    Stopped,
    #[error("card was not found or is not a payment card")]
    CardUnavailable,
    #[error("payment record is malformed")]
    MalformedRecord,
    #[error("CVV prompt is unavailable")]
    CvvPromptUnavailable,
    #[error("CVV must be 3 or 4 digits and is read only from the owner prompt")]
    InvalidCvv,
}

/// Owner-configured spending policy for one currency. Payments in any other
/// currency are refused so limits can never be bypassed by switching
/// currencies. All amounts are minor units (cents).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentLimits {
    pub currency: String,
    pub per_payment_minor: u64,
    pub monthly_minor: u64,
}

impl PaymentLimits {
    pub fn validate(&self) -> Result<(), PaymentError> {
        if !is_currency(&self.currency)
            || self.per_payment_minor == 0
            || self.per_payment_minor > MAX_AMOUNT_MINOR
            || self.monthly_minor == 0
            || self.monthly_minor > MAX_AMOUNT_MINOR
            || self.monthly_minor < self.per_payment_minor
        {
            return Err(PaymentError::InvalidRequest);
        }
        Ok(())
    }
}

/// One checkout request. `origin` is the real verified browser origin of the
/// payment page, never a merchant- or model-supplied domain string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentRequest {
    merchant: String,
    origin: Origin,
    amount_minor: u64,
    currency: String,
    card_id: String,
}

impl PaymentRequest {
    pub fn new(
        merchant: impl Into<String>,
        origin: Origin,
        amount_minor: u64,
        currency: impl Into<String>,
        card_id: impl Into<String>,
    ) -> Result<Self, PaymentError> {
        let request = Self {
            merchant: merchant.into(),
            origin,
            amount_minor,
            currency: currency.into(),
            card_id: card_id.into(),
        };
        request.validate()?;
        Ok(request)
    }

    pub fn merchant(&self) -> &str {
        &self.merchant
    }

    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    pub fn amount_minor(&self) -> u64 {
        self.amount_minor
    }

    pub fn currency(&self) -> &str {
        &self.currency
    }

    pub fn card_id(&self) -> &str {
        &self.card_id
    }

    /// Two-decimal display form, e.g. `12.34 USD`.
    pub fn amount_display(&self) -> String {
        format_amount(self.amount_minor, &self.currency)
    }

    fn validate(&self) -> Result<(), PaymentError> {
        if self.merchant.is_empty()
            || self.merchant.len() > MAX_MERCHANT_BYTES
            || self.merchant.chars().any(char::is_control)
            || self.amount_minor == 0
            || self.amount_minor > MAX_AMOUNT_MINOR
            || !is_currency(&self.currency)
            || !is_store_id(&self.card_id)
        {
            return Err(PaymentError::InvalidRequest);
        }
        Ok(())
    }
}

/// Value-free record of a payment that was approved and begun. Amounts,
/// origins and card references are not secret values; no CVV, card number or
/// cardholder data is ever stored here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentEntry {
    pub operation_id: String,
    pub amount_minor: u64,
    pub currency: String,
    pub origin: Origin,
    pub card_id: String,
    pub at: u64,
}

impl PaymentEntry {
    pub fn validate(&self) -> Result<(), PaymentError> {
        if !is_store_id(&self.operation_id)
            || self.amount_minor == 0
            || self.amount_minor > MAX_AMOUNT_MINOR
            || !is_currency(&self.currency)
            || !is_store_id(&self.card_id)
            || self.at == 0
        {
            return Err(PaymentError::MalformedRecord);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPolicy {
    version: u8,
    stopped: bool,
    limits: Option<StoredLimits>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredLimits {
    currency: String,
    per_payment_minor: u64,
    monthly_minor: u64,
}

impl From<&PaymentLimits> for StoredLimits {
    fn from(limits: &PaymentLimits) -> Self {
        Self {
            currency: limits.currency.clone(),
            per_payment_minor: limits.per_payment_minor,
            monthly_minor: limits.monthly_minor,
        }
    }
}

impl From<&StoredLimits> for PaymentLimits {
    fn from(limits: &StoredLimits) -> Self {
        Self {
            currency: limits.currency.clone(),
            per_payment_minor: limits.per_payment_minor,
            monthly_minor: limits.monthly_minor,
        }
    }
}

/// Persistent payment policy (limits and the stop switch) plus the value-free
/// payment history used to enforce the monthly cap. All files are UID-owned
/// 0600 inside a 0700 directory, written atomically or appended with
/// `O_NOFOLLOW`, and validated on every read.
pub struct PaymentStore {
    root: PathBuf,
}

impl PaymentStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, PaymentError> {
        let root = root.as_ref().to_path_buf();
        ensure_private_dir(&root)?;
        Ok(Self { root })
    }

    pub fn limits(&self) -> Result<Option<PaymentLimits>, PaymentError> {
        let policy = self.load_policy()?;
        Ok(policy.limits.map(|limits| PaymentLimits::from(&limits)))
    }

    /// Owner-only: installs the spending policy. Not reachable through the
    /// model-facing socket.
    pub fn set_limits(&mut self, limits: &PaymentLimits) -> Result<(), PaymentError> {
        limits.validate()?;
        let mut policy = self.load_policy()?;
        policy.limits = Some(StoredLimits::from(limits));
        self.save_policy(&policy)
    }

    pub fn stopped(&self) -> Result<bool, PaymentError> {
        Ok(self.load_policy()?.stopped)
    }

    /// Owner-only stop switch: every payment request fails closed until the
    /// owner explicitly resumes payments.
    pub fn stop_payments(&mut self) -> Result<(), PaymentError> {
        let mut policy = self.load_policy()?;
        policy.stopped = true;
        self.save_policy(&policy)
    }

    /// Owner-only: clears the stop switch. Model-facing code has no path to
    /// this state.
    pub fn resume_payments(&mut self) -> Result<(), PaymentError> {
        let mut policy = self.load_policy()?;
        policy.stopped = false;
        self.save_policy(&policy)
    }

    /// Sum of every payment reserved in the same calendar month as `now`.
    pub fn month_spent_minor(&self, now: u64) -> Result<u64, PaymentError> {
        let current_month = month_index(now);
        let mut spent = 0_u64;
        for entry in self.load_history()? {
            if month_index(entry.at) == current_month {
                spent = spent.saturating_add(entry.amount_minor);
            }
        }
        Ok(spent)
    }

    /// Records an approved, begun payment against the monthly cap. Called
    /// after the one-use operation is claimed and before any browser or
    /// secret is touched; a payment that later fails or is cancelled still
    /// counts, so a retried payment can never slip past the monthly limit.
    pub fn record_payment(&mut self, entry: &PaymentEntry) -> Result<(), PaymentError> {
        entry.validate()?;
        let history = self.history_path();
        if let Ok(metadata) = fs::symlink_metadata(&history) {
            validate_private_file(&metadata)?;
        }
        let line = serde_json::to_vec(entry).map_err(|_| PaymentError::MalformedRecord)?;
        if line.len() > MAX_HISTORY_LINE_BYTES {
            return Err(PaymentError::MalformedRecord);
        }
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&history)?;
        let mut file = file;
        file.write_all(&line)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }

    fn policy_path(&self) -> PathBuf {
        self.root.join(POLICY_FILE)
    }

    fn history_path(&self) -> PathBuf {
        self.root.join(HISTORY_FILE)
    }

    fn load_policy(&self) -> Result<StoredPolicy, PaymentError> {
        let path = self.policy_path();
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            validate_private_file(&metadata)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path);
        let file = match file {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(StoredPolicy {
                    version: POLICY_VERSION,
                    stopped: false,
                    limits: None,
                });
            }
            Err(error) => return Err(PaymentError::Io(error)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_POLICY_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(PaymentError::MalformedRecord);
        }
        let policy: StoredPolicy =
            serde_json::from_slice(&bytes).map_err(|_| PaymentError::MalformedRecord)?;
        if policy.version != POLICY_VERSION {
            return Err(PaymentError::MalformedRecord);
        }
        if let Some(limits) = &policy.limits {
            if PaymentLimits::from(limits).validate().is_err() {
                return Err(PaymentError::MalformedRecord);
            }
        }
        Ok(policy)
    }

    fn save_policy(&self, policy: &StoredPolicy) -> Result<(), PaymentError> {
        let bytes = serde_json::to_vec(policy).map_err(|_| PaymentError::MalformedRecord)?;
        if bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(PaymentError::MalformedRecord);
        }
        atomic_write(&self.policy_path(), &bytes)
    }

    fn load_history(&self) -> Result<Vec<PaymentEntry>, PaymentError> {
        let path = self.history_path();
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            validate_private_file(&metadata)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path);
        let file = match file {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(PaymentError::Io(error)),
        };
        let mut reader = BufReader::new(file);
        let mut consumed = 0_u64;
        let mut entries = Vec::new();
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = reader.read_until(b'\n', &mut line)?;
            if read == 0 {
                break;
            }
            consumed += read as u64;
            if consumed > MAX_HISTORY_BYTES || line.len() > MAX_HISTORY_LINE_BYTES {
                return Err(PaymentError::MalformedRecord);
            }
            let trimmed = trim_end_newline(&line);
            if trimmed.is_empty() {
                return Err(PaymentError::MalformedRecord);
            }
            let entry: PaymentEntry =
                serde_json::from_slice(trimmed).map_err(|_| PaymentError::MalformedRecord)?;
            entry.validate()?;
            entries.push(entry);
        }
        Ok(entries)
    }
}

/// What the owner approves for one payment: the exact binding plus the full
/// plain-language description. `display` is owner-facing and therefore may
/// contain the merchant, the real verified domain, the amount and the card
/// label with its last four digits — never the card number or CVV.
pub struct PaymentPlan {
    pub binding: ActionBinding,
    pub display: String,
    pub amount_minor: u64,
    pub currency: String,
}

/// Validates a payment against the stop switch, the spending limits and the
/// stored card, and produces the exact approval binding and owner display.
/// This allocates nothing and touches no browser; the caller still has to
/// run the one-use approval workflow before anything is entered.
pub fn prepare_payment(
    store: &PaymentStore,
    secrets: &mut SecretVault<'_>,
    request: &PaymentRequest,
    now: u64,
) -> Result<PaymentPlan, PaymentError> {
    if store.stopped()? {
        return Err(PaymentError::Stopped);
    }
    let Some(limits) = store.limits()? else {
        return Err(PaymentError::LimitsUnset);
    };
    if request.currency != limits.currency {
        return Err(PaymentError::InvalidRequest);
    }
    if request.amount_minor > limits.per_payment_minor {
        return Err(PaymentError::PerPaymentLimitExceeded);
    }
    let spent = store.month_spent_minor(now)?;
    if spent.saturating_add(request.amount_minor) > limits.monthly_minor {
        return Err(PaymentError::MonthlyLimitExceeded);
    }
    let reference = secrets
        .list_refs()?
        .into_iter()
        .find(|reference| reference.id == request.card_id)
        .ok_or(PaymentError::CardUnavailable)?;
    if reference.kind != SecretKind::Card {
        return Err(PaymentError::CardUnavailable);
    }
    let last4 = reference.card_last4.as_deref().unwrap_or("????");
    let display = format!(
        "Pay {} ({}) {} with {} (card ending {})",
        request.merchant,
        request.origin.as_str(),
        request.amount_display(),
        reference.label,
        last4
    );
    let binding = ActionBinding::new(
        SecretAction::Payment,
        "payment",
        Some(request.origin().clone()),
        request.card_id().to_owned(),
    )
    .map_err(|_| PaymentError::InvalidRequest)?;
    Ok(PaymentPlan {
        binding,
        display,
        amount_minor: request.amount_minor,
        currency: request.currency.clone(),
    })
}

/// Reserves an approved, begun payment against the monthly cap. Called after
/// `begin_operation` claimed the one-use operation id and before any browser
/// or secret access; failed or cancelled payments still count so retries
/// cannot bypass the monthly limit.
pub fn reserve_payment(
    store: &mut PaymentStore,
    request: &PaymentRequest,
    operation_id: &str,
    now: u64,
) -> Result<(), PaymentError> {
    let entry = PaymentEntry {
        operation_id: operation_id.to_owned(),
        amount_minor: request.amount_minor(),
        currency: request.currency().to_owned(),
        origin: request.origin().clone(),
        card_id: request.card_id().to_owned(),
        at: now,
    };
    store.record_payment(&entry)
}

/// Reads the card CVV from the owner's masked prompt for exactly one
/// payment. The value is validated in a zeroizing buffer and never stored,
/// serialized, logged or spoken; there is no path that persists it. Callers
/// must register it in `KnownSecrets` while it is typed into the page and
/// drop it immediately after entry.
pub fn prompt_cvv(prompt: &impl SecretPrompt) -> Result<Zeroizing<String>, PaymentError> {
    let bytes: Zeroizing<Vec<u8>> = prompt
        .read_secret("Card CVV")
        .map_err(|_| PaymentError::CvvPromptUnavailable)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| PaymentError::InvalidCvv)?;
    if !matches!(text.len(), 3 | 4) || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(PaymentError::InvalidCvv);
    }
    Ok(Zeroizing::new(text.to_owned()))
}

fn format_amount(amount_minor: u64, currency: &str) -> String {
    format!(
        "{}.{:02} {}",
        amount_minor / 100,
        amount_minor % 100,
        currency
    )
}

fn is_currency(code: &str) -> bool {
    code.len() == 3 && code.bytes().all(|byte| byte.is_ascii_uppercase())
}

fn is_store_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Calendar month index (year*12 + month-1) from Unix seconds.
fn month_index(unix_secs: u64) -> u64 {
    let days = (unix_secs / 86_400) as i64;
    let (year, month) = civil_month(days);
    year as u64 * 12 + month as u64 - 1
}

/// Howard Hinnant's civil-from-days algorithm reduced to year and month.
fn civil_month(days_since_epoch: i64) -> (i64, i64) {
    let shifted = days_since_epoch + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_pattern = (5 * day_of_year + 2) / 153;
    let month = if month_pattern < 10 {
        month_pattern + 3
    } else {
        month_pattern - 9
    };
    (if month <= 2 { year + 1 } else { year }, month)
}

fn trim_end_newline(mut bytes: &[u8]) -> &[u8] {
    if bytes.last() == Some(&b'\n') {
        bytes = &bytes[..bytes.len() - 1];
    }
    if bytes.last() == Some(&b'\r') {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn ensure_private_dir(path: &Path) -> Result<(), PaymentError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_dir(&metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(path)?;
            validate_private_dir(&fs::symlink_metadata(path)?)
        }
        Err(error) => Err(PaymentError::Io(error)),
    }
}

fn validate_private_dir(metadata: &fs::Metadata) -> Result<(), PaymentError> {
    if !metadata.file_type().is_dir()
        || metadata.uid() != geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(PaymentError::UnsafePath);
    }
    Ok(())
}

fn validate_private_file(metadata: &fs::Metadata) -> Result<(), PaymentError> {
    if !metadata.file_type().is_file()
        || metadata.uid() != geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(PaymentError::UnsafePath);
    }
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), PaymentError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        validate_private_file(&metadata)?;
    }
    let temporary = path.with_file_name(format!(".tmp-{}", random_suffix()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(PaymentError::Io(error));
    }
    drop(file);
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(PaymentError::Io(error));
    }
    File::open(path.parent().unwrap_or(path))?.sync_all()?;
    Ok(())
}

fn random_suffix() -> Result<String, PaymentError> {
    use ring::rand::SecureRandom;
    let mut bytes = [0_u8; 12];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| PaymentError::Io(io::Error::other("secure random unavailable")))?;
    Ok(bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>())
}
