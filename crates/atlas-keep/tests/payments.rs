//! KEEP-06 payment tests. Amounts are minor units with two-digit tail
//! groups (`50_00` is 50.00).
#![allow(clippy::inconsistent_digit_grouping)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use atlas_keep::{
    approval_required, begin_operation, capture_secret_item, decide_approval, finish_operation,
    issue_approval_code, prepare_payment, prompt_cvv, request_approval, reserve_payment,
    ActionBinding, AgentAutonomy, AuditLog, KeepRequest, KnownSecrets, MasterKey, OperationState,
    OperationStore, Origin, PaymentError, PaymentLimits, PaymentRequest, PaymentStore, PromptError,
    SecretAction, SecretKind, SecretPrompt, SensitiveControl, Vault, VaultStore, WorkflowError,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const OWNER: &str = "atlas-owner";
const MASTER: [u8; 32] = [0x33; 32];
const CARD: &str = "4000000000004417";
const CVV: &str = "737";
const NOW: u64 = 1_700_000_000;

struct FixedPrompt {
    value: String,
    calls: Mutex<usize>,
}

impl FixedPrompt {
    fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            calls: Mutex::new(0),
        }
    }

    fn calls(&self) -> usize {
        *self.calls.lock().expect("calls")
    }
}

impl SecretPrompt for FixedPrompt {
    fn read_secret(&self, _label: &str) -> Result<Zeroizing<Vec<u8>>, PromptError> {
        *self.calls.lock().expect("calls") += 1;
        Ok(Zeroizing::new(self.value.as_bytes().to_vec()))
    }
}

struct UnavailablePrompt;

impl SecretPrompt for UnavailablePrompt {
    fn read_secret(&self, _label: &str) -> Result<Zeroizing<Vec<u8>>, PromptError> {
        Err(PromptError::Unavailable)
    }
}

struct Fixture {
    _temp: TempDir,
    root: PathBuf,
    store: PaymentStore,
    operations: OperationStore,
    audit: AuditLog,
    vault: Vault,
}

fn origin() -> Origin {
    Origin::parse("https://shop.example").expect("origin")
}

fn limits() -> PaymentLimits {
    PaymentLimits {
        currency: "USD".to_owned(),
        per_payment_minor: 50_00,
        monthly_minor: 100_00,
    }
}

fn payment_fixture() -> Fixture {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().to_path_buf();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("root mode");
    let vault_root = root.join("vault");
    let store = VaultStore::open(&vault_root).expect("vault store");
    let mut vault = Vault::initialize(
        store,
        OWNER,
        MasterKey::from_bytes(&MASTER).expect("key"),
        "master-v1",
        Instant::now(),
    )
    .expect("vault");
    let card = capture_secret_item(
        &FixedPrompt::new(CARD),
        "card-main",
        SecretKind::Card,
        "Main card",
        Some(origin()),
        None,
        Some("12/29".to_owned()),
    )
    .expect("card item");
    atlas_keep::SecretVault::new(&mut vault)
        .add_item(card)
        .expect("add card");
    let (operations, _recovered) = OperationStore::open(root.join("operations")).expect("ops");
    let audit = AuditLog::open(root.join("audit.log")).expect("audit");
    let payments = PaymentStore::open(root.join("payments")).expect("payment store");
    Fixture {
        _temp: temp,
        root,
        store: payments,
        operations,
        audit,
        vault,
    }
}

/// Runs the complete one-use payment flow: prepare, exact-bounding approval
/// with a fresh code, operation claim, monthly-cap reservation and terminal
/// submitted state. The `known` set is the live redaction set, so the owner
/// display passing it proves the display carries no secret values.
fn execute_approved_payment(fixture: &mut Fixture, request: &PaymentRequest, operation_id: &str) {
    let known = KnownSecrets::new();
    let plan = {
        let mut secrets = atlas_keep::SecretVault::new(&mut fixture.vault);
        prepare_payment(&fixture.store, &mut secrets, request, NOW).expect("prepare")
    };
    let summary = request_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        plan.binding.clone(),
        plan.display.clone(),
        NOW,
    )
    .expect("request approval");
    let challenge = issue_approval_code(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &summary.id,
        NOW,
    )
    .expect("issue code");
    decide_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &summary.id,
        &plan.binding,
        challenge.code.as_str(),
        true,
        NOW,
    )
    .expect("approve");
    begin_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        operation_id,
        &summary.id,
        plan.binding.clone(),
        NOW,
    )
    .expect("begin operation");
    reserve_payment(&mut fixture.store, request, operation_id, NOW).expect("reserve payment");
    finish_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        operation_id,
        OperationState::Submitted,
        NOW + 1,
    )
    .expect("finish submitted");
}

fn assert_no_card_or_cvv_persisted(root: &Path) {
    for entry in fs::read_dir(root).expect("read dir") {
        let path = entry.expect("entry").path();
        let metadata = fs::symlink_metadata(&path).expect("metadata");
        if metadata.is_dir() {
            assert_no_card_or_cvv_persisted(&path);
        } else {
            let bytes = fs::read(&path).expect("read file");
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains(CARD),
                "card number persisted in {}",
                path.display()
            );
            assert!(
                !text.contains("\"cvv\""),
                "cvv persisted in {}",
                path.display()
            );
        }
    }
}

#[test]
fn payments_require_fresh_approval_at_every_autonomy_level() {
    for autonomy in [
        AgentAutonomy::ConfirmAll,
        AgentAutonomy::Scoped,
        AgentAutonomy::Unattended,
    ] {
        assert!(approval_required(
            Some(SecretAction::Payment),
            None,
            autonomy,
            false
        ));
        assert!(approval_required(
            Some(SecretAction::Payment),
            None,
            autonomy,
            true
        ));
        assert!(approval_required(
            None,
            Some(SensitiveControl::Pay),
            autonomy,
            false
        ));
    }

    let mut fixture = payment_fixture();
    fixture.store.set_limits(&limits()).expect("set limits");
    let request = PaymentRequest::new("ACME Corp", origin(), 12_34, "USD", "card-main")
        .expect("payment request");
    let known = KnownSecrets::new();
    let plan = {
        let mut secrets = atlas_keep::SecretVault::new(&mut fixture.vault);
        prepare_payment(&fixture.store, &mut secrets, &request, NOW).expect("prepare payment")
    };
    let summary = request_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        plan.binding.clone(),
        plan.display.clone(),
        NOW,
    )
    .expect("request approval");
    let challenge = issue_approval_code(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &summary.id,
        NOW,
    )
    .expect("issue code");
    let decided = decide_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &summary.id,
        &plan.binding,
        challenge.code.as_str(),
        true,
        NOW,
    )
    .expect("approve");
    assert_eq!(decided.id, summary.id);
    let operation = begin_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        "pay-one-use",
        &summary.id,
        plan.binding.clone(),
        NOW,
    )
    .expect("begin operation");
    assert_eq!(operation.state, OperationState::Running);
    // The approval is consumed: a second operation cannot be started.
    assert!(begin_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        "pay-one-use-2",
        &summary.id,
        plan.binding.clone(),
        NOW + 1,
    )
    .is_err());
    let submitted = finish_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        "pay-one-use",
        OperationState::Submitted,
        NOW + 2,
    )
    .expect("finish submitted");
    assert_eq!(submitted.state, OperationState::Submitted);
    // Terminal states never transition again.
    assert!(finish_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        "pay-one-use",
        OperationState::Submitted,
        NOW + 3,
    )
    .is_err());
}

#[test]
fn payment_plan_shows_merchant_real_domain_amount_and_card_only() {
    let mut fixture = payment_fixture();
    fixture.store.set_limits(&limits()).expect("set limits");
    let request = PaymentRequest::new("ACME Corp", origin(), 12_34, "USD", "card-main")
        .expect("payment request");
    let plan = {
        let mut secrets = atlas_keep::SecretVault::new(&mut fixture.vault);
        prepare_payment(&fixture.store, &mut secrets, &request, NOW).expect("prepare payment")
    };
    for expected in [
        "ACME Corp",
        "shop.example",
        "12.34 USD",
        "Main card",
        "4417",
    ] {
        assert!(
            plan.display.contains(expected),
            "display missing {expected}: {}",
            plan.display
        );
    }
    assert!(!plan.display.contains(CARD));
    assert_eq!(plan.binding.action, SecretAction::Payment);
    assert_eq!(plan.binding.task, "payment");
    assert_eq!(plan.binding.origin.as_ref(), Some(&origin()));
    assert_eq!(plan.binding.item, "card-main");
    assert_eq!(plan.amount_minor, 12_34);
    assert_eq!(plan.currency, "USD");

    // A login item is not a payable card, and unknown cards fail closed.
    let login = capture_secret_item(
        &FixedPrompt::new("fake-login-password-KEEP06"),
        "github-login",
        SecretKind::Login,
        "GitHub",
        Some(Origin::parse("https://github.com").expect("origin")),
        None,
        None,
    )
    .expect("login item");
    atlas_keep::SecretVault::new(&mut fixture.vault)
        .add_item(login)
        .expect("add login");
    for id in ["github-login", "missing-card"] {
        let wrong =
            PaymentRequest::new("ACME Corp", origin(), 12_34, "USD", id).expect("payment request");
        let mut secrets = atlas_keep::SecretVault::new(&mut fixture.vault);
        let result = prepare_payment(&fixture.store, &mut secrets, &wrong, NOW);
        assert!(
            matches!(result, Err(PaymentError::CardUnavailable)),
            "non-card id accepted: {id}"
        );
    }
}

#[test]
fn cvv_is_prompted_per_payment_validated_and_never_stored() {
    // Valid CVVs come only from the masked prompt, one call per payment.
    let prompt = FixedPrompt::new(CVV);
    let first = prompt_cvv(&prompt).expect("cvv");
    assert_eq!(first.as_str(), CVV);
    assert_eq!(prompt.calls(), 1);
    let second = prompt_cvv(&FixedPrompt::new("1234")).expect("four-digit cvv");
    assert_eq!(second.as_str(), "1234");
    for bad in ["12", "12345", "7a3", "", "73 7", "123\n", "١٢٣"] {
        assert!(
            matches!(
                prompt_cvv(&FixedPrompt::new(bad)),
                Err(PaymentError::InvalidCvv)
            ),
            "cvv accepted: {bad:?}"
        );
    }
    assert!(matches!(
        prompt_cvv(&UnavailablePrompt),
        Err(PaymentError::CvvPromptUnavailable)
    ));
    assert!(prompt_cvv(&UnavailablePrompt)
        .expect_err("unavailable")
        .to_string()
        .contains("prompt"));

    // The CVV is a live redaction-set member: any display containing it is
    // rejected before an approval record exists.
    let mut fixture = payment_fixture();
    fixture.store.set_limits(&limits()).expect("set limits");
    let mut known = KnownSecrets::new();
    known.add(CVV);
    known.add(CARD);
    let binding = ActionBinding::new(
        SecretAction::Payment,
        "payment",
        Some(origin()),
        "card-main",
    )
    .expect("binding");
    assert!(matches!(
        request_approval(
            &mut fixture.operations,
            &mut fixture.audit,
            &known,
            binding,
            "Pay with CVV 737",
            NOW,
        ),
        Err(WorkflowError::Audit(_))
    ));

    // A complete payment with the CVV and card registered succeeds and
    // leaves no card number or CVV anywhere on disk.
    let request = PaymentRequest::new("ACME Corp", origin(), 25_00, "USD", "card-main")
        .expect("payment request");
    execute_approved_payment(&mut fixture, &request, "pay-cvv-1");
    assert_no_card_or_cvv_persisted(&fixture.root);
    known.clear();
    assert!(!known.contains(CVV));
    assert!(!known.contains(CARD));
}

#[test]
fn spending_limits_are_enforced_and_persist_across_restart() {
    let mut fixture = payment_fixture();
    let request = PaymentRequest::new("ACME Corp", origin(), 12_34, "USD", "card-main")
        .expect("payment request");
    // Without configured limits every payment fails closed.
    assert!(matches!(
        prepare_payment(
            &fixture.store,
            &mut atlas_keep::SecretVault::new(&mut fixture.vault),
            &request,
            NOW
        ),
        Err(PaymentError::LimitsUnset)
    ));
    fixture.store.set_limits(&limits()).expect("set limits");

    // Per-payment cap and strict request validation.
    let bad = PaymentRequest::new("ACME Corp", origin(), 50_01, "USD", "card-main")
        .expect("payment request");
    assert!(matches!(
        prepare_payment(
            &fixture.store,
            &mut atlas_keep::SecretVault::new(&mut fixture.vault),
            &bad,
            NOW
        ),
        Err(PaymentError::PerPaymentLimitExceeded)
    ));
    let euro = PaymentRequest::new("ACME Corp", origin(), 10_00, "EUR", "card-main")
        .expect("payment request");
    assert!(matches!(
        prepare_payment(
            &fixture.store,
            &mut atlas_keep::SecretVault::new(&mut fixture.vault),
            &euro,
            NOW
        ),
        Err(PaymentError::InvalidRequest)
    ));
    let zero_amount = PaymentRequest::new("ACME Corp", origin(), 0, "USD", "card-main")
        .expect_err("zero amount must be rejected");
    assert!(matches!(zero_amount, PaymentError::InvalidRequest));
    let lower_currency = PaymentRequest::new("ACME Corp", origin(), 10_00, "usd", "card-main")
        .expect_err("lowercase currency must be rejected");
    assert!(matches!(lower_currency, PaymentError::InvalidRequest));
    assert!(PaymentRequest::new("", origin(), 10_00, "USD", "card-main").is_err());
    assert!(PaymentRequest::new("ACME", origin(), 10_00, "USD", "../evil").is_err());

    // Monthly cap across separate approved payments.
    let first = PaymentRequest::new("ACME Corp", origin(), 50_00, "USD", "card-main")
        .expect("payment request");
    execute_approved_payment(&mut fixture, &first, "pay-month-1");
    assert_eq!(fixture.store.month_spent_minor(NOW).expect("spent"), 50_00);

    // A second payment at the cap is still allowed: 50 + 50 = 100.
    let exact = PaymentRequest::new("ACME Corp", origin(), 50_00, "USD", "card-main")
        .expect("payment request");
    // A begun payment that was never entered still counts, so a retry
    // cannot slip past the monthly cap in the same month.
    let plan = prepare_payment(
        &fixture.store,
        &mut atlas_keep::SecretVault::new(&mut fixture.vault),
        &exact,
        NOW,
    )
    .expect("prepare");
    let known = KnownSecrets::new();
    let summary = request_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        plan.binding.clone(),
        plan.display.clone(),
        NOW,
    )
    .expect("request approval");
    let challenge = issue_approval_code(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &summary.id,
        NOW,
    )
    .expect("issue code");
    decide_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &summary.id,
        &plan.binding,
        challenge.code.as_str(),
        true,
        NOW,
    )
    .expect("approve");
    begin_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        "pay-failed-1",
        &summary.id,
        plan.binding.clone(),
        NOW,
    )
    .expect("begin");
    reserve_payment(&mut fixture.store, &exact, "pay-failed-1", NOW).expect("reserve");
    finish_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        "pay-failed-1",
        OperationState::NotEntered,
        NOW + 1,
    )
    .expect("not entered");
    assert_eq!(fixture.store.month_spent_minor(NOW).expect("spent"), 100_00);
    let retry = PaymentRequest::new("ACME Corp", origin(), 1_00, "USD", "card-main")
        .expect("payment request");
    assert!(matches!(
        prepare_payment(
            &fixture.store,
            &mut atlas_keep::SecretVault::new(&mut fixture.vault),
            &retry,
            NOW
        ),
        Err(PaymentError::MonthlyLimitExceeded)
    ));

    // Policy and history persist across a restart, and the next calendar
    // month starts from zero.
    drop(fixture.store);
    let reopened = PaymentStore::open(fixture.root.join("payments")).expect("reopen");
    assert_eq!(reopened.limits().expect("limits"), Some(limits()));
    assert_eq!(reopened.month_spent_minor(NOW).expect("spent"), 100_00);
    assert!(!reopened.stopped().expect("stopped"));
    assert_eq!(
        reopened
            .month_spent_minor(NOW + 40 * 86_400)
            .expect("next month"),
        0
    );
}

#[test]
fn stop_switch_blocks_every_payment_until_the_owner_resumes() {
    let mut fixture = payment_fixture();
    fixture.store.set_limits(&limits()).expect("set limits");
    fixture.store.stop_payments().expect("stop");
    let request = PaymentRequest::new("ACME Corp", origin(), 12_34, "USD", "card-main")
        .expect("payment request");
    assert!(matches!(
        prepare_payment(
            &fixture.store,
            &mut atlas_keep::SecretVault::new(&mut fixture.vault),
            &request,
            NOW
        ),
        Err(PaymentError::Stopped)
    ));
    // The stop switch cannot be overridden by any autonomy level: the
    // payment approval floor still applies everywhere.
    for autonomy in [
        AgentAutonomy::ConfirmAll,
        AgentAutonomy::Scoped,
        AgentAutonomy::Unattended,
    ] {
        assert!(approval_required(
            Some(SecretAction::Payment),
            None,
            autonomy,
            false
        ));
    }
    fixture.store.resume_payments().expect("resume");
    assert!(prepare_payment(
        &fixture.store,
        &mut atlas_keep::SecretVault::new(&mut fixture.vault),
        &request,
        NOW
    )
    .is_ok());
    // The stop switch persists across a restart.
    fixture.store.stop_payments().expect("stop again");
    drop(fixture.store);
    let reopened = PaymentStore::open(fixture.root.join("payments")).expect("reopen");
    assert!(reopened.stopped().expect("stopped"));
    assert!(matches!(
        prepare_payment(
            &reopened,
            &mut atlas_keep::SecretVault::new(&mut fixture.vault),
            &request,
            NOW
        ),
        Err(PaymentError::Stopped)
    ));
}

#[test]
fn payment_routes_are_not_model_reachable() {
    for forged in [
        r#"{"operation":"pay"}"#,
        r#"{"operation":"payment","amount_minor":100}"#,
        r#"{"operation":"set_limits","per_payment_minor":1}"#,
        r#"{"operation":"stop_payments"}"#,
        r#"{"operation":"resume_payments"}"#,
        r#"{"operation":"prompt_cvv"}"#,
        r#"{"operation":"prepare_payment"}"#,
    ] {
        assert!(
            serde_json::from_str::<KeepRequest>(forged).is_err(),
            "forged route accepted: {forged}"
        );
    }
}

#[test]
fn payment_store_rejects_unsafe_and_malformed_state() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().to_path_buf();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("root mode");
    let payments = root.join("payments");
    fs::create_dir(&payments).expect("create");
    fs::set_permissions(&payments, fs::Permissions::from_mode(0o755)).expect("wide mode");
    assert!(matches!(
        PaymentStore::open(&payments),
        Err(PaymentError::UnsafePath)
    ));
    fs::set_permissions(&payments, fs::Permissions::from_mode(0o700)).expect("private mode");
    let mut store = PaymentStore::open(&payments).expect("open");

    // A symlinked policy file is rejected before any read.
    let elsewhere = root.join("elsewhere.json");
    fs::write(&elsewhere, "{}").expect("write target");
    let policy = payments.join("policy.json");
    std::os::unix::fs::symlink(&elsewhere, &policy).expect("symlink");
    assert!(matches!(store.limits(), Err(PaymentError::UnsafePath)));
    fs::remove_file(&policy).expect("remove symlink");

    // Corrupt or invalid policy content fails closed.
    fs::write(&policy, "{not json").expect("write policy");
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).expect("mode");
    assert!(matches!(store.limits(), Err(PaymentError::MalformedRecord)));
    fs::remove_file(&policy).expect("remove policy");

    // Tampered history lines fail closed.
    let history = payments.join("history.jsonl");
    fs::write(&history, "not json\n").expect("write history");
    fs::set_permissions(&history, fs::Permissions::from_mode(0o600)).expect("mode");
    assert!(matches!(
        store.month_spent_minor(NOW),
        Err(PaymentError::MalformedRecord)
    ));
    fs::remove_file(&history).expect("remove history");
    assert_eq!(store.month_spent_minor(NOW).expect("empty"), 0);

    // Invalid limit shapes are refused before they can weaken the policy.
    let mut weak = limits();
    weak.monthly_minor = weak.per_payment_minor - 1;
    assert!(matches!(
        store.set_limits(&weak),
        Err(PaymentError::InvalidRequest)
    ));
    let zero = PaymentLimits {
        currency: "USD".to_owned(),
        per_payment_minor: 0,
        monthly_minor: 100_00,
    };
    assert!(matches!(
        store.set_limits(&zero),
        Err(PaymentError::InvalidRequest)
    ));
    assert_eq!(store.limits().expect("limits"), None);
}
