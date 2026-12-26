use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use atlas_keep::{
    begin_operation, capture_secret_item, decide_approval, finish_operation, issue_approval_code,
    request_approval, ActionBinding, AgentAutonomy, AuditLog, AuditOutcome, AuditRecord,
    AuditRoute, KeepClient, KeepRequest, KnownSecrets, LockReason, MasterKey, OperationError,
    OperationState, OperationStore, Origin, PromptError, SecretAction, SecretError, SecretItem,
    SecretKind, SecretPrompt, SecretVault, SensitiveControl, Vault, VaultContext,
    VaultSessionError, VaultStore, WorkflowError, MASTER_KEY_CREDENTIAL_NAME,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const MASTER: [u8; 32] = [0x5a; 32];
const OWNER: &str = "atlas-owner";

fn bind_action(
    action: SecretAction,
    task: &str,
    origin: Option<&str>,
    item: &str,
) -> ActionBinding {
    ActionBinding::new(
        action,
        task,
        origin.map(|value| Origin::parse(value).expect("origin")),
        item,
    )
    .expect("binding")
}

struct FixedPrompt(String);

impl SecretPrompt for FixedPrompt {
    fn read_secret(&self, _label: &str) -> Result<Zeroizing<Vec<u8>>, PromptError> {
        Ok(Zeroizing::new(self.0.as_bytes().to_vec()))
    }
}

#[allow(clippy::too_many_arguments)]
fn prompted_item(
    value: &str,
    id: impl Into<String>,
    kind: SecretKind,
    label: impl Into<String>,
    origin: Option<Origin>,
    username: Option<String>,
    expiry: Option<String>,
) -> SecretItem {
    capture_secret_item(
        &FixedPrompt(value.to_owned()),
        id,
        kind,
        label,
        origin,
        username,
        expiry,
    )
    .expect("captured item")
}

struct StoreFixture {
    _temp: TempDir,
    root: PathBuf,
    state: PathBuf,
    operations: OperationStore,
    audit: AuditLog,
}

impl StoreFixture {
    fn new() -> Self {
        let temp = TempDir::new().expect("temp");
        let root = temp.path().join("operations");
        let state = temp.path().join("state");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&state)
            .expect("state dir");
        let (operations, _) = OperationStore::open(&root).expect("operation store");
        let audit = AuditLog::open(state.join("audit.log")).expect("audit log");
        Self {
            _temp: temp,
            root,
            state,
            operations,
            audit,
        }
    }

    fn audit_path(&self) -> PathBuf {
        self.state.join("audit.log")
    }
}

#[test]
fn typed_secret_requests_are_closed_and_have_no_get_secret() {
    assert_eq!(
        serde_json::from_str::<KeepRequest>(r#"{"operation":"list_refs"}"#).expect("list"),
        KeepRequest::ListRefs
    );
    assert_eq!(
        serde_json::from_str::<KeepRequest>(r#"{"operation":"status"}"#).expect("status"),
        KeepRequest::Status
    );
    assert_eq!(
        serde_json::from_str::<KeepRequest>(
            r#"{"operation":"operation_status","operation_id":"op-1"}"#
        )
        .expect("operation status"),
        KeepRequest::OperationStatus {
            operation_id: "op-1".to_owned()
        }
    );
    for forged in [
        r#"{"operation":"get_secret"}"#,
        r#"{"operation":"reveal_secret","item":"login-1"}"#,
        r#"{"operation":"unlock","passphrase":"x"}"#,
        r#"{"operation":"status","extra":true}"#,
        r#"{"operation":"operation_status"}"#,
    ] {
        assert!(
            serde_json::from_str::<KeepRequest>(forged).is_err(),
            "forged request accepted: {forged}"
        );
    }

    let actions = [
        (SecretAction::OpenSession, "open_session"),
        (SecretAction::FillLogin, "fill_login"),
        (SecretAction::FillOtp, "fill_otp"),
        (SecretAction::FillCard, "fill_card"),
        (SecretAction::SshSign, "ssh_sign"),
        (SecretAction::RunWithSecret, "run_with_secret"),
        (SecretAction::Payment, "payment"),
        (SecretAction::SensitiveClick, "sensitive_click"),
    ];
    let mut names = Vec::new();
    for (action, expected) in actions {
        assert_eq!(serde_json::to_value(action).expect("serialize"), expected);
        names.push(expected);
    }
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 8);
    for forbidden in [
        r#""get_secret""#,
        r#""reveal""#,
        r#""read_secret""#,
        r#""export""#,
    ] {
        assert!(serde_json::from_str::<SecretAction>(forbidden).is_err());
    }
    assert!(serde_json::from_str::<SecretAction>(r#""list_refs""#).is_err());

    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    let now = Instant::now();
    let store = VaultStore::open(&root).expect("vault store");
    let mut vault = Vault::initialize(
        store,
        OWNER,
        MasterKey::from_bytes(&MASTER).expect("key"),
        "master-v1",
        now,
    )
    .expect("init vault");
    let origin = Origin::parse("https://github.com").expect("origin");
    let mut secrets = SecretVault::new(&mut vault);
    let item = prompted_item(
        "KEEP-SECRET-MARKER-12345",
        "github-login",
        SecretKind::Login,
        "GitHub login",
        Some(origin.clone()),
        Some("titan-user-name".to_owned()),
        None,
    );
    let reference = secrets.add_item(item).expect("add item");
    assert_eq!(reference.id, "github-login");
    assert_eq!(reference.label, "GitHub login");
    let debug_ref = format!("{reference:?}");
    assert!(!debug_ref.contains("KEEP-SECRET-MARKER-12345"));
    assert!(!debug_ref.contains("titan-user-name"));
    let json = serde_json::to_string(&reference).expect("ref json");
    assert!(!json.contains("KEEP-SECRET-MARKER-12345"));
    assert!(!json.contains("titan-user-name"));
    assert!(!json.contains("secret"));

    let listed = secrets.list_refs().expect("list refs");
    let listed_json = serde_json::to_string(&listed).expect("listed json");
    assert!(!listed_json.contains("KEEP-SECRET-MARKER-12345"));
    assert!(!listed_json.contains("titan-user-name"));
    assert!(listed_json.contains("github-login"));

    let loaded = secrets.load_item("github-login").expect("load item");
    assert_eq!(loaded.secret_str(), "KEEP-SECRET-MARKER-12345");
    assert_eq!(loaded.username(), Some("titan-user-name"));
    let debug_item = format!("{loaded:?}");
    assert!(!debug_item.contains("KEEP-SECRET-MARKER-12345"));
    assert!(debug_item.contains("[REDACTED]"));
    drop(loaded);

    let card = prompted_item(
        "4111111111114417",
        "card-main",
        SecretKind::Card,
        "Main card",
        Some(Origin::parse("https://shop.example").expect("shop")),
        None,
        Some("12/29".to_owned()),
    );
    let card_ref = secrets.add_item(card).expect("add card");
    assert_eq!(card_ref.card_last4.as_deref(), Some("4417"));
    let card_json = serde_json::to_string(&card_ref).expect("card json");
    assert!(!card_json.contains("4111111111114417"));
    assert!(!card_json.contains("411111111111"));
    assert!(card_json.contains("4417"));

    assert!(matches!(
        secrets.add_item(prompted_item(
            "other",
            "github-login",
            SecretKind::Login,
            "duplicate",
            Some(origin),
            None,
            None,
        )),
        Err(SecretError::DuplicateItem)
    ));
    assert!(matches!(
        secrets.load_item("missing-item"),
        Err(SecretError::NotFound)
    ));

    vault.lock(LockReason::Manual);
    assert!(matches!(
        SecretVault::new(&mut vault).list_refs(),
        Err(SecretError::Vault(VaultSessionError::Locked))
    ));
    drop(vault);

    let mut found_plaintext = Vec::new();
    visit_files(&root, &mut |path, bytes| {
        if bytes
            .windows(b"KEEP-SECRET-MARKER-12345".len())
            .any(|window| window == b"KEEP-SECRET-MARKER-12345")
            || bytes
                .windows(b"4111111111114417".len())
                .any(|window| window == b"4111111111114417")
        {
            found_plaintext.push(path.to_path_buf());
        }
    });
    assert!(
        found_plaintext.is_empty(),
        "plaintext secret found in vault files: {found_plaintext:?}"
    );
}

#[test]
fn origin_matching_is_exact_with_limited_root_www_equivalence() {
    let github = Origin::parse("https://github.com").expect("origin");
    assert_eq!(github.as_str(), "https://github.com");
    assert!(Origin::parse("https://www.github.com")
        .expect("www")
        .matches(&github));
    assert!(github
        .validate_url("https://www.github.com/login?next=1")
        .is_ok());
    for rejected in [
        "https://github.com.evil.test",
        "https://github.co",
        "https://g1thub.com",
        "http://github.com",
        "https://github.com:444",
        "https://sub.github.com",
        "https://github.com@evil.example",
        "https://evil.example/?q=github.com",
        "ftp://github.com",
        "https://github.com:443.evil.example",
    ] {
        let parsed = Origin::parse(rejected);
        assert!(
            parsed.is_err() || !parsed.expect("origin").matches(&github),
            "unsafe origin matched: {rejected}"
        );
    }
    assert!(Origin::parse("https://github.com/login").is_err());
    assert!(Origin::parse("https://github.com/#frag").is_err());
    assert!(Origin::parse("https://github.com/?q=1").is_err());
    assert!(Origin::parse("https://user:pass@github.com").is_err());
    assert!(Origin::parse("https://github.com:8443")
        .expect("port")
        .matches(&Origin::parse("https://github.com:8443").expect("same")));
    let unknown = Origin::parse("https://example.invalid").expect("unknown");
    assert!(!Origin::parse("https://www.example.invalid")
        .expect("www")
        .matches(&unknown));
}

#[test]
fn operation_state_is_durable_one_use_and_crash_converts_running_to_uncertain() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("operations");
    let base = bind_action(
        SecretAction::FillLogin,
        "task",
        Some("https://github.com"),
        "github-login",
    );
    let now = 1000_u64;
    {
        let (mut store, recovered) = OperationStore::open(&root).expect("open");
        assert!(recovered.records.is_empty());
        let running = store
            .claim_operation("op-running", base.clone(), now)
            .expect("claim running");
        assert_eq!(running.state, OperationState::Running);
        assert!(matches!(
            store.claim_operation("op-running", base.clone(), now),
            Err(OperationError::AlreadyClaimed)
        ));
        store
            .claim_operation("op-submitted", base.clone(), now)
            .expect("claim submitted");
        assert_eq!(
            store
                .mark_submitted("op-submitted", now + 1)
                .expect("submitted")
                .state,
            OperationState::Submitted
        );
        assert!(matches!(
            store.mark_not_entered("op-submitted", now + 2),
            Err(OperationError::InvalidTransition)
        ));
        assert!(matches!(
            store.mark_submitted("op-submitted", now + 2),
            Err(OperationError::InvalidTransition)
        ));
        store
            .claim_operation("op-not-entered", base.clone(), now)
            .expect("claim not entered");
        assert_eq!(
            store
                .mark_not_entered("op-not-entered", now + 1)
                .expect("not entered")
                .state,
            OperationState::NotEntered
        );
        assert!(matches!(
            store.mark_submitted("op-not-entered", now + 2),
            Err(OperationError::InvalidTransition)
        ));
        assert_eq!(
            store.load_operation("op-submitted").expect("load").state,
            OperationState::Submitted
        );
        assert_eq!(
            store.load_operation("op-not-entered").expect("load").state,
            OperationState::NotEntered
        );
        let ops_dir = root.join("ops");
        assert_eq!(
            fs::metadata(&ops_dir)
                .expect("ops dir")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(ops_dir.join("op-running.json"))
                .expect("record")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let (mut reopened, recovered) = OperationStore::open(&root).expect("reopen");
    assert_eq!(recovered.records.len(), 1);
    assert_eq!(recovered.records[0].id, "op-running");
    assert_eq!(recovered.records[0].state, OperationState::Uncertain);
    let op = reopened
        .load_operation("op-running")
        .expect("load recovered");
    assert_eq!(op.state, OperationState::Uncertain);
    assert!(matches!(
        reopened.mark_submitted("op-running", now + 3),
        Err(OperationError::InvalidTransition)
    ));
    assert!(matches!(
        reopened.claim_operation("op-running", base.clone(), now + 3),
        Err(OperationError::AlreadyClaimed)
    ));
    assert_eq!(
        reopened.load_operation("op-submitted").expect("load").state,
        OperationState::Submitted
    );
    assert_eq!(
        reopened
            .load_operation("op-not-entered")
            .expect("load")
            .state,
        OperationState::NotEntered
    );

    let (third, recovered) = OperationStore::open(&root).expect("third open");
    assert!(
        recovered.records.is_empty(),
        "uncertain operation must not be re-recovered or retried"
    );
    assert_eq!(
        third.load_operation("op-running").expect("load").state,
        OperationState::Uncertain
    );
}

#[test]
fn operation_store_rejects_symlinks_and_malformed_records() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("operations");
    {
        let (mut store, _) = OperationStore::open(&root).expect("open");
        store
            .claim_operation(
                "op-1",
                bind_action(
                    SecretAction::FillLogin,
                    "task",
                    Some("https://github.com"),
                    "item",
                ),
                1,
            )
            .expect("claim");
    }
    let target = temp.path().join("target.json");
    fs::write(&target, b"untouched").expect("target");
    let symlink = root.join("ops").join("op-symlink.json");
    std::os::unix::fs::symlink(&target, &symlink).expect("symlink");
    assert!(OperationStore::open(&root).is_err());
    assert_eq!(fs::read(&target).expect("target bytes"), b"untouched");
    fs::remove_file(&symlink).expect("remove symlink");

    fs::write(root.join("ops").join("op-1.json"), b"{not json").expect("corrupt");
    assert!(OperationStore::open(&root).is_err());

    fs::remove_file(root.join("ops").join("op-1.json")).expect("remove corrupt");
    fs::write(root.join("ops").join("unexpected.txt"), b"x").expect("unexpected");
    assert!(OperationStore::open(&root).is_err());
}

#[test]
fn exact_approval_binding_code_and_one_use_consumption_are_enforced() {
    let mut fixture = StoreFixture::new();
    let known = KnownSecrets::new();
    let github = Origin::parse("https://github.com").expect("origin");
    let binding = ActionBinding::new(
        SecretAction::FillLogin,
        "sign in to GitHub",
        Some(github),
        "github-login",
    )
    .expect("binding");
    let summary = request_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        binding.clone(),
        "Fill GitHub login for github-login",
        100,
    )
    .expect("request");
    assert_eq!(summary.status, atlas_keep::ApprovalStatus::Pending);

    let challenge = issue_approval_code(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &summary.id,
        101,
    )
    .expect("issue code");
    assert_eq!(challenge.code.len(), 6);
    assert!(challenge.code.bytes().all(|byte| byte.is_ascii_digit()));
    let debug = format!("{challenge:?}");
    assert!(!debug.contains(challenge.code.as_str()));
    assert!(debug.contains("[REDACTED]"));
    let old_code = challenge.code.clone();
    let replacement = issue_approval_code(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &summary.id,
        102,
    )
    .expect("reissue");
    assert_ne!(old_code.as_str(), replacement.code.as_str());

    let variants = [
        ActionBinding::new(
            SecretAction::FillOtp,
            "sign in to GitHub",
            Some(Origin::parse("https://github.com").expect("origin")),
            "github-login",
        )
        .expect("binding"),
        ActionBinding::new(
            SecretAction::FillLogin,
            "sign in to GitLab",
            Some(Origin::parse("https://github.com").expect("origin")),
            "github-login",
        )
        .expect("binding"),
        ActionBinding::new(
            SecretAction::FillLogin,
            "sign in to GitHub",
            Some(Origin::parse("https://www.github.com").expect("www origin")),
            "github-login",
        )
        .expect("binding"),
        ActionBinding::new(
            SecretAction::FillLogin,
            "sign in to GitHub",
            Some(Origin::parse("https://github.com").expect("origin")),
            "gitlab-login",
        )
        .expect("binding"),
    ];
    for wrong in &variants {
        assert!(matches!(
            decide_approval(
                &mut fixture.operations,
                &mut fixture.audit,
                &known,
                &summary.id,
                wrong,
                replacement.code.as_str(),
                true,
                103,
            ),
            Err(WorkflowError::Operation(OperationError::BindingMismatch))
        ));
    }

    let wrong_code = if replacement.code.as_str() == "000000" {
        "000001"
    } else {
        "000000"
    };
    assert!(matches!(
        decide_approval(
            &mut fixture.operations,
            &mut fixture.audit,
            &known,
            &summary.id,
            &binding,
            wrong_code,
            true,
            104,
        ),
        Err(WorkflowError::Operation(
            OperationError::InvalidApprovalCode
        ))
    ));
    assert!(matches!(
        decide_approval(
            &mut fixture.operations,
            &mut fixture.audit,
            &known,
            &summary.id,
            &binding,
            old_code.as_str(),
            true,
            104,
        ),
        Err(WorkflowError::Operation(
            OperationError::InvalidApprovalCode
        ))
    ));

    let approved = decide_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &summary.id,
        &binding,
        replacement.code.as_str(),
        true,
        105,
    )
    .expect("approve");
    assert_eq!(approved.status, atlas_keep::ApprovalStatus::Approved);

    let operation = begin_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        "op-github-1",
        &summary.id,
        binding.clone(),
        106,
    )
    .expect("begin");
    assert_eq!(operation.state, OperationState::Running);
    assert_eq!(
        finish_operation(
            &mut fixture.operations,
            &mut fixture.audit,
            &known,
            "op-github-1",
            OperationState::Submitted,
            107,
        )
        .expect("finish")
        .state,
        OperationState::Submitted
    );
    assert!(matches!(
        begin_operation(
            &mut fixture.operations,
            &mut fixture.audit,
            &known,
            "op-github-2",
            &summary.id,
            binding.clone(),
            108,
        ),
        Err(WorkflowError::Operation(OperationError::ApprovalConsumed))
    ));

    // A duplicate operation id fails before consuming a fresh approval.
    let second = request_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        binding.clone(),
        "Second fill",
        109,
    )
    .expect("request second");
    let second_code = issue_approval_code(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &second.id,
        110,
    )
    .expect("code second");
    decide_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &second.id,
        &binding,
        second_code.code.as_str(),
        true,
        111,
    )
    .expect("approve second");
    assert!(matches!(
        begin_operation(
            &mut fixture.operations,
            &mut fixture.audit,
            &known,
            "op-github-1",
            &second.id,
            binding.clone(),
            112,
        ),
        Err(WorkflowError::Operation(OperationError::AlreadyClaimed))
    ));
    assert_eq!(
        fixture
            .operations
            .load_approval(&second.id)
            .expect("second approval")
            .status,
        atlas_keep::ApprovalStatus::Approved
    );
    begin_operation(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        "op-github-3",
        &second.id,
        binding.clone(),
        113,
    )
    .expect("use still-approved binding for new op");

    // Denial is durable and cannot be consumed or re-decided.
    let denied = request_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        binding.clone(),
        "Deny me",
        114,
    )
    .expect("request denied");
    let denied_code = issue_approval_code(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &denied.id,
        115,
    )
    .expect("denied code");
    let decided = decide_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &denied.id,
        &binding,
        denied_code.code.as_str(),
        false,
        116,
    )
    .expect("deny");
    assert_eq!(decided.status, atlas_keep::ApprovalStatus::Denied);
    assert!(decide_approval(
        &mut fixture.operations,
        &mut fixture.audit,
        &known,
        &denied.id,
        &binding,
        denied_code.code.as_str(),
        true,
        117,
    )
    .is_err());
    assert!(matches!(
        begin_operation(
            &mut fixture.operations,
            &mut fixture.audit,
            &known,
            "op-denied",
            &denied.id,
            binding,
            118,
        ),
        Err(WorkflowError::Operation(OperationError::NotApproved))
    ));

    // Audit is append-only and contains metadata only, never codes or values.
    let raw_before = fs::read(fixture.audit_path()).expect("audit raw");
    assert_eq!(
        fs::metadata(fixture.audit_path())
            .expect("audit metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let raw_text = String::from_utf8(raw_before.clone()).expect("audit utf8");
    assert!(!raw_text.contains(replacement.code.as_str()));
    assert!(!raw_text.contains(denied_code.code.as_str()));
    assert!(!raw_text.contains("\"code\""));
    assert!(!raw_text.contains("secret_value"));
    let records = fixture.audit.read_records().expect("audit records");
    let outcomes: Vec<AuditOutcome> = records.iter().map(|record| record.outcome).collect();
    for expected in [
        AuditOutcome::PendingApproval,
        AuditOutcome::CodeIssued,
        AuditOutcome::Blocked,
        AuditOutcome::Approved,
        AuditOutcome::Running,
        AuditOutcome::Submitted,
        AuditOutcome::Denied,
    ] {
        assert!(
            outcomes.contains(&expected),
            "missing audit outcome {expected:?} in {outcomes:?}"
        );
    }
    assert!(records.iter().any(|record| {
        record.route == AuditRoute::OwnerCode && record.outcome == AuditOutcome::Blocked
    }));
    assert!(records
        .iter()
        .any(|record| record.outcome == AuditOutcome::Running
            && record.reference_id == "op-github-1"));

    // Audit failure prevents secret-bearing metadata from being persisted.
    let mut known = KnownSecrets::new();
    known.add("KEEP-AUDIT-SECRET-MARKER");
    let approvals_before = fixture
        .operations
        .list_approvals()
        .expect("approvals")
        .len();
    let operations_before = fixture
        .operations
        .list_operations()
        .expect("operations")
        .len();
    let bad_binding = bind_action(
        SecretAction::FillLogin,
        "task with KEEP-AUDIT-SECRET-MARKER",
        Some("https://github.com"),
        "github-login",
    );
    assert!(matches!(
        request_approval(
            &mut fixture.operations,
            &mut fixture.audit,
            &known,
            bad_binding,
            "display",
            119,
        ),
        Err(WorkflowError::Audit(_))
    ));
    assert_eq!(
        fixture
            .operations
            .list_approvals()
            .expect("approvals")
            .len(),
        approvals_before
    );
    assert_eq!(
        fixture
            .operations
            .list_operations()
            .expect("operations")
            .len(),
        operations_before
    );
    let bad_display = bind_action(
        SecretAction::FillLogin,
        "clean task",
        Some("https://github.com"),
        "github-login",
    );
    assert!(matches!(
        request_approval(
            &mut fixture.operations,
            &mut fixture.audit,
            &known,
            bad_display,
            "show KEEP-AUDIT-SECRET-MARKER",
            120,
        ),
        Err(WorkflowError::Audit(_))
    ));
    visit_files(&fixture.root, &mut |path, bytes| {
        assert!(
            !bytes
                .windows(b"KEEP-AUDIT-SECRET-MARKER".len())
                .any(|window| window == b"KEEP-AUDIT-SECRET-MARKER"),
            "secret marker persisted in {}",
            path.display()
        );
    });
    assert!(!fs::read_to_string(fixture.audit_path())
        .expect("audit")
        .contains("KEEP-AUDIT-SECRET-MARKER"));
    let raw_after = fixture.audit.read_raw().expect("raw after failure");
    assert_eq!(raw_after, raw_before);

    // Append-only: later entries extend the exact previous bytes.
    let before_append = fixture.audit.read_raw().expect("raw");
    fixture
        .audit
        .append(
            &AuditRecord::new(
                "list-refs",
                "list_refs",
                "model",
                "refs",
                None,
                AuditRoute::ModelRequest,
                AuditOutcome::Listed,
            )
            .expect("record"),
        )
        .expect("append");
    let after_append = fixture.audit.read_raw().expect("raw appended");
    assert!(after_append.starts_with(&before_append));
    assert!(after_append.len() > before_append.len());
}

#[test]
fn sensitive_controls_require_fresh_code_approval_at_every_autonomy_level() {
    let cases = [
        (
            "button",
            "",
            "Pay now",
            "pay-button",
            Some(SensitiveControl::Pay),
        ),
        ("button", "", "Place order", "", Some(SensitiveControl::Pay)),
        ("button", "", "Checkout", "", Some(SensitiveControl::Pay)),
        ("button", "", "Buy", "", Some(SensitiveControl::Pay)),
        (
            "input",
            "submit",
            "",
            "complete_purchase",
            Some(SensitiveControl::Pay),
        ),
        ("button", "", "Send", "", Some(SensitiveControl::Send)),
        ("button", "", "Publish", "", Some(SensitiveControl::Send)),
        ("button", "", "Reply", "", Some(SensitiveControl::Send)),
        (
            "button",
            "",
            "Delete account",
            "",
            Some(SensitiveControl::Delete),
        ),
        ("button", "", "Remove", "", Some(SensitiveControl::Delete)),
        (
            "button",
            "",
            "Change password",
            "",
            Some(SensitiveControl::ChangePassword),
        ),
        (
            "button",
            "",
            "Reset your password",
            "",
            Some(SensitiveControl::ChangePassword),
        ),
        (
            "button",
            "",
            "Email code",
            "",
            Some(SensitiveControl::EmailOr2fa),
        ),
        (
            "button",
            "",
            "Send verification code",
            "",
            Some(SensitiveControl::EmailOr2fa),
        ),
        ("button", "", "2FA", "", Some(SensitiveControl::EmailOr2fa)),
        (
            "button",
            "",
            "Resend OTP",
            "",
            Some(SensitiveControl::EmailOr2fa),
        ),
        ("button", "", "Sign in", "login-button", None),
        ("button", "", "Continue", "", None),
        ("a", "", "Next", "next-link", None),
    ];
    for (tag, input_type, text, name, expected) in cases {
        assert_eq!(
            SensitiveControl::classify_click(tag, input_type, text, name),
            expected,
            "classification for {tag}/{input_type}/{text}/{name}"
        );
    }
    for autonomy in [
        AgentAutonomy::ConfirmAll,
        AgentAutonomy::Scoped,
        AgentAutonomy::Unattended,
    ] {
        for control in [
            SensitiveControl::Pay,
            SensitiveControl::Send,
            SensitiveControl::Delete,
            SensitiveControl::ChangePassword,
            SensitiveControl::EmailOr2fa,
        ] {
            assert!(
                SensitiveControl::fresh_approval_required(Some(control), autonomy, false),
                "{control:?} must require approval at {autonomy:?}"
            );
            assert!(SensitiveControl::fresh_approval_required(
                Some(control),
                autonomy,
                true
            ));
            assert!(atlas_keep::approval_required(
                None,
                Some(control),
                autonomy,
                false
            ));
            assert!(atlas_keep::approval_required(
                Some(SecretAction::FillLogin),
                None,
                autonomy,
                false
            ));
            assert!(atlas_keep::approval_required(
                Some(SecretAction::Payment),
                Some(SensitiveControl::Pay),
                autonomy,
                false
            ));
        }
        assert!(atlas_keep::approval_required(None, None, autonomy, true));
        assert!(!atlas_keep::approval_required(None, None, autonomy, false));
    }
    assert!(ActionBinding::new(SecretAction::SensitiveClick, "task", None, "item").is_err());
    assert!(ActionBinding::new(SecretAction::Payment, "task", None, "item").is_err());
    assert!(ActionBinding::new(SecretAction::SshSign, "task", None, "item").is_ok());
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn raw_socket_request(socket: &Path, request: &str) -> serde_json::Value {
    let mut stream = UnixStream::connect(socket).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    stream.write_all(request.as_bytes()).expect("write");
    stream.write_all(b"\n").expect("newline");
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader.read_line(&mut response).expect("read line");
    serde_json::from_str(&response).expect("response json")
}

#[test]
fn keep_socket_lists_only_references_and_denies_forged_requests_after_lock() {
    let temp = TempDir::new().expect("temp");
    let state = temp.path().join("state");
    let runtime = temp.path().join("runtime");
    let credentials = temp.path().join("credentials");
    for (path, mode) in [(&state, 0o700), (&runtime, 0o711), (&credentials, 0o700)] {
        fs::DirBuilder::new().mode(mode).create(path).expect("dir");
    }
    let credential = credentials.join(MASTER_KEY_CREDENTIAL_NAME);
    fs::write(&credential, MASTER).expect("credential");
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o400)).expect("credential mode");

    let now = Instant::now();
    let store = VaultStore::open(state.join("vault")).expect("store");
    let mut vault = Vault::initialize(
        store,
        OWNER,
        MasterKey::from_bytes(&MASTER).expect("master"),
        "master-v1",
        now,
    )
    .expect("vault");
    let item = prompted_item(
        "KEEP-SOCKET-SECRET-MARKER",
        "github-login",
        SecretKind::Login,
        "GitHub login",
        Some(Origin::parse("https://github.com").expect("origin")),
        Some("titan-user-name".to_owned()),
        None,
    );
    SecretVault::new(&mut vault)
        .add_item(item)
        .expect("add secret");
    vault
        .put_record(
            &VaultContext::new(OWNER, "unrelated", "purpose").expect("context"),
            b"KEEP-UNRELATED-MARKER",
            now,
        )
        .expect("record");
    drop(vault);

    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_atlas-keepd"))
            .args([
                "serve",
                "--state-dir",
                state.to_str().expect("state"),
                "--runtime-dir",
                runtime.to_str().expect("runtime"),
                "--owner",
                OWNER,
                "--credential-dir",
                credentials.to_str().expect("credentials"),
                "--allowed-agent-uid",
                &nix::unistd::geteuid().as_raw().to_string(),
                "--initialize",
                "--idle-lock-secs",
                "60",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn"),
    );
    let socket = runtime.join("agent.sock");
    let client = KeepClient::new(&socket);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(response) = client.request(&KeepRequest::Status) {
            if response.ok {
                break;
            }
        }
        assert!(Instant::now() < deadline, "daemon did not start");
        thread::sleep(Duration::from_millis(25));
    }

    let listed = client.request(&KeepRequest::ListRefs).expect("list refs");
    assert!(listed.ok, "list refs failed: {listed:?}");
    let result = listed.result.expect("result");
    let refs = result
        .get("refs")
        .and_then(|value| value.as_array())
        .expect("refs");
    assert_eq!(refs.len(), 1);
    assert_eq!(
        refs[0].get("id").and_then(|v| v.as_str()),
        Some("github-login")
    );
    assert_eq!(refs[0].get("kind").and_then(|v| v.as_str()), Some("login"));
    let listed_json = serde_json::to_string(&result).expect("json");
    assert!(!listed_json.contains("KEEP-SOCKET-SECRET-MARKER"));
    assert!(!listed_json.contains("KEEP-UNRELATED-MARKER"));
    assert!(!listed_json.contains("titan-user-name"));
    assert!(!listed_json.contains("secret"));

    let not_found = client
        .request(&KeepRequest::OperationStatus {
            operation_id: "missing-op".to_owned(),
        })
        .expect("operation status");
    assert!(!not_found.ok);
    assert_eq!(not_found.error.as_deref(), Some("not_found"));

    for forged in [
        r#"{"operation":"get_secret"}"#,
        r#"{"operation":"reveal_secret","item":"github-login"}"#,
        r#"{"operation":"list_refs","extra":1}"#,
        "not-json",
    ] {
        let response = raw_socket_request(&socket, forged);
        assert_eq!(response.get("ok").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(
            response.get("error").and_then(|v| v.as_str()),
            Some("invalid_request")
        );
    }
    assert!(client.request(&KeepRequest::Status).expect("status").ok);

    let status = Command::new("/usr/bin/kill")
        .args(["-s", "USR2", &child.0.id().to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response = client.request(&KeepRequest::Status).expect("status");
        if response.ok {
            let snapshot: atlas_keep::StatusSnapshot =
                serde_json::from_value(response.result.expect("status result")).expect("decode");
            if snapshot.locked && snapshot.lock_reason == Some(LockReason::ScreenLock) {
                break;
            }
        }
        assert!(Instant::now() < deadline, "daemon did not lock");
        thread::sleep(Duration::from_millis(25));
    }
    let denied = client
        .request(&KeepRequest::ListRefs)
        .expect("list refs locked");
    assert!(!denied.ok);
    assert_eq!(denied.error.as_deref(), Some("locked"));

    let audit_path = state.join("audit.log");
    assert_eq!(
        fs::metadata(&audit_path)
            .expect("audit metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let audit_raw = fs::read(&audit_path).expect("audit raw");
    let audit_text = String::from_utf8(audit_raw).expect("audit utf8");
    assert!(!audit_text.contains("KEEP-SOCKET-SECRET-MARKER"));
    assert!(!audit_text.contains("titan-user-name"));
    assert!(audit_text.contains("list_refs"));
    let records = AuditLog::open(&audit_path)
        .expect("audit reopen")
        .read_records()
        .expect("records");
    assert!(records
        .iter()
        .any(|record| record.outcome == AuditOutcome::Listed));
    assert!(records
        .iter()
        .any(|record| record.outcome == AuditOutcome::Blocked));
    assert!(records.iter().all(|record| {
        record.action == "list_refs"
            && record.task == "model"
            && record.item == "refs"
            && record.reference_id == "list-refs"
    }));

    assert_eq!(
        fs::metadata(state.join("operations"))
            .expect("operations dir")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let status = Command::new("/usr/bin/kill")
        .args(["-s", "TERM", &child.0.id().to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    let exit = child.0.wait().expect("wait");
    assert!(exit.success());
    assert!(!socket.exists());
}

fn visit_files(root: &Path, visit: &mut impl FnMut(&Path, &[u8])) {
    if let Ok(metadata) = fs::symlink_metadata(root) {
        if metadata.is_file() {
            visit(root, &fs::read(root).expect("read file"));
            return;
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(root).expect("read dir") {
                let entry = entry.expect("entry");
                visit_files(&entry.path(), visit);
            }
        }
    }
}
