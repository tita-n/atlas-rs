use atlas_guard::audit::{AuditRunMode, AuditStore};
use atlas_guard::dangerous_approval::{
    ApprovalRoute, DangerousApproval, DangerousApprovalDecision, DenialReason,
};

#[test]
fn records_actual_approval_route_and_outcome_append_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).expect("workspace");
    let path = dir.path().join("host-atlas.db");
    let store = AuditStore::open(&path, &workspace).expect("audit store");
    let approval = DangerousApproval::new(
        "Enable a system service",
        "This changes host startup behavior.",
    )
    .expect("approval");

    let allowed = DangerousApprovalDecision::Approved {
        route: ApprovalRoute::TypedPasswordFallback,
    };
    assert!(store
        .record_dangerous_approval(&approval, allowed, AuditRunMode::Record)
        .expect("record approval"));

    let denied = DangerousApprovalDecision::Denied {
        route: ApprovalRoute::SafeWordWithVerifiedVoice,
        reason: DenialReason::VoiceNotVerified,
    };
    assert!(store
        .record_dangerous_approval(&approval, denied, AuditRunMode::Record)
        .expect("record denial"));

    let events = store.events().expect("events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, "dangerous_approval");
    assert_eq!(events[0].actor, "atlas-guard");
    let allowed_payload: serde_json::Value =
        serde_json::from_str(&events[0].payload).expect("allowed payload");
    assert_eq!(allowed_payload["approval_route"], "typed_password_fallback");
    assert_eq!(allowed_payload["outcome"], "approved");

    let denied_payload: serde_json::Value =
        serde_json::from_str(&events[1].payload).expect("denied payload");
    assert_eq!(
        denied_payload["approval_route"],
        "safe_word_with_verified_voice"
    );
    assert_eq!(denied_payload["outcome"], "denied:voice_not_verified");

    let raw = rusqlite::Connection::open(&path).expect("raw audit connection");
    assert!(
        raw.execute("UPDATE audit SET payload = '{}' WHERE id = 1", [])
            .is_err(),
        "audit rows cannot be updated"
    );
    assert!(
        raw.execute("DELETE FROM audit WHERE id = 1", []).is_err(),
        "audit rows cannot be deleted"
    );
}

#[test]
fn dry_run_validates_decision_without_persisting_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).expect("workspace");
    let path = dir.path().join("host-atlas.db");
    let store = AuditStore::open(&path, &workspace).expect("audit store");
    let approval =
        DangerousApproval::new("Install package", "Adds software to the host.").expect("approval");
    let denied = DangerousApprovalDecision::Denied {
        route: ApprovalRoute::TypedPasswordFallback,
        reason: DenialReason::PasswordMismatch,
    };

    assert!(!store
        .record_dangerous_approval(&approval, denied, AuditRunMode::DryRun)
        .expect("dry run"));
    assert!(store.events().expect("events").is_empty());
}

#[test]
fn record_uses_route_from_decision_not_an_independent_route_argument() {
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).expect("workspace");
    let store =
        AuditStore::open(&dir.path().join("host-atlas.db"), &workspace).expect("audit store");
    let approval = DangerousApproval::new("Restart daemon", "Restarts Atlas.").expect("approval");
    let actual = DangerousApprovalDecision::Approved {
        route: ApprovalRoute::SafeWordWithVerifiedVoice,
    };
    store
        .record_dangerous_approval(&approval, actual, AuditRunMode::Record)
        .expect("record");
    let payload: serde_json::Value =
        serde_json::from_str(&store.events().expect("events")[0].payload).expect("audit payload");
    assert_eq!(
        payload["approval_route"],
        actual.route().as_str(),
        "route is derived from the completed guard decision"
    );
}

#[test]
fn refuses_audit_database_inside_the_sandbox_workspace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).expect("workspace");
    let path = workspace.join("audit.db");
    assert!(matches!(
        AuditStore::open(&path, &workspace),
        Err(atlas_guard::audit::AuditError::InsideSandboxWorkspace)
    ));
    assert!(!path.exists(), "rejected database must not be created");
}
