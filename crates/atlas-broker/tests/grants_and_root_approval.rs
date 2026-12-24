use std::fs;
use std::os::unix::fs::PermissionsExt;

use atlas_broker::{ApprovalStatus, Broker, BrokerAction, BrokerError, BrokerStore, GrantScope};
use tempfile::TempDir;

fn temp_dir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .expect("temp fixture")
}

fn open_store(directory: &TempDir) -> BrokerStore {
    let path = directory.path().join("atlas.db");
    let store = BrokerStore::open(&path).expect("broker store opens");
    let mode = fs::metadata(&path)
        .expect("broker database metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "broker database must be private");
    store
}

#[test]
fn typed_grants_are_given_once_listed_and_persist_across_reopen() {
    let root = temp_dir("atlas-broker-grants-");
    let db_path = root.path().join("atlas.db");
    let workspace = GrantScope::new("workspace").expect("workspace scope");
    let task = GrantScope::new("task/42").expect("task scope");
    let install = BrokerAction::install_package("ripgrep").expect("valid package");
    let service = BrokerAction::enable_service("sshd").expect("valid service");
    let network =
        BrokerAction::allow_network_to_host("Example.COM", 443).expect("valid network grant");

    let mut store = BrokerStore::open(&db_path).expect("store opens");
    let first = store.grant(&workspace, &install).expect("grant install");
    assert!(first.is_active());
    assert_eq!(first.scope, workspace);
    assert_eq!(first.action, install);
    assert!(first.granted_at > 0);
    assert_eq!(first.revoked_at, None);
    assert_eq!(first.revoked_reason, None);

    let duplicate = store.grant(&workspace, &install).expect("grant again");
    assert_eq!(duplicate.id, first.id, "active grant is given once");
    assert_eq!(duplicate.granted_at, first.granted_at);

    let service_grant = store.grant(&workspace, &service).expect("grant service");
    assert_ne!(service_grant.id, first.id);

    let network_grant = store.grant(&workspace, &network).expect("grant network");
    let network_equivalent = BrokerAction::AllowNetworkToHost {
        host: "EXAMPLE.com".to_owned(),
        port: 443,
    };
    let network_duplicate = store
        .grant(&workspace, &network_equivalent)
        .expect("grant normalized network");
    assert_eq!(
        network_duplicate.id, network_grant.id,
        "normalized equivalent action must not duplicate a grant"
    );

    let service_alias = BrokerAction::EnableService {
        service: "sshd".to_owned(),
    };
    assert!(store
        .is_granted(&workspace, &service_alias)
        .expect("grant lookup normalizes"));

    let task_grant = store.grant(&task, &install).expect("task-scoped grant");
    assert_ne!(task_grant.id, first.id, "scopes are independent");

    let workspace_grants = store.list_grants(Some(&workspace)).expect("list workspace");
    assert_eq!(workspace_grants.len(), 3);
    assert_eq!(
        workspace_grants
            .iter()
            .map(|grant| grant.id)
            .collect::<Vec<_>>(),
        vec![first.id, service_grant.id, network_grant.id]
    );
    assert_eq!(store.list_grants(Some(&task)).expect("list task").len(), 1);
    assert_eq!(store.list_grants(None).expect("list all").len(), 4);

    assert!(matches!(
        store.grant(
            &workspace,
            &BrokerAction::run_as_root("/usr/bin/true", &[]).expect("root")
        ),
        Err(BrokerError::GrantNotAllowed { .. })
    ));

    for invalid_scope in [
        "",
        " ",
        "workspace scope",
        "workspace;id",
        "scope\nnext",
        "workspace\u{0}",
        &"a".repeat(129),
    ] {
        assert!(
            GrantScope::new(invalid_scope).is_err(),
            "invalid scope must be rejected: {invalid_scope:?}"
        );
    }

    drop(store);
    let mut reopened = BrokerStore::open(&db_path).expect("reopen store");
    let persisted = reopened
        .list_grants(Some(&workspace))
        .expect("list persisted");
    assert_eq!(
        persisted.iter().map(|grant| grant.id).collect::<Vec<_>>(),
        vec![first.id, service_grant.id, network_grant.id]
    );
    assert!(reopened
        .is_granted(&workspace, &install)
        .expect("persisted lookup"));
    assert!(reopened
        .is_granted(&workspace, &network_equivalent)
        .expect("persisted normalized lookup"));
    let still_duplicate = reopened
        .grant(&workspace, &install)
        .expect("idempotent after reopen");
    assert_eq!(still_duplicate.id, first.id);
}

#[test]
fn grant_revocation_removes_authorization_but_keeps_listed_history() {
    let root = temp_dir("atlas-broker-revoke-");
    let scope = GrantScope::new("workspace").expect("scope");
    let action = BrokerAction::add_folder(root.path().to_str().expect("utf8 fixture"))
        .expect("valid fixture folder");
    let mut store = open_store(&root);
    let granted = store.grant(&scope, &action).expect("grant folder");
    assert!(store.is_granted(&scope, &action).expect("active"));

    assert!(matches!(
        store.revoke_grant(granted.id, "   "),
        Err(BrokerError::InvalidRevokeReason { .. })
    ));
    assert!(matches!(
        store.revoke_grant(granted.id, &"r".repeat(1025)),
        Err(BrokerError::InvalidRevokeReason { .. })
    ));
    assert!(matches!(
        store.revoke_grant(999_999, "missing"),
        Err(BrokerError::GrantNotFound { id: 999_999 })
    ));

    let revoked = store
        .revoke_grant(granted.id, "user revoked this folder")
        .expect("revoke");
    assert!(!revoked.is_active());
    assert!(revoked.revoked_at.is_some());
    assert_eq!(
        revoked.revoked_reason.as_deref(),
        Some("user revoked this folder")
    );
    assert!(!store.is_granted(&scope, &action).expect("inactive lookup"));

    let listed = store.list_grants(Some(&scope)).expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0], revoked);

    assert!(matches!(
        store.revoke_grant(granted.id, "again"),
        Err(BrokerError::AlreadyRevoked { id })
        if id == granted.id
    ));

    let regranted = store.grant(&scope, &action).expect("regrant after revoke");
    assert_ne!(regranted.id, granted.id);
    assert!(regranted.is_active());
    let listed = store.list_grants(Some(&scope)).expect("list history");
    assert_eq!(listed.len(), 2);
    assert!(!listed[0].is_active());
    assert_eq!(listed[1], regranted);

    drop(store);
    let reopened = BrokerStore::open(&root.path().join("atlas.db")).expect("reopen");
    let listed = reopened.list_grants(Some(&scope)).expect("persisted list");
    assert_eq!(listed.len(), 2);
    assert!(!listed[0].is_active());
    assert!(listed[1].is_active());
    assert!(reopened
        .is_granted(&scope, &action)
        .expect("regranted persisted"));
}

#[test]
fn free_form_root_command_is_shown_in_full_and_approved_each_time() {
    let root = temp_dir("atlas-broker-root-approval-");
    let executable = root.path().join("root-script");
    fs::write(&executable, b"#!/bin/sh\nexit 0\n").expect("fixture script");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).expect("executable mode");
    let canary = root.path().join("command-must-not-run");
    let canary_arg = format!("$(touch {})", canary.display());
    let args = [
        "two words",
        canary_arg.as_str(),
        "semi;colon",
        "line\nbreak",
    ];
    let action =
        BrokerAction::run_as_root(executable.to_str().expect("utf8 fixture executable"), &args)
            .expect("root action");
    let prepared = Broker::prepare(&action).expect("prepared root action");
    let expected_display = prepared.command_display().expect("full root display");
    assert!(expected_display.contains("two words"));
    assert!(expected_display.contains(&canary_arg));
    assert!(expected_display.contains("semi;colon"));
    assert!(!expected_display.contains("/bin/sh"));

    let scope = GrantScope::new("workspace").expect("scope");
    let mut store = open_store(&root);
    assert!(matches!(
        store.grant(&scope, &action),
        Err(BrokerError::GrantNotAllowed { .. })
    ));
    assert!(matches!(
        store.authorize_root_once(&action),
        Err(BrokerError::ApprovalRequired { command_display })
        if command_display == expected_display
    ));

    let request = store
        .request_root_approval(&action)
        .expect("pending approval request");
    assert_eq!(request.status, ApprovalStatus::Pending);
    assert_eq!(request.action, action);
    assert_eq!(request.command_display, expected_display);
    assert_eq!(request.decided_at, None);
    assert_eq!(request.consumed_at, None);
    assert!(!canary.exists());

    assert!(matches!(
        store.approve_root_approval(request.id, "a shortened command"),
        Err(BrokerError::ApprovalCommandMismatch { .. })
    ));
    assert_eq!(
        store
            .root_approval(request.id)
            .expect("still pending")
            .status,
        ApprovalStatus::Pending
    );

    let approved = store
        .approve_root_approval(request.id, &expected_display)
        .expect("verbatim approval");
    assert_eq!(approved.status, ApprovalStatus::Approved);
    assert!(approved.decided_at.is_some());

    let altered = BrokerAction::run_as_root(
        executable.to_str().expect("utf8 fixture executable"),
        &["altered"],
    )
    .expect("altered root action");
    assert!(matches!(
        store.authorize_root_once(&altered),
        Err(BrokerError::ApprovalRequired { .. })
    ));

    let first_authorization = store
        .authorize_root_once(&action)
        .expect("approved root use once");
    assert_eq!(first_authorization.approval_id, request.id);
    assert_eq!(first_authorization.action, action);
    assert_eq!(first_authorization.command_display, expected_display);
    assert!(!canary.exists(), "authorization must not execute a shell");

    assert!(matches!(
        store.authorize_root_once(&action),
        Err(BrokerError::ApprovalRequired { .. })
    ));
    let consumed = store.root_approval(request.id).expect("consumed approval");
    assert_eq!(consumed.status, ApprovalStatus::Approved);
    assert!(consumed.consumed_at.is_some());

    let second = store
        .request_root_approval(&action)
        .expect("second approval request");
    assert_ne!(second.id, request.id);
    let second_approved = store
        .approve_root_approval(second.id, &expected_display)
        .expect("second verbatim approval");
    assert_eq!(second_approved.status, ApprovalStatus::Approved);

    drop(store);
    let mut reopened = BrokerStore::open(&root.path().join("atlas.db")).expect("reopen");
    let second_authorization = reopened
        .authorize_root_once(&action)
        .expect("persisted approved use");
    assert_eq!(second_authorization.approval_id, second.id);
    assert_eq!(second_authorization.command_display, expected_display);
    assert!(matches!(
        reopened.authorize_root_once(&action),
        Err(BrokerError::ApprovalRequired { .. })
    ));
    drop(reopened);
    let mut reopened = BrokerStore::open(&root.path().join("atlas.db")).expect("reopen again");
    assert!(matches!(
        reopened.authorize_root_once(&action),
        Err(BrokerError::ApprovalRequired { .. })
    ));

    let denied_request = reopened
        .request_root_approval(&action)
        .expect("denial request");
    let denied = reopened
        .deny_root_approval(denied_request.id)
        .expect("deny request");
    assert_eq!(denied.status, ApprovalStatus::Denied);
    assert!(denied.decided_at.is_some());
    assert!(matches!(
        reopened.authorize_root_once(&action),
        Err(BrokerError::ApprovalRequired { .. })
    ));

    let ordinary = BrokerAction::install_package("ripgrep").expect("ordinary action");
    assert!(matches!(
        reopened.request_root_approval(&ordinary),
        Err(BrokerError::NotRootAction { .. })
    ));
    assert!(matches!(
        reopened.authorize_root_once(&ordinary),
        Err(BrokerError::NotRootAction { .. })
    ));
    assert!(matches!(
        reopened.approve_root_approval(999_999, "anything"),
        Err(BrokerError::ApprovalNotFound { id: 999_999 })
    ));
    assert!(matches!(
        reopened.approve_root_approval(denied_request.id, &expected_display),
        Err(BrokerError::ApprovalNotPending { id, .. }) if id == denied_request.id
    ));
    assert!(matches!(
        reopened.deny_root_approval(denied_request.id),
        Err(BrokerError::ApprovalNotPending { id, .. }) if id == denied_request.id
    ));
}
