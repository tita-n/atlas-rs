use atlas_guard::autonomy::{
    decide, ActionAssessment, ActionCategory, ApprovalOutcome, AutonomyError, AutonomyLevel,
    DecisionReason, TaskScope,
};

#[test]
fn default_level_is_confirm_all_and_levels_parse_strictly() {
    assert_eq!(AutonomyLevel::default(), AutonomyLevel::ConfirmAll);
    assert_eq!(AutonomyLevel::ConfirmAll.as_str(), "confirm-all");
    assert_eq!(AutonomyLevel::Scoped.as_str(), "scoped");
    assert_eq!(AutonomyLevel::Unattended.as_str(), "unattended");

    let expected = [
        (AutonomyLevel::ConfirmAll, "confirm-all"),
        (AutonomyLevel::Scoped, "scoped"),
        (AutonomyLevel::Unattended, "unattended"),
    ];
    for (level, wire) in expected {
        assert_eq!(level.to_string(), wire);
        assert_eq!(wire.parse::<AutonomyLevel>().expect("wire parses"), level);
        assert_eq!(
            serde_json::from_str::<AutonomyLevel>(&format!("\"{wire}\"")).expect("json parses"),
            level
        );
        assert_eq!(
            serde_json::to_string(&level).expect("json serializes"),
            format!("\"{wire}\"")
        );
    }

    for invalid in [
        "",
        "confirm",
        "confirm-everything",
        "confirm_all",
        "scoped-approval",
        "UNATTENDED",
        " unattended",
    ] {
        assert!(
            invalid.parse::<AutonomyLevel>().is_err(),
            "must reject {invalid:?}"
        );
        assert!(
            serde_json::from_str::<AutonomyLevel>(&format!("\"{invalid}\"")).is_err(),
            "must reject JSON {invalid:?}"
        );
    }
}

#[test]
fn confirm_all_asks_for_every_approval_requiring_action_even_in_scope() {
    let scope = TaskScope::new([ActionCategory::InstallPackage, ActionCategory::AddFolder])
        .expect("valid task scope");
    let action = ActionAssessment::requiring_approval(Some(ActionCategory::InstallPackage));

    let decision = decide(AutonomyLevel::ConfirmAll, action, Some(&scope));
    assert_eq!(decision.outcome(), ApprovalOutcome::Ask);
    assert_eq!(decision.reason(), DecisionReason::ConfirmAll);

    let unclassified = ActionAssessment::requiring_approval(None);
    let decision = decide(AutonomyLevel::ConfirmAll, unclassified, Some(&scope));
    assert_eq!(decision.outcome(), ApprovalOutcome::Ask);
    assert_eq!(decision.reason(), DecisionReason::ConfirmAll);

    let ordinary = ActionAssessment::ordinary(Some(ActionCategory::InstallPackage));
    let decision = decide(AutonomyLevel::ConfirmAll, ordinary, None);
    assert_eq!(decision.outcome(), ApprovalOutcome::Allow);
    assert_eq!(decision.reason(), DecisionReason::NotApprovalRequiring);
}

#[test]
fn scoped_approves_the_task_scope_once_and_asks_outside_it() {
    let scope =
        TaskScope::new([ActionCategory::InstallPackage, ActionCategory::AddFolder]).expect("scope");
    assert_eq!(scope.len(), 2);
    assert!(scope.contains(ActionCategory::InstallPackage));
    assert!(scope.contains(ActionCategory::AddFolder));
    assert!(!scope.contains(ActionCategory::EnableService));

    for approved in [ActionCategory::InstallPackage, ActionCategory::AddFolder] {
        let decision = decide(
            AutonomyLevel::Scoped,
            ActionAssessment::requiring_approval(Some(approved)),
            Some(&scope),
        );
        assert_eq!(decision.outcome(), ApprovalOutcome::Allow);
        assert_eq!(decision.reason(), DecisionReason::ScopedApproved);
    }

    let outside = decide(
        AutonomyLevel::Scoped,
        ActionAssessment::requiring_approval(Some(ActionCategory::EnableService)),
        Some(&scope),
    );
    assert_eq!(outside.outcome(), ApprovalOutcome::Ask);
    assert_eq!(outside.reason(), DecisionReason::ScopedOutsideScope);

    let no_scope = decide(
        AutonomyLevel::Scoped,
        ActionAssessment::requiring_approval(Some(ActionCategory::InstallPackage)),
        None,
    );
    assert_eq!(no_scope.outcome(), ApprovalOutcome::Ask);
    assert_eq!(no_scope.reason(), DecisionReason::ScopedScopeRequired);

    let unknown = decide(
        AutonomyLevel::Scoped,
        ActionAssessment::requiring_approval(None),
        Some(&scope),
    );
    assert_eq!(unknown.outcome(), ApprovalOutcome::Ask);
    assert_eq!(unknown.reason(), DecisionReason::ScopedCategoryUnknown);

    let ordinary = decide(
        AutonomyLevel::Scoped,
        ActionAssessment::ordinary(Some(ActionCategory::EnableService)),
        Some(&scope),
    );
    assert_eq!(ordinary.outcome(), ApprovalOutcome::Allow);
    assert_eq!(ordinary.reason(), DecisionReason::NotApprovalRequiring);
}

#[test]
fn unattended_allows_approval_requiring_actions_without_a_task_scope() {
    for category in [None, Some(ActionCategory::RunAsRoot)] {
        let decision = decide(
            AutonomyLevel::Unattended,
            ActionAssessment::requiring_approval(category),
            None,
        );
        assert_eq!(decision.outcome(), ApprovalOutcome::Allow);
        assert_eq!(decision.reason(), DecisionReason::Unattended);
    }

    let ordinary = decide(
        AutonomyLevel::Unattended,
        ActionAssessment::ordinary(Some(ActionCategory::InstallPackage)),
        None,
    );
    assert_eq!(ordinary.outcome(), ApprovalOutcome::Allow);
    assert_eq!(ordinary.reason(), DecisionReason::NotApprovalRequiring);
}

#[test]
fn task_scope_is_validated_serialized_and_lowering_is_classified() {
    assert!(matches!(
        TaskScope::new([]),
        Err(AutonomyError::EmptyTaskScope)
    ));

    let scope = TaskScope::new([
        ActionCategory::InstallPackage,
        ActionCategory::AddFolder,
        ActionCategory::InstallPackage,
    ])
    .expect("deduplicated scope");
    assert_eq!(
        scope.categories().collect::<Vec<_>>(),
        vec![ActionCategory::InstallPackage, ActionCategory::AddFolder]
    );

    let json = serde_json::to_string(&scope).expect("scope serializes");
    assert_eq!(json, "[\"install_package\",\"add_folder\"]");
    assert_eq!(
        serde_json::from_str::<TaskScope>(&json).expect("scope parses"),
        scope
    );
    assert!(serde_json::from_str::<TaskScope>("[]").is_err());
    assert!(serde_json::from_str::<TaskScope>("[\"unknown\"]").is_err());
    assert_eq!(
        serde_json::from_str::<TaskScope>("[\"install_package\",\"install_package\"]")
            .expect("duplicates normalize to one category"),
        TaskScope::new([ActionCategory::InstallPackage]).expect("single scope")
    );

    assert_eq!(
        ActionCategory::AllowNetworkToHost.as_str(),
        "allow_network_to_host"
    );
    assert_eq!(
        "run_as_root"
            .parse::<ActionCategory>()
            .expect("category parses"),
        ActionCategory::RunAsRoot
    );
    assert!("unknown".parse::<ActionCategory>().is_err());
    assert_eq!(ActionCategory::RunAsRoot.to_string(), "run_as_root");

    assert!(!AutonomyLevel::ConfirmAll.lowers_from(AutonomyLevel::ConfirmAll));
    assert!(AutonomyLevel::Scoped.lowers_from(AutonomyLevel::ConfirmAll));
    assert!(AutonomyLevel::Unattended.lowers_from(AutonomyLevel::ConfirmAll));
    assert!(!AutonomyLevel::Scoped.lowers_from(AutonomyLevel::Scoped));
    assert!(AutonomyLevel::Unattended.lowers_from(AutonomyLevel::Scoped));
    assert!(!AutonomyLevel::Unattended.lowers_from(AutonomyLevel::Unattended));
    assert!(!AutonomyLevel::Scoped.lowers_from(AutonomyLevel::Unattended));
    assert!(!AutonomyLevel::ConfirmAll.lowers_from(AutonomyLevel::Scoped));
    assert!(!AutonomyLevel::ConfirmAll.lowers_from(AutonomyLevel::Unattended));
}
