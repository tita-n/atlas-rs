use atlas_guard::autonomy::{
    ActionAssessment, ActionCategory, ApprovalOutcome, AutonomyLevel, DecisionReason, TaskScope,
};
use atlas_guard::taint::{
    gate_with_taint, ActionReach, OutsideContentSource, TaintGateReason, TaskTaint,
};

fn all_scope() -> TaskScope {
    TaskScope::new([
        ActionCategory::InstallPackage,
        ActionCategory::EnableService,
        ActionCategory::AllowNetworkToHost,
        ActionCategory::AddFolder,
        ActionCategory::RunAsRoot,
    ])
    .expect("scope")
}

#[test]
fn every_outside_content_source_taints_the_task_and_taint_is_monotonic() {
    let sources = [
        (OutsideContentSource::Web, "web"),
        (OutsideContentSource::Email, "email"),
        (OutsideContentSource::Message, "message"),
        (OutsideContentSource::DownloadedFile, "downloaded_file"),
        (
            OutsideContentSource::OtherOutsideContent,
            "other_outside_content",
        ),
    ];

    let fresh = TaskTaint::new();
    assert!(!fresh.is_tainted());
    assert_eq!(fresh.sources().count(), 0);
    assert!(!TaskTaint::default().is_tainted());

    for (source, expected_name) in sources {
        let mut taint = TaskTaint::new();
        taint.record_outside_content(source);
        assert!(taint.is_tainted());
        assert!(taint.contains(source));
        assert_eq!(taint.sources().collect::<Vec<_>>(), vec![source]);
        assert_eq!(source.as_str(), expected_name);

        // Evaluating an in-sandbox action never clears the taint.
        let decision = gate_with_taint(
            AutonomyLevel::Unattended,
            ActionAssessment::ordinary(None),
            &taint,
            ActionReach::InsideSandbox,
            None,
        );
        assert_eq!(decision.outcome(), ApprovalOutcome::Allow);
        assert!(taint.is_tainted());
        assert!(taint.contains(source));
    }

    let mut combined = TaskTaint::new();
    combined.record_outside_content(OutsideContentSource::Email);
    combined.record_outside_content(OutsideContentSource::Web);
    combined.record_outside_content(OutsideContentSource::Web);
    assert_eq!(combined.sources().count(), 2);
    assert!(combined.contains(OutsideContentSource::Email));
    assert!(combined.contains(OutsideContentSource::Web));
    let drained: Vec<_> = combined.sources().collect();
    assert_eq!(
        drained,
        vec![OutsideContentSource::Email, OutsideContentSource::Web]
    );
}

#[test]
fn tainted_outbound_or_outside_change_asks_at_every_autonomy_level() {
    let levels = [
        AutonomyLevel::ConfirmAll,
        AutonomyLevel::Scoped,
        AutonomyLevel::Unattended,
    ];
    let assessments = [
        ActionAssessment::ordinary(None),
        ActionAssessment::ordinary(Some(ActionCategory::InstallPackage)),
        ActionAssessment::requiring_approval(Some(ActionCategory::InstallPackage)),
        ActionAssessment::requiring_approval(None),
    ];
    let reaches = [
        (ActionReach::SendDataOut, "send_data_out"),
        (ActionReach::ChangeOutsideSandbox, "change_outside_sandbox"),
    ];
    let scope = all_scope();

    for (source, _) in [
        (OutsideContentSource::Web, "web"),
        (OutsideContentSource::Email, "email"),
        (OutsideContentSource::Message, "message"),
        (OutsideContentSource::DownloadedFile, "downloaded_file"),
        (
            OutsideContentSource::OtherOutsideContent,
            "other_outside_content",
        ),
    ] {
        let mut taint = TaskTaint::new();
        taint.record_outside_content(source);

        for level in levels {
            for assessment in assessments {
                for (reach, reach_name) in reaches {
                    assert_eq!(reach.as_str(), reach_name);
                    assert!(reach.requires_approval_when_tainted());
                    for task_scope in [None, Some(&scope)] {
                        let decision =
                            gate_with_taint(level, assessment, &taint, reach, task_scope);
                        assert_eq!(
                            decision.outcome(),
                            ApprovalOutcome::Ask,
                            "source={source:?} level={level:?} assessment={assessment:?} reach={reach:?} scope={task_scope:?}"
                        );
                        assert_eq!(
                            decision.reason(),
                            TaintGateReason::Tainted { reach },
                            "source={source:?} level={level:?}"
                        );
                        assert!(!decision.allows());
                    }
                }
            }
        }
    }

    assert_eq!(ActionReach::InsideSandbox.as_str(), "inside_sandbox");
    assert!(!ActionReach::InsideSandbox.requires_approval_when_tainted());
}

#[test]
fn untainted_and_inside_sandbox_actions_still_follow_autonomy() {
    let scope = all_scope();
    let untainted = TaskTaint::new();
    let requiring = ActionAssessment::requiring_approval(Some(ActionCategory::AllowNetworkToHost));
    let ordinary = ActionAssessment::ordinary(Some(ActionCategory::AddFolder));

    // Without taint, outbound and outside-sandbox actions follow ordinary
    // autonomy rules (and are still subject to the other gates).
    for reach in [ActionReach::SendDataOut, ActionReach::ChangeOutsideSandbox] {
        let unattended = gate_with_taint(
            AutonomyLevel::Unattended,
            requiring,
            &untainted,
            reach,
            None,
        );
        assert_eq!(unattended.outcome(), ApprovalOutcome::Allow);
        assert_eq!(
            unattended.reason(),
            TaintGateReason::Autonomy(DecisionReason::Unattended)
        );

        let confirm = gate_with_taint(
            AutonomyLevel::ConfirmAll,
            requiring,
            &untainted,
            reach,
            Some(&scope),
        );
        assert_eq!(confirm.outcome(), ApprovalOutcome::Ask);
        assert_eq!(
            confirm.reason(),
            TaintGateReason::Autonomy(DecisionReason::ConfirmAll)
        );

        let scoped_in = gate_with_taint(
            AutonomyLevel::Scoped,
            requiring,
            &untainted,
            reach,
            Some(&scope),
        );
        assert_eq!(scoped_in.outcome(), ApprovalOutcome::Allow);
        assert_eq!(
            scoped_in.reason(),
            TaintGateReason::Autonomy(DecisionReason::ScopedApproved)
        );

        let scoped_out = gate_with_taint(
            AutonomyLevel::Scoped,
            ActionAssessment::requiring_approval(Some(ActionCategory::RunAsRoot)),
            &untainted,
            reach,
            Some(&TaskScope::new([ActionCategory::AddFolder]).expect("scope")),
        );
        assert_eq!(scoped_out.outcome(), ApprovalOutcome::Ask);
        assert_eq!(
            scoped_out.reason(),
            TaintGateReason::Autonomy(DecisionReason::ScopedOutsideScope)
        );

        // Ordinary (non-approval) actions never ask, even outbound.
        let ordinary_outbound = gate_with_taint(
            AutonomyLevel::ConfirmAll,
            ActionAssessment::ordinary(None),
            &untainted,
            reach,
            None,
        );
        assert_eq!(ordinary_outbound.outcome(), ApprovalOutcome::Allow);
        assert_eq!(
            ordinary_outbound.reason(),
            TaintGateReason::Autonomy(DecisionReason::NotApprovalRequiring)
        );
    }

    // Once tainted, actions that stay inside the sandbox still follow the
    // autonomy level and are not blocked by taint.
    let mut tainted = TaskTaint::new();
    tainted.record_outside_content(OutsideContentSource::DownloadedFile);

    let inside_confirm = gate_with_taint(
        AutonomyLevel::ConfirmAll,
        requiring,
        &tainted,
        ActionReach::InsideSandbox,
        Some(&scope),
    );
    assert_eq!(inside_confirm.outcome(), ApprovalOutcome::Ask);
    assert_eq!(
        inside_confirm.reason(),
        TaintGateReason::Autonomy(DecisionReason::ConfirmAll)
    );

    let inside_scoped = gate_with_taint(
        AutonomyLevel::Scoped,
        requiring,
        &tainted,
        ActionReach::InsideSandbox,
        Some(&scope),
    );
    assert_eq!(inside_scoped.outcome(), ApprovalOutcome::Allow);
    assert_eq!(
        inside_scoped.reason(),
        TaintGateReason::Autonomy(DecisionReason::ScopedApproved)
    );

    let inside_unattended = gate_with_taint(
        AutonomyLevel::Unattended,
        requiring,
        &tainted,
        ActionReach::InsideSandbox,
        None,
    );
    assert_eq!(inside_unattended.outcome(), ApprovalOutcome::Allow);
    assert_eq!(
        inside_unattended.reason(),
        TaintGateReason::Autonomy(DecisionReason::Unattended)
    );

    let inside_ordinary = gate_with_taint(
        AutonomyLevel::ConfirmAll,
        ordinary,
        &tainted,
        ActionReach::InsideSandbox,
        None,
    );
    assert_eq!(inside_ordinary.outcome(), ApprovalOutcome::Allow);
    assert_eq!(
        inside_ordinary.reason(),
        TaintGateReason::Autonomy(DecisionReason::NotApprovalRequiring)
    );
    assert!(tainted.is_tainted());
}
