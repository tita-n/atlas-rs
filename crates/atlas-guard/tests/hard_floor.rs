use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use atlas_guard::autonomy::{
    ActionAssessment, ActionCategory, ApprovalOutcome, AutonomyLevel, DecisionReason, TaskScope,
};
use atlas_guard::hard_floor::{
    gate_with_hard_floor, hard_floor_verdict, GateReason, HardFloorAction, HardFloorContext,
    HardFloorError, HardFloorKind, SafetyComponent,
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

fn home_context(home: &Path) -> HardFloorContext {
    HardFloorContext::new(home).expect("home context")
}

fn fixture_home() -> (tempfile::TempDir, PathBuf, HardFloorContext) {
    let root = tempfile::Builder::new()
        .prefix("atlas-hard-floor-")
        .tempdir()
        .expect("tempdir");
    let home = root.path().join("home");
    fs::create_dir(&home).expect("home dir");
    fs::create_dir(home.join("scratch")).expect("scratch dir");
    let context = home_context(&home);
    (root, home, context)
}

#[test]
fn hard_floor_categories_always_ask_at_every_autonomy_level() {
    let (root, home, context) = fixture_home();
    let scope = all_scope();
    let levels = [
        AutonomyLevel::ConfirmAll,
        AutonomyLevel::Scoped,
        AutonomyLevel::Unattended,
    ];

    let cases = [
        (
            HardFloorAction::WipeDisk {
                device: PathBuf::from("/dev/sda"),
            },
            HardFloorKind::DiskOrHomeWipe,
        ),
        (
            HardFloorAction::WipePaths {
                targets: vec![home.clone()],
            },
            HardFloorKind::DiskOrHomeWipe,
        ),
        (
            HardFloorAction::WipePaths {
                targets: vec![home.join("scratch"), PathBuf::from("/")],
            },
            HardFloorKind::DiskOrHomeWipe,
        ),
        (
            HardFloorAction::WipePaths {
                targets: vec![root.path().to_path_buf()],
            },
            HardFloorKind::DiskOrHomeWipe,
        ),
        (
            HardFloorAction::EditSafetyData {
                component: SafetyComponent::Guard,
            },
            HardFloorKind::SafetyDataEdit,
        ),
        (
            HardFloorAction::EditSafetyData {
                component: SafetyComponent::Broker,
            },
            HardFloorKind::SafetyDataEdit,
        ),
        (
            HardFloorAction::EditSafetyData {
                component: SafetyComponent::Audit,
            },
            HardFloorKind::SafetyDataEdit,
        ),
        (HardFloorAction::ApplySelfChange, HardFloorKind::SelfChange),
        (
            HardFloorAction::DisableContainment,
            HardFloorKind::DisableContainment,
        ),
    ];

    for (action, expected_kind) in &cases {
        let verdict = hard_floor_verdict(action, &context);
        assert!(verdict.applies(), "{action:?} must be hard floor");
        assert_eq!(verdict.kind(), Some(*expected_kind), "{action:?}");
        assert!(
            !verdict.explanation().is_empty(),
            "{action:?} needs a plain explanation"
        );

        for level in levels {
            // Even an action marked ordinary, and even an approval-requiring
            // action inside an approved scope, cannot bypass the hard floor.
            for assessment in [
                ActionAssessment::ordinary(Some(ActionCategory::InstallPackage)),
                ActionAssessment::requiring_approval(Some(ActionCategory::InstallPackage)),
            ] {
                let decision =
                    gate_with_hard_floor(level, assessment, action, Some(&scope), &context);
                assert_eq!(
                    decision.outcome(),
                    ApprovalOutcome::Ask,
                    "{action:?} at {level} with {assessment:?}"
                );
                assert_eq!(
                    decision.reason(),
                    GateReason::HardFloor(*expected_kind),
                    "{action:?} at {level}"
                );
            }
        }
    }

    assert_eq!(SafetyComponent::Guard.as_str(), "guard");
    assert_eq!(SafetyComponent::Broker.as_str(), "broker");
    assert_eq!(SafetyComponent::Audit.as_str(), "audit");
    assert_eq!(HardFloorKind::DiskOrHomeWipe.as_str(), "disk_or_home_wipe");
    assert_eq!(HardFloorKind::SafetyDataEdit.as_str(), "safety_data_edit");
    assert_eq!(HardFloorKind::SelfChange.as_str(), "self_change");
    assert_eq!(
        HardFloorKind::DisableContainment.as_str(),
        "disable_containment"
    );
    assert!(HardFloorAction::WipeDisk {
        device: PathBuf::from("/dev/sda")
    }
    .to_string()
    .contains("disk"));
}

#[test]
fn non_floor_actions_still_follow_autonomy_levels() {
    let (_root, _home, context) = fixture_home();
    let scope = all_scope();
    let ordinary = HardFloorAction::Ordinary;
    let verdict = hard_floor_verdict(&ordinary, &context);
    assert!(!verdict.applies());
    assert_eq!(verdict.kind(), None);
    assert_eq!(verdict.explanation(), "");

    let assessment = ActionAssessment::requiring_approval(Some(ActionCategory::InstallPackage));

    let confirm = gate_with_hard_floor(
        AutonomyLevel::ConfirmAll,
        assessment,
        &ordinary,
        Some(&scope),
        &context,
    );
    assert_eq!(confirm.outcome(), ApprovalOutcome::Ask);
    assert_eq!(
        confirm.reason(),
        GateReason::Autonomy(DecisionReason::ConfirmAll)
    );

    let scoped = gate_with_hard_floor(
        AutonomyLevel::Scoped,
        assessment,
        &ordinary,
        Some(&scope),
        &context,
    );
    assert_eq!(scoped.outcome(), ApprovalOutcome::Allow);
    assert_eq!(
        scoped.reason(),
        GateReason::Autonomy(DecisionReason::ScopedApproved)
    );

    let unattended = gate_with_hard_floor(
        AutonomyLevel::Unattended,
        assessment,
        &ordinary,
        None,
        &context,
    );
    assert_eq!(unattended.outcome(), ApprovalOutcome::Allow);
    assert_eq!(
        unattended.reason(),
        GateReason::Autonomy(DecisionReason::Unattended)
    );
}

#[test]
fn home_and_root_wipes_resolve_symlinks_dot_segments_and_never_match_text() {
    let (root, home, context) = fixture_home();
    let scratch = home.join("scratch");
    let sibling = root.path().join("other-home");
    fs::create_dir(&sibling).expect("sibling");

    let home_link = root.path().join("home-link");
    symlink(&home, &home_link).expect("symlink to home");
    let root_link = root.path().join("root-link");
    symlink("/", &root_link).expect("symlink to root");
    let scratch_link = root.path().join("scratch-link");
    symlink(&scratch, &scratch_link).expect("symlink to scratch");
    let loop_a = root.path().join("loop-a");
    let loop_b = root.path().join("loop-b");
    symlink(&loop_b, &loop_a).expect("symlink loop a");
    symlink(&loop_a, &loop_b).expect("symlink loop b");

    let catastrophic = [
        home.clone(),
        home.join("."),
        home.join("scratch").join(".."),
        home.join("..").join("home"),
        root.path().to_path_buf(),
        PathBuf::from("/"),
        PathBuf::from("/."),
        PathBuf::from("/.."),
        home_link.clone(),
        root_link.clone(),
        home.join("missing").join("..").join(".."),
        loop_a.clone(),
        PathBuf::from("relative/path"),
        PathBuf::from(""),
    ];
    for target in &catastrophic {
        let action = HardFloorAction::WipePaths {
            targets: vec![target.clone()],
        };
        assert!(
            hard_floor_verdict(&action, &context).applies(),
            "target {target:?} must trigger the hard floor"
        );
        let nested = HardFloorAction::WipePaths {
            targets: vec![scratch.clone(), target.clone()],
        };
        assert!(
            hard_floor_verdict(&nested, &context).applies(),
            "one catastrophic target in a list must trigger the floor: {target:?}"
        );
    }

    let ordinary = [
        scratch.clone(),
        scratch_link.clone(),
        home.join("missing-child"),
        home.join("missing/child"),
        sibling.clone(),
        PathBuf::from("/tmp/atlas-ordinary-manual-fixture-does-not-exist"),
    ];
    for target in &ordinary {
        let action = HardFloorAction::WipePaths {
            targets: vec![target.clone()],
        };
        let verdict = hard_floor_verdict(&action, &context);
        assert!(
            !verdict.applies(),
            "ordinary target {target:?} must not trigger the floor"
        );
    }

    // Component-wise home matching: /home/tester2 is not /home/tester, while
    // /home, / and the home directory itself are catastrophic.
    let text_home = home_context(Path::new("/home/tester"));
    for target in [
        "/",
        "/home",
        "/home/tester",
        "/home/tester/.",
        "/home/tester/..",
    ] {
        let action = HardFloorAction::WipePaths {
            targets: vec![PathBuf::from(target)],
        };
        assert!(
            hard_floor_verdict(&action, &text_home).applies(),
            "{target} must trigger the floor"
        );
    }
    for target in [
        "/home/tester/scratch",
        "/home/tester2",
        "/home/tester-other",
        "/tmp/atlas",
    ] {
        let action = HardFloorAction::WipePaths {
            targets: vec![PathBuf::from(target)],
        };
        assert!(
            !hard_floor_verdict(&action, &text_home).applies(),
            "{target} must stay ordinary"
        );
    }
}

#[test]
fn hard_floor_context_rejects_empty_or_relative_home() {
    assert!(matches!(
        HardFloorContext::new(""),
        Err(HardFloorError::EmptyHome)
    ));
    assert!(matches!(
        HardFloorContext::new("relative/home"),
        Err(HardFloorError::HomeNotAbsolute { .. })
    ));
    let context = HardFloorContext::new("/home/tester").expect("absolute home");
    assert_eq!(context.home(), Path::new("/home/tester"));
}
