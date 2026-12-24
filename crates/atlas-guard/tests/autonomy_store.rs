use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_guard::autonomy::{
    confirmation_phrase_for, describe_level, AutonomyError, AutonomyLevel,
};
use atlas_guard::autonomy_store::{AutonomyChange, AutonomyStore, EvidenceState};
use tempfile::TempDir;

fn temp_paths(root: &Path) -> AtlasPaths {
    AtlasPaths::resolve(&XdgEnv {
        home: Some(root.join("home")),
        xdg_config_home: Some(root.join("config")),
        xdg_data_home: Some(root.join("data")),
        xdg_cache_home: Some(root.join("cache")),
        xdg_state_home: Some(root.join("state")),
        xdg_runtime_dir: Some(root.join("runtime")),
    })
    .expect("paths")
}

fn fixture(prefix: &str) -> (TempDir, AtlasPaths) {
    let root = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .expect("tempdir");
    let paths = temp_paths(root.path());
    paths.ensure_private_dirs().expect("private dirs");
    (root, paths)
}

fn assert_private(path: &Path) {
    let mode = fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{} must be 0600", path.display());
}

#[test]
fn lowering_shows_red_warning_and_requires_typed_confirmation() {
    let (_root, paths) = fixture("atlas-autonomy-ceremony-");
    let store = AutonomyStore::new(&paths);

    let initial = store.status();
    assert_eq!(initial.level(), AutonomyLevel::ConfirmAll);
    assert_eq!(initial.changed_at(), None);
    assert_eq!(initial.evidence(), &EvidenceState::Default);
    assert!(!paths.autonomy_file().exists());
    assert!(!paths.autonomy_evidence_file().exists());

    assert!(!describe_level(AutonomyLevel::ConfirmAll).requires_friction);
    assert_eq!(confirmation_phrase_for(AutonomyLevel::ConfirmAll), None);
    let scoped = describe_level(AutonomyLevel::Scoped);
    let unattended = describe_level(AutonomyLevel::Unattended);
    assert!(scoped.requires_friction);
    assert!(unattended.requires_friction);
    assert_eq!(
        confirmation_phrase_for(AutonomyLevel::Scoped),
        Some("I ACCEPT SCOPED APPROVAL")
    );
    assert_eq!(
        confirmation_phrase_for(AutonomyLevel::Unattended),
        Some("I ACCEPT UNATTENDED")
    );
    assert_ne!(
        confirmation_phrase_for(AutonomyLevel::Scoped),
        confirmation_phrase_for(AutonomyLevel::Unattended)
    );
    assert!(unattended.risk.contains("undo"));
    assert!(scoped.risk.to_lowercase().contains("scope"));
    assert!(scoped.risk.len() > 20);
    assert!(unattended.risk.len() > 20);

    let requested = store
        .set_level(AutonomyLevel::Scoped, None)
        .expect("confirmation prompt");
    let (warning, phrase) = match requested {
        AutonomyChange::ConfirmationRequired { warning, phrase } => (warning, phrase),
        other => panic!("expected confirmation request, got {other:?}"),
    };
    assert_eq!(phrase, "I ACCEPT SCOPED APPROVAL");
    assert!(warning.starts_with("\x1b[31m"), "warning: {warning:?}");
    assert!(warning.ends_with("\x1b[0m"), "warning: {warning:?}");
    assert!(warning.contains("RED WARNING"), "warning: {warning}");
    assert!(warning.contains("Scoped approval"), "warning: {warning}");
    assert!(warning.contains(scoped.risk), "warning: {warning}");
    assert!(warning.contains(phrase), "warning: {warning}");
    assert!(!paths.autonomy_file().exists());
    assert!(!paths.autonomy_evidence_file().exists());

    assert!(matches!(
        store.set_level(AutonomyLevel::Scoped, Some("yes")),
        Err(AutonomyError::ConfirmationMismatch { .. })
    ));
    assert!(matches!(
        store.set_level(AutonomyLevel::Scoped, Some("i accept scoped approval")),
        Err(AutonomyError::ConfirmationMismatch { .. })
    ));
    assert!(!paths.autonomy_file().exists());

    let applied = store
        .set_level(AutonomyLevel::Scoped, Some("I ACCEPT SCOPED APPROVAL"))
        .expect("typed confirmation applies");
    let scoped_settings = match applied {
        AutonomyChange::Applied(settings) => settings,
        other => panic!("expected applied, got {other:?}"),
    };
    assert_eq!(scoped_settings.level, AutonomyLevel::Scoped);
    assert!(scoped_settings.changed_at > 0);
    assert_private(&paths.autonomy_file());
    assert_private(&paths.autonomy_evidence_file());

    let raw = fs::read_to_string(paths.autonomy_file()).expect("settings file");
    assert!(raw.contains("\"level\":\"scoped\""), "raw: {raw}");
    assert!(!raw.to_lowercase().contains("secret"));
    assert!(!raw.to_lowercase().contains("api_key"));
    assert_eq!(
        fs::read_to_string(paths.autonomy_evidence_file())
            .expect("evidence file")
            .trim()
            .len(),
        64,
        "SHA-256 hex digest"
    );

    let verified = store.status();
    assert_eq!(verified.level(), AutonomyLevel::Scoped);
    assert_eq!(verified.changed_at(), Some(scoped_settings.changed_at));
    assert_eq!(verified.evidence(), &EvidenceState::Verified);
    assert_eq!(
        AutonomyStore::new(&paths).status().level(),
        AutonomyLevel::Scoped,
        "fresh store reads the persisted level"
    );

    let second = store
        .set_level(AutonomyLevel::Unattended, None)
        .expect("confirmation for unattended");
    match second {
        AutonomyChange::ConfirmationRequired { warning, phrase } => {
            assert_eq!(phrase, "I ACCEPT UNATTENDED");
            assert!(warning.starts_with("\x1b[31m"));
            assert!(warning.contains("Unattended"));
            assert!(warning.contains(unattended.risk));
            assert!(warning.contains(phrase));
        }
        other => panic!("expected confirmation request, got {other:?}"),
    }
    assert!(matches!(
        store.set_level(AutonomyLevel::Unattended, Some("I ACCEPT SCOPED APPROVAL")),
        Err(AutonomyError::ConfirmationMismatch { .. })
    ));
    assert_eq!(store.status().level(), AutonomyLevel::Scoped);
    let unattended_settings = match store
        .set_level(AutonomyLevel::Unattended, Some("I ACCEPT UNATTENDED"))
        .expect("typed confirmation")
    {
        AutonomyChange::Applied(settings) => settings,
        other => panic!("expected applied, got {other:?}"),
    };
    assert_eq!(unattended_settings.level, AutonomyLevel::Unattended);
    assert_eq!(store.status().level(), AutonomyLevel::Unattended);
    assert_eq!(store.status().evidence(), &EvidenceState::Verified);

    // Raising supervision needs no typed confirmation.
    let raised = store
        .set_level(AutonomyLevel::Scoped, None)
        .expect("raising requires no friction");
    assert!(matches!(raised, AutonomyChange::Applied(_)));
    let restored = store
        .set_level(AutonomyLevel::ConfirmAll, None)
        .expect("restoring default requires no friction");
    match restored {
        AutonomyChange::Applied(settings) => {
            assert_eq!(settings.level, AutonomyLevel::ConfirmAll);
        }
        other => panic!("expected applied, got {other:?}"),
    }
    let same = store
        .set_level(AutonomyLevel::ConfirmAll, None)
        .expect("same level requires no friction");
    assert!(matches!(same, AutonomyChange::Applied(_)));
    assert_eq!(store.status().level(), AutonomyLevel::ConfirmAll);
    assert_eq!(store.status().evidence(), &EvidenceState::Verified);
}

#[test]
fn tampering_with_settings_or_evidence_fails_safe_to_confirm_all() {
    let (_root, paths) = fixture("atlas-autonomy-tamper-");
    let store = AutonomyStore::new(&paths);
    store
        .set_level(AutonomyLevel::Scoped, Some("I ACCEPT SCOPED APPROVAL"))
        .expect("save scoped");
    let saved_settings = fs::read(paths.autonomy_file()).expect("saved settings");
    let saved_evidence = fs::read(paths.autonomy_evidence_file()).expect("saved evidence");
    assert_eq!(store.status().level(), AutonomyLevel::Scoped);

    // Forge a different level without matching evidence.
    let forged = String::from_utf8(saved_settings.clone())
        .expect("utf8 settings")
        .replace("\"scoped\"", "\"unattended\"");
    fs::write(paths.autonomy_file(), forged.as_bytes()).expect("forge settings");
    let tampered = store.status();
    assert_eq!(tampered.level(), AutonomyLevel::ConfirmAll);
    assert_eq!(tampered.changed_at(), None);
    match tampered.evidence() {
        EvidenceState::Tampered { reason } => {
            assert!(reason.contains("digest"), "reason: {reason}");
        }
        other => panic!("expected tampered evidence, got {other:?}"),
    }

    // A tampered store is treated as default, so lowering still requires the
    // typed confirmation and never trusts the forged level.
    assert!(matches!(
        store.set_level(AutonomyLevel::Unattended, None),
        Ok(AutonomyChange::ConfirmationRequired { .. })
    ));

    // Restore valid files, then remove the evidence file.
    fs::write(paths.autonomy_file(), &saved_settings).expect("restore settings");
    fs::write(paths.autonomy_evidence_file(), &saved_evidence).expect("restore evidence");
    assert_eq!(store.status().evidence(), &EvidenceState::Verified);
    fs::remove_file(paths.autonomy_evidence_file()).expect("remove evidence");
    assert_eq!(store.status().level(), AutonomyLevel::ConfirmAll);
    assert!(matches!(
        store.status().evidence(),
        EvidenceState::Tampered { .. }
    ));

    // Wrong digest.
    fs::write(paths.autonomy_evidence_file(), b"0000").expect("bad evidence");
    assert!(matches!(
        store.status().evidence(),
        EvidenceState::Tampered { .. }
    ));
    fs::write(paths.autonomy_evidence_file(), &saved_evidence).expect("restore evidence");
    assert_eq!(store.status().evidence(), &EvidenceState::Verified);

    // Corrupt settings JSON.
    fs::write(paths.autonomy_file(), b"{{{ not json").expect("corrupt settings");
    assert_eq!(store.status().level(), AutonomyLevel::ConfirmAll);
    assert!(matches!(
        store.status().evidence(),
        EvidenceState::Tampered { .. }
    ));

    // Unknown fields in settings JSON are rejected fail-closed.
    let with_extra = String::from_utf8(saved_settings.clone())
        .expect("utf8 settings")
        .replace('}', ",\"extra\":true}");
    fs::write(paths.autonomy_file(), with_extra.as_bytes()).expect("extra field");
    fs::write(paths.autonomy_evidence_file(), b"ignored").expect("bad evidence");
    assert_eq!(store.status().level(), AutonomyLevel::ConfirmAll);

    // Evidence without any settings file is suspicious.
    fs::remove_file(paths.autonomy_file()).expect("remove settings");
    assert!(matches!(
        store.status().evidence(),
        EvidenceState::Tampered { .. }
    ));
    fs::remove_file(paths.autonomy_evidence_file()).expect("remove evidence");
    assert_eq!(store.status().evidence(), &EvidenceState::Default);
    assert_eq!(store.status().level(), AutonomyLevel::ConfirmAll);
}

#[test]
fn symlinked_autonomy_paths_are_refused_without_touching_targets() {
    let (root, paths) = fixture("atlas-autonomy-symlink-");
    let store = AutonomyStore::new(&paths);
    let target = root.path().join("target.json");
    fs::write(&target, b"untouched\n").expect("target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("target mode");
    std::os::unix::fs::symlink(&target, paths.autonomy_file()).expect("settings symlink");

    let status = store.status();
    assert_eq!(status.level(), AutonomyLevel::ConfirmAll);
    match status.evidence() {
        EvidenceState::Tampered { reason } => {
            assert!(reason.contains("symlink"), "reason: {reason}");
        }
        other => panic!("expected tampered, got {other:?}"),
    }

    assert!(matches!(
        store.set_level(AutonomyLevel::ConfirmAll, None),
        Err(AutonomyError::Storage { .. })
    ));
    assert_eq!(
        fs::read_to_string(&target).expect("target contents"),
        "untouched\n"
    );
    assert_eq!(
        fs::read_to_string(paths.autonomy_file()).expect("symlink still points"),
        "untouched\n"
    );
    assert!(!paths.autonomy_evidence_file().exists());

    fs::remove_file(paths.autonomy_file()).expect("remove symlink");
    let evidence_target = root.path().join("evidence-target");
    fs::write(&evidence_target, b"untouched-evidence\n").expect("evidence target");
    std::os::unix::fs::symlink(&evidence_target, paths.autonomy_evidence_file())
        .expect("evidence symlink");
    assert!(matches!(
        store.set_level(AutonomyLevel::ConfirmAll, None),
        Err(AutonomyError::Storage { .. })
    ));
    assert_eq!(
        fs::read_to_string(&evidence_target).expect("evidence target contents"),
        "untouched-evidence\n"
    );
    assert!(!paths.autonomy_file().exists());
}
