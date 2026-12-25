use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use atlas_broker::{BrokerAction, BrokerClient, BrokerRequest, GrantScope};
use atlas_guard::audit::AuditStore;
use tempfile::TempDir;

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn separate_broker_process_audits_denial_and_runs_only_a_granted_host_agent() {
    let root = TempDir::new().expect("fixture root");
    let runtime = root.path().join("runtime/atlas");
    let workspace = root.path().join("workspace");
    let data = root.path().join("data/atlas");
    fs::create_dir_all(&runtime).expect("runtime");
    fs::create_dir_all(&workspace).expect("workspace");
    fs::create_dir_all(&data).expect("data");
    fs::set_permissions(
        runtime.parent().expect("runtime parent"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("private runtime parent");
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).expect("private runtime");
    let socket = runtime.join("broker.sock");
    let database = data.join("atlas.db");

    let agent_path = root.path().join("opencode");
    fs::write(&agent_path, "#!/bin/sh\nprintf agent-launched > \"$1\"\n").expect("agent fixture");
    fs::set_permissions(&agent_path, fs::Permissions::from_mode(0o700))
        .expect("agent is executable");
    let effect = root.path().join("agent-effect");
    let action = BrokerAction::launch_external_agent(
        agent_path.to_str().expect("UTF-8 agent path"),
        &[effect.to_str().expect("UTF-8 effect path")],
        workspace.to_str().expect("UTF-8 workspace path"),
    )
    .expect("valid typed agent launch");
    let root_action = BrokerAction::run_as_root(
        "/usr/bin/touch",
        &[root
            .path()
            .join("denied-effect")
            .to_str()
            .expect("UTF-8 denied path")],
    )
    .expect("valid typed root action");
    let scope = GrantScope::new("workspace").expect("scope");

    let mut child = Command::new(env!("CARGO_BIN_EXE_atlas-broker"))
        .args([
            "serve",
            socket.to_str().expect("socket path"),
            database.to_str().expect("database path"),
            workspace.to_str().expect("workspace path"),
        ])
        .env("HOME", root.path())
        .env("XDG_RUNTIME_DIR", root.path().join("runtime"))
        .env("PATH", "/usr/bin:/bin")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start separate broker process");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(socket.exists(), "broker process should create its socket");
    let client = BrokerClient::new(&socket);

    let denied = client
        .request(&BrokerRequest::Execute {
            scope: scope.clone(),
            action: root_action,
        })
        .expect("broker responds to denied action");
    assert!(!denied.ok);
    assert!(!root.path().join("denied-effect").exists());

    let granted = client
        .request(&BrokerRequest::Grant {
            scope: scope.clone(),
            action: action.clone(),
        })
        .expect("broker records explicit grant");
    assert!(granted.ok, "{granted:?}");
    let grant_id = granted
        .result
        .as_ref()
        .and_then(|value| value.get("id"))
        .and_then(serde_json::Value::as_i64)
        .expect("grant id");
    let approved = client
        .request(&BrokerRequest::Execute {
            scope: scope.clone(),
            action: action.clone(),
        })
        .expect("broker executes granted host action");
    assert!(approved.ok, "{approved:?}");
    assert_eq!(
        fs::read_to_string(&effect).expect("host effect file"),
        "agent-launched"
    );
    fs::remove_file(&effect).expect("clear effect before revocation proof");
    let revoked = client
        .request(&BrokerRequest::RevokeGrant {
            id: grant_id,
            reason: "revoked in end-to-end test".to_owned(),
        })
        .expect("revoke grant");
    assert!(revoked.ok);
    let after_revoke = client
        .request(&BrokerRequest::Execute { scope, action })
        .expect("broker denies after revocation");
    assert!(!after_revoke.ok);
    assert!(!effect.exists());

    let audit = AuditStore::open(&database, &workspace)
        .expect("host-side audit DB")
        .events()
        .expect("broker audit rows");
    assert_eq!(audit.len(), 5);
    assert!(audit.iter().all(|event| event.actor == "atlas-broker"));
    assert!(audit[0]
        .payload
        .contains("denied:approval_required_or_invalid"));
    assert!(audit[1].payload.contains("approved:grant_created"));
    assert!(audit[2].payload.contains("approved:completed"));
    assert!(audit[3].payload.contains("approved:grant_revoked"));
    assert!(audit[4].payload.contains("denied:grant_missing_or_revoked"));
    println!(
        "denied: broker_process=true ok={} effect=false audit={}",
        denied.ok, audit[0].payload
    );
    println!(
        "approved: broker_process=true ok={} effect=agent-launched audit={}",
        approved.ok, audit[2].payload
    );
    println!(
        "revoked: ok={} host_effect=false audit={}",
        after_revoke.ok, audit[4].payload
    );

    stop(&mut child);
    assert!(child.try_wait().expect("child status").is_some());
}
