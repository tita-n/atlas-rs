use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use atlas_broker::{
    BrokerAction, BrokerClient, BrokerRequest, BrokerResponse, BrokerServer, GrantScope,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("atlas-broker: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let operation = args.next().ok_or(
        "usage: atlas-broker serve SOCKET DATABASE WORKSPACE | detect SOCKET | prepare SOCKET ACTION_JSON | grant SOCKET SCOPE ACTION_JSON | list-grants SOCKET [SCOPE] | revoke-grant SOCKET ID REASON | run SOCKET SCOPE ACTION_JSON | apply-update SOCKET CANDIDATE_ROOT | apply-update-local CANDIDATE_ROOT",
    )?;
    match operation.as_str() {
        "serve" => {
            let socket = PathBuf::from(
                args.next()
                    .ok_or("serve requires SOCKET DATABASE WORKSPACE")?,
            );
            let database = PathBuf::from(
                args.next()
                    .ok_or("serve requires SOCKET DATABASE WORKSPACE")?,
            );
            let workspace = PathBuf::from(
                args.next()
                    .ok_or("serve requires SOCKET DATABASE WORKSPACE")?,
            );
            ensure_private_parent(&database)?;
            ensure_no_extra(args)?;
            let server = BrokerServer::open(&socket, &database, &workspace)?;
            eprintln!(
                "atlas-broker: serving local requests on {}",
                socket.display()
            );
            server.serve()?;
        }
        "prepare" => {
            let socket = PathBuf::from(args.next().ok_or("prepare requires SOCKET ACTION_JSON")?);
            let action = parse_action(args.next())?;
            ensure_no_extra(args)?;
            print_response(BrokerClient::new(socket).request(&BrokerRequest::Prepare { action })?)?;
        }
        "detect" => {
            let socket = PathBuf::from(args.next().ok_or("detect requires SOCKET")?);
            ensure_no_extra(args)?;
            print_response(
                BrokerClient::new(socket).request(&BrokerRequest::DetectExternalAgents)?,
            )?;
        }
        "grant" => {
            let socket = PathBuf::from(
                args.next()
                    .ok_or("grant requires SOCKET SCOPE ACTION_JSON")?,
            );
            let scope = GrantScope::new(
                &args
                    .next()
                    .ok_or("grant requires SOCKET SCOPE ACTION_JSON")?,
            )?;
            let action = parse_action(args.next())?;
            ensure_no_extra(args)?;
            require_confirmation(&format!(
                "GRANT {} {}",
                scope.as_str(),
                serde_json::to_string(&action)?
            ))?;
            print_response(
                BrokerClient::new(socket).request(&BrokerRequest::Grant { scope, action })?,
            )?;
        }
        "list-grants" => {
            let socket = PathBuf::from(args.next().ok_or("list-grants requires SOCKET")?);
            let scope = args
                .next()
                .map(|value| GrantScope::new(&value))
                .transpose()?;
            ensure_no_extra(args)?;
            print_response(
                BrokerClient::new(socket).request(&BrokerRequest::ListGrants { scope })?,
            )?;
        }
        "revoke-grant" => {
            let socket = PathBuf::from(
                args.next()
                    .ok_or("revoke-grant requires SOCKET ID REASON")?,
            );
            let id = args
                .next()
                .ok_or("revoke-grant requires SOCKET ID REASON")?
                .parse::<i64>()?;
            let reason = args
                .next()
                .ok_or("revoke-grant requires SOCKET ID REASON")?;
            ensure_no_extra(args)?;
            require_confirmation(&format!("REVOKE GRANT {id}: {reason}"))?;
            print_response(
                BrokerClient::new(socket).request(&BrokerRequest::RevokeGrant { id, reason })?,
            )?;
        }
        "run" => {
            let socket = PathBuf::from(args.next().ok_or("run requires SOCKET SCOPE ACTION_JSON")?);
            let scope =
                GrantScope::new(&args.next().ok_or("run requires SOCKET SCOPE ACTION_JSON")?)?;
            let action = parse_action(args.next())?;
            ensure_no_extra(args)?;
            approve_and_execute(BrokerClient::new(socket), scope, action)?;
        }
        "apply-update" => {
            let socket = PathBuf::from(
                args.next()
                    .ok_or("apply-update requires SOCKET CANDIDATE_ROOT")?,
            );
            let candidate = args
                .next()
                .ok_or("apply-update requires SOCKET CANDIDATE_ROOT")?;
            ensure_no_extra(args)?;
            let action = BrokerAction::apply_self_update(&candidate)?;
            let scope = GrantScope::new("self-update")?;
            approve_and_execute(BrokerClient::new(socket), scope, action)?;
        }
        "apply-update-local" => {
            let candidate = args
                .next()
                .ok_or("apply-update-local requires CANDIDATE_ROOT")?;
            ensure_no_extra(args)?;
            let home = PathBuf::from(
                std::env::var_os("HOME").ok_or("HOME is required for broker self-update")?,
            );
            let runtime = PathBuf::from(
                std::env::var_os("XDG_RUNTIME_DIR")
                    .ok_or("XDG_RUNTIME_DIR is required for broker self-update")?,
            );
            let runtime = runtime.join("atlas");
            std::fs::create_dir_all(&runtime)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700))?;
            }
            let data = std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/share"))
                .join("atlas");
            ensure_private_parent(&data.join("atlas.db"))?;
            let local = BrokerServer::open(
                &runtime.join("bootstrap.sock"),
                &data.join("atlas.db"),
                &std::env::current_dir()?,
            )?;
            approve_and_execute_local(
                &local,
                GrantScope::new("self-update")?,
                BrokerAction::apply_self_update(&candidate)?,
            )?;
        }
        _ => return Err("unknown atlas-broker operation".into()),
    }
    Ok(())
}

fn approve_and_execute_local(
    broker: &BrokerServer,
    scope: GrantScope,
    action: BrokerAction,
) -> Result<(), Box<dyn std::error::Error>> {
    let plan = broker.handle(BrokerRequest::Prepare {
        action: action.clone(),
    })?;
    print_response(plan.clone())?;
    let command = plan
        .result
        .as_ref()
        .and_then(|value| value.get("command"))
        .and_then(serde_json::Value::as_str)
        .ok_or("broker action has no command to approve")?
        .to_owned();
    eprintln!(
        "{}",
        plan.result
            .as_ref()
            .and_then(|value| value.get("explanation"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Review this broker action.")
    );
    let pending = broker.handle(BrokerRequest::RequestRootApproval {
        action: action.clone(),
    })?;
    let approval: atlas_broker::RootApproval =
        serde_json::from_value(pending.result.ok_or("broker did not create approval")?)?;
    require_confirmation(&command)?;
    print_response(broker.handle(BrokerRequest::ApproveRootApproval {
        id: approval.id,
        shown_command: command,
    })?)?;
    print_response(broker.handle(BrokerRequest::Execute { scope, action })?)?;
    Ok(())
}

fn approve_and_execute(
    client: BrokerClient,
    scope: GrantScope,
    action: BrokerAction,
) -> Result<(), Box<dyn std::error::Error>> {
    let plan = client.request(&BrokerRequest::Prepare {
        action: action.clone(),
    })?;
    print_response(plan.clone())?;
    let command = plan
        .result
        .as_ref()
        .and_then(|value| value.get("command"))
        .and_then(serde_json::Value::as_str)
        .ok_or("broker action has no command to approve")?
        .to_owned();
    let explanation = plan
        .result
        .as_ref()
        .and_then(|value| value.get("explanation"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("Review this broker action.");
    eprintln!("{explanation}");
    let pending = client.request(&BrokerRequest::RequestRootApproval {
        action: action.clone(),
    })?;
    let approval: atlas_broker::RootApproval =
        serde_json::from_value(pending.result.ok_or("broker did not create approval")?)?;
    require_confirmation(&command)?;
    let approved = client.request(&BrokerRequest::ApproveRootApproval {
        id: approval.id,
        shown_command: command,
    })?;
    print_response(approved)?;
    print_response(client.request(&BrokerRequest::Execute { scope, action })?)?;
    Ok(())
}

fn parse_action(json: Option<String>) -> Result<BrokerAction, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(
        &json.ok_or("missing typed action JSON argument")?,
    )?)
}

fn ensure_no_extra(mut args: impl Iterator<Item = String>) -> Result<(), &'static str> {
    if args.next().is_some() {
        Err("unexpected extra arguments")
    } else {
        Ok(())
    }
}

fn ensure_private_parent(database: &std::path::Path) -> io::Result<()> {
    if let Some(parent) = database.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn require_confirmation(expected: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    writeln!(tty, "Type this exact text to approve:\n{expected}")?;
    tty.flush()?;
    let mut response = String::new();
    io::BufReader::new(tty.try_clone()?).read_line(&mut response)?;
    if response.trim_end_matches(['\r', '\n']) != expected {
        return Err("confirmation did not exactly match; no action was authorized".into());
    }
    Ok(())
}

fn print_response(response: BrokerResponse) -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", serde_json::to_string(&response)?);
    if response.ok {
        Ok(())
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "broker denied request".to_owned())
            .into())
    }
}
