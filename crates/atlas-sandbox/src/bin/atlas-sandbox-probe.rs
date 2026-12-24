//! In-sandbox isolation probe.
//!
//! Executed inside bubblewrap after the helper has applied Landlock and
//! seccomp. It only reports observed facts; `atlas-sandbox` interprets the
//! report and fails closed if any required property is missing or malformed.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atlas_sandbox::{SANDBOX_HOME, SANDBOX_PATH, SANDBOX_TMPDIR};

fn main() {
    match run() {
        Ok(report) => print!("{report}"),
        Err(message) => {
            eprintln!("atlas-sandbox-probe: {message}");
            std::process::exit(2);
        }
    }
}

fn run() -> Result<String, String> {
    let request = parse_args(env::args_os().skip(1))?;
    let status = read_status()?;
    let current_dir = env::current_dir().map_err(|error| format!("cannot read cwd: {error}"))?;

    let mut output = String::new();
    push(&mut output, "NNP", status_value(&status, "NoNewPrivs"));
    push(&mut output, "SECCOMP", status_value(&status, "Seccomp"));
    push(
        &mut output,
        "SECCOMP_FILTERS",
        status_value(&status, "Seccomp_filters"),
    );
    push(&mut output, "CAP_INH", status_value(&status, "CapInh"));
    push(&mut output, "CAP_PRM", status_value(&status, "CapPrm"));
    push(&mut output, "CAP_EFF", status_value(&status, "CapEff"));
    push(&mut output, "CAP_BND", status_value(&status, "CapBnd"));
    push(&mut output, "CAP_AMB", status_value(&status, "CapAmb"));
    push(
        &mut output,
        "ROOT_WRITE",
        root_write_probe(&request.tmp_marker),
    );
    push(
        &mut output,
        "WORKSPACE_WRITE",
        if workspace_write_probe(&request.tmp_marker) {
            "1"
        } else {
            "0"
        },
    );
    push(
        &mut output,
        "TMP_WRITE",
        if tmp_write_probe(&request.tmp_marker) {
            "1"
        } else {
            "0"
        },
    );
    push(
        &mut output,
        "DEV_NULL",
        if dev_null_probe() { "1" } else { "0" },
    );
    push(
        &mut output,
        "ENV_CLEAN",
        if environment_is_clean(&request.forbidden_env, &current_dir) {
            "1"
        } else {
            "0"
        },
    );
    push(
        &mut output,
        "UNIX_IPC",
        if unix_ipc_probe() { "1" } else { "0" },
    );
    push(
        &mut output,
        "NETWORK_SOCKET",
        network_socket_probe(request.network_enabled),
    );
    push(
        &mut output,
        "HOST_LOOPBACK",
        host_loopback_probe(request.host_loopback, request.network_enabled),
    );
    let (checked, visible) = absent_paths_probe(&request.absent);
    push(&mut output, "ABSENT_PATHS", &checked.to_string());
    push(&mut output, "VISIBLE_PATHS", &visible);
    push(&mut output, "CHECK_DONE", "1");
    Ok(output)
}

fn push(output: &mut String, key: &str, value: &str) {
    output.push_str(key);
    output.push('=');
    output.push_str(value);
    output.push('\n');
}

struct ProbeRequest {
    network_enabled: bool,
    tmp_marker: String,
    host_loopback: SocketAddr,
    absent: Vec<PathBuf>,
    forbidden_env: Vec<String>,
}

fn parse_args<I>(args: I) -> Result<ProbeRequest, String>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut iter = args.into_iter();
    let mut network: Option<bool> = None;
    let mut tmp_marker: Option<String> = None;
    let mut host_loopback: Option<SocketAddr> = None;
    let mut absent = Vec::new();
    let mut forbidden_env = Vec::new();

    while let Some(token) = iter.next() {
        let flag = token
            .to_str()
            .ok_or_else(|| format!("unknown non-UTF-8 argument {:?}", token))?;
        match flag {
            "--network" => {
                if network.is_some() {
                    return Err("duplicate --network".to_owned());
                }
                let value = next_utf8(&mut iter, "--network")?;
                network = Some(match value.as_str() {
                    "isolated" => false,
                    "enabled" => true,
                    other => return Err(format!("invalid --network mode {other:?}")),
                });
            }
            "--tmp-marker" => {
                if tmp_marker.is_some() {
                    return Err("duplicate --tmp-marker".to_owned());
                }
                let value = next_utf8(&mut iter, "--tmp-marker")?;
                validate_marker(&value)?;
                tmp_marker = Some(value);
            }
            "--host-loopback" => {
                if host_loopback.is_some() {
                    return Err("duplicate --host-loopback".to_owned());
                }
                let value = next_utf8(&mut iter, "--host-loopback")?;
                let address = value
                    .parse::<SocketAddr>()
                    .map_err(|error| format!("invalid --host-loopback {value:?}: {error}"))?;
                host_loopback = Some(address);
            }
            "--absent" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value for --absent".to_owned())?;
                if value.is_empty() {
                    return Err("empty --absent path".to_owned());
                }
                absent.push(PathBuf::from(value));
            }
            "--forbidden-env" => {
                let value = next_utf8(&mut iter, "--forbidden-env")?;
                if value.is_empty() {
                    return Err("empty --forbidden-env name".to_owned());
                }
                forbidden_env.push(value);
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    Ok(ProbeRequest {
        network_enabled: network.ok_or_else(|| "missing --network".to_owned())?,
        tmp_marker: tmp_marker.ok_or_else(|| "missing --tmp-marker".to_owned())?,
        host_loopback: host_loopback.ok_or_else(|| "missing --host-loopback".to_owned())?,
        absent,
        forbidden_env,
    })
}

fn next_utf8<I>(iter: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = std::ffi::OsString>,
{
    let value = iter
        .next()
        .ok_or_else(|| format!("missing value for {flag}"))?;
    value
        .into_string()
        .map_err(|_| format!("non-UTF-8 value for {flag}"))
}

fn validate_marker(marker: &str) -> Result<(), String> {
    if marker.is_empty()
        || marker == "."
        || marker == ".."
        || marker.contains('/')
        || marker.contains('\0')
    {
        return Err(format!("invalid --tmp-marker {marker:?}"));
    }
    Ok(())
}

fn read_status() -> Result<BTreeMap<String, String>, String> {
    let text = fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("cannot read /proc/self/status: {error}"))?;
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            fields.insert(key.trim().to_owned(), value.trim().to_owned());
        }
    }
    Ok(fields)
}

fn status_value<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    fields.get(key).map(String::as_str).unwrap_or("missing")
}

fn root_write_probe(marker: &str) -> &'static str {
    let path = PathBuf::from(format!("/atlas-isolation-probe-{marker}"));
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            let _ = file.write_all(b"probe");
            let _ = fs::remove_file(&path);
            "wrote"
        }
        Err(error) if error.raw_os_error() == Some(libc::EACCES) => "denied",
        Err(_) => "blocked-not-landlock",
    }
}

fn workspace_write_probe(marker: &str) -> bool {
    let path = PathBuf::from(format!(".atlas-isolation-probe-{marker}"));
    let result = write_and_verify(&path, b"probe");
    let _ = fs::remove_file(&path);
    result
}

fn tmp_write_probe(marker: &str) -> bool {
    let path = Path::new("/tmp").join(marker);
    write_and_verify(&path, b"probe")
}

fn write_and_verify(path: &Path, expected: &[u8]) -> bool {
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(expected)?;
        drop(file);
        let actual = fs::read(path)?;
        if actual != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "written content did not round-trip",
            ));
        }
        Ok(())
    })();
    result.is_ok()
}

fn dev_null_probe() -> bool {
    OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .and_then(|mut file| file.write_all(b"probe"))
        .is_ok()
}

fn environment_is_clean(forbidden: &[String], current_dir: &Path) -> bool {
    let forbidden: BTreeSet<&str> = forbidden.iter().map(String::as_str).collect();
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    let current_dir = current_dir.as_os_str();

    for (key, value) in env::vars_os() {
        let Some(key) = key.to_str() else {
            return false;
        };
        if forbidden.contains(key) {
            return false;
        }
        let (canonical_key, expected): (&'static str, &std::ffi::OsStr) = match key {
            "PATH" => ("PATH", std::ffi::OsStr::new(SANDBOX_PATH)),
            "HOME" => ("HOME", std::ffi::OsStr::new(SANDBOX_HOME)),
            "TMPDIR" => ("TMPDIR", std::ffi::OsStr::new(SANDBOX_TMPDIR)),
            "PWD" => ("PWD", current_dir),
            _ => return false,
        };
        if value != expected || !seen.insert(canonical_key) {
            return false;
        }
    }

    ["PATH", "HOME", "TMPDIR", "PWD"]
        .iter()
        .all(|key| seen.contains(key))
}

fn unix_ipc_probe() -> bool {
    let result = (|| -> io::Result<()> {
        let (mut left, mut right) = UnixStream::pair()?;
        right.set_read_timeout(Some(Duration::from_secs(1)))?;
        left.write_all(b"ok")?;
        let mut buffer = [0_u8; 2];
        right.read_exact(&mut buffer)?;
        if &buffer != b"ok" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unix IPC payload mismatch",
            ));
        }
        Ok(())
    })();
    result.is_ok()
}

fn network_socket_probe(network_enabled: bool) -> &'static str {
    match TcpListener::bind(("127.0.0.1", 0)) {
        Ok(listener) => {
            drop(listener);
            if network_enabled {
                "allowed"
            } else {
                "unexpected-allowed"
            }
        }
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
            if network_enabled {
                "unexpected-denied"
            } else {
                "denied"
            }
        }
        Err(_) => "error",
    }
}

fn host_loopback_probe(address: SocketAddr, network_enabled: bool) -> &'static str {
    match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
        Ok(_) => {
            if network_enabled {
                "reachable"
            } else {
                "unexpected-reachable"
            }
        }
        Err(_) if !network_enabled => "blocked",
        Err(_) => "error",
    }
}

fn absent_paths_probe(paths: &[PathBuf]) -> (usize, String) {
    let mut visible = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        if fs::symlink_metadata(path).is_ok() {
            visible.push(index.to_string());
        }
    }
    let visible_text = if visible.is_empty() {
        "none".to_owned()
    } else {
        visible.join(",")
    };
    (paths.len(), visible_text)
}
