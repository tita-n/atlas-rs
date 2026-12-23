use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use atlas_llm::{
    CatalogError, ModelCatalog, ModelCatalogClient, CATALOG_REFRESH_INTERVAL, MODELS_DEV_URL,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SAMPLE_CATALOG: &str = r#"{
  "openai": {
    "id": "openai",
    "name": "OpenAI",
    "api": "https://api.openai.com/v1",
    "env": ["OPENAI_API_KEY"],
    "doc": "https://platform.openai.com/docs",
    "models": {
      "gpt-4o": {
        "id": "gpt-4o",
        "name": "GPT-4o",
        "limit": {"context": 128000, "output": 16384},
        "cost": {"input": 2.5, "output": 10, "cache_read": 1.25, "cache_write": 3.75},
        "reasoning": false,
        "tool_call": true
      },
      "o3": {
        "id": "o3",
        "name": "o3",
        "limit": {"context": 200000, "output": 100000},
        "reasoning": true,
        "tool_call": true
      },
      "no-limits": {
        "id": "no-limits",
        "name": "No Limits"
      }
    }
  },
  "anthropic": {
    "id": "anthropic",
    "name": "Anthropic",
    "api": "https://api.anthropic.com/v1",
    "env": ["ANTHROPIC_API_KEY"],
    "models": {
      "claude-sonnet": {
        "id": "claude-sonnet",
        "name": "Claude Sonnet",
        "limit": {"context": 200000, "output": 64000},
        "cost": {"input": 3, "output": 15, "cache_read": 0.3},
        "reasoning": true,
        "tool_call": true
      }
    }
  }
}"#;

#[test]
fn parses_providers_models_context_and_price() {
    let catalog = ModelCatalog::from_json(SAMPLE_CATALOG).expect("parse catalog");
    assert_eq!(catalog.providers.len(), 2);

    let openai = catalog.provider("openai").expect("openai provider");
    assert_eq!(openai.id, "openai");
    assert_eq!(openai.name, "OpenAI");
    assert_eq!(
        openai.api_base.as_deref(),
        Some("https://api.openai.com/v1")
    );
    assert_eq!(openai.env, vec!["OPENAI_API_KEY".to_owned()]);
    assert_eq!(
        openai.doc.as_deref(),
        Some("https://platform.openai.com/docs")
    );
    assert_eq!(openai.models.len(), 3);

    let gpt = catalog.model("openai", "gpt-4o").expect("gpt-4o");
    assert_eq!(gpt.name, "GPT-4o");
    assert_eq!(gpt.context_window, Some(128_000));
    assert_eq!(gpt.max_output_tokens, Some(16_384));
    let cost = gpt.cost.as_ref().expect("gpt cost");
    assert_eq!(cost.input_per_million, 2.5);
    assert_eq!(cost.output_per_million, 10.0);
    assert_eq!(cost.cache_read_per_million, Some(1.25));
    assert_eq!(cost.cache_write_per_million, Some(3.75));
    assert!(!gpt.reasoning);
    assert!(gpt.tool_call);

    let o3 = catalog.model("openai", "o3").expect("o3");
    assert!(o3.cost.is_none());
    assert_eq!(o3.context_window, Some(200_000));
    assert!(o3.reasoning);

    let claude = catalog.model("anthropic", "claude-sonnet").expect("claude");
    assert_eq!(claude.context_window, Some(200_000));
    assert_eq!(claude.max_output_tokens, Some(64_000));
    let claude_cost = claude.cost.as_ref().expect("claude cost");
    assert_eq!(claude_cost.input_per_million, 3.0);
    assert_eq!(claude_cost.output_per_million, 15.0);
    assert_eq!(claude_cost.cache_read_per_million, Some(0.3));
    assert_eq!(claude_cost.cache_write_per_million, None);

    let no_limits = catalog.model("openai", "no-limits").expect("no-limits");
    assert_eq!(no_limits.name, "No Limits");
    assert_eq!(no_limits.context_window, None);
    assert_eq!(no_limits.max_output_tokens, None);
    assert!(no_limits.cost.is_none());
    assert!(!no_limits.reasoning);
    assert!(!no_limits.tool_call);

    assert!(catalog.provider("missing").is_none());
    assert!(catalog.model("openai", "missing").is_none());
    assert!(catalog.model("missing", "gpt-4o").is_none());
    assert!(matches!(
        ModelCatalog::from_json("not json"),
        Err(CatalogError::Invalid(_))
    ));
    assert_eq!(MODELS_DEV_URL, "https://models.dev/api.json");
    assert_eq!(CATALOG_REFRESH_INTERVAL, Duration::from_secs(86_400));
}

struct ScriptedResponse {
    status: u16,
    body: String,
}

async fn read_request_head(stream: &mut TcpStream) {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let read = stream.read(&mut chunk).await.expect("read request");
        assert!(read > 0, "connection closed before request headers");
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
}

async fn spawn_server(responses: Vec<ScriptedResponse>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind catalog server");
    let address = listener.local_addr().expect("catalog server address");
    let requests = Arc::new(AtomicUsize::new(0));
    let requests_task = Arc::clone(&requests);
    tokio::spawn(async move {
        for response in responses {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            read_request_head(&mut stream).await;
            requests_task.fetch_add(1, Ordering::SeqCst);
            let reason = match response.status {
                200 => "OK",
                500 => "Internal Server Error",
                _ => "Status",
            };
            let reply = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response.status,
                reason,
                response.body.len(),
                response.body
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{address}/api.json"), requests)
}

fn catalog_body(model_id: &str, context: u64) -> String {
    format!(
        r#"{{"openai":{{"id":"openai","name":"OpenAI","api":"https://api.openai.com/v1","env":["OPENAI_API_KEY"],"models":{{"{model_id}":{{"id":"{model_id}","name":"{model_id}","limit":{{"context":{context},"output":4096}},"cost":{{"input":1.0,"output":2.0}},"reasoning":false,"tool_call":true}}}}}}}}"#
    )
}

#[tokio::test]
async fn caches_catalog_and_refreshes_after_a_day() {
    let root = tempfile::tempdir().expect("tempdir");
    let cache_path = root.path().join("models.dev.json");
    let (url, requests) = spawn_server(vec![
        ScriptedResponse {
            status: 200,
            body: catalog_body("first", 1000),
        },
        ScriptedResponse {
            status: 200,
            body: catalog_body("second", 2000),
        },
    ])
    .await;
    let client = ModelCatalogClient::new(&cache_path)
        .expect("client")
        .with_source_url(url)
        .expect("source url");
    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    let first = client.load(t0).await.expect("initial catalog");
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        first
            .model("openai", "first")
            .expect("first")
            .context_window,
        Some(1000)
    );
    let mode = fs::metadata(&cache_path)
        .expect("cache metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "catalog cache must be private");
    assert!(fs::read_to_string(&cache_path)
        .expect("cache contents")
        .contains("first"));

    let cached = client
        .load(t0 + Duration::from_secs(23 * 3600 + 59 * 60))
        .await
        .expect("fresh cache");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "fresh cache skips fetch"
    );
    assert!(cached.model("openai", "second").is_none());
    assert!(cached.model("openai", "first").is_some());

    let refreshed = client
        .load(t0 + Duration::from_secs(24 * 3600))
        .await
        .expect("daily refresh");
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    assert_eq!(
        refreshed
            .model("openai", "second")
            .expect("second")
            .context_window,
        Some(2000)
    );
    assert!(fs::read_to_string(&cache_path)
        .expect("updated cache contents")
        .contains("second"));

    let again = client
        .load(t0 + Duration::from_secs(24 * 3600 + 60))
        .await
        .expect("refreshed cache is fresh");
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    assert!(again.model("openai", "second").is_some());
}

#[tokio::test]
async fn falls_back_to_stale_cache_when_refresh_fails() {
    let root = tempfile::tempdir().expect("tempdir");
    let cache_path = root.path().join("models.dev.json");
    let (url, requests) = spawn_server(vec![
        ScriptedResponse {
            status: 200,
            body: catalog_body("cached", 1000),
        },
        ScriptedResponse {
            status: 500,
            body: r#"{"error":{"message":"upstream down"}}"#.to_owned(),
        },
    ])
    .await;
    let client = ModelCatalogClient::new(&cache_path)
        .expect("client")
        .with_source_url(url)
        .expect("source url");
    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    client.load(t0).await.expect("initial catalog");

    let stale_ok = client
        .load(t0 + Duration::from_secs(25 * 3600))
        .await
        .expect("stale cache fallback");
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    assert_eq!(
        stale_ok
            .model("openai", "cached")
            .expect("cached model")
            .context_window,
        Some(1000)
    );
}

#[tokio::test]
async fn reports_fetch_errors_without_cache_and_recovers_from_corrupt_cache() {
    let root = tempfile::tempdir().expect("tempdir");
    let missing_cache = root.path().join("missing.json");
    let (error_url, _requests) = spawn_server(vec![ScriptedResponse {
        status: 500,
        body: r#"{"error":{"message":"upstream down"}}"#.to_owned(),
    }])
    .await;
    let failing = ModelCatalogClient::new(&missing_cache)
        .expect("client")
        .with_source_url(error_url)
        .expect("source url");
    let error = failing
        .load(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .await
        .expect_err("fetch must fail");
    match error {
        CatalogError::Api { status, message } => {
            assert_eq!(status, 500);
            assert!(message.contains("upstream down"), "message was {message:?}");
        }
        other => panic!("expected Api error, got {other:?}"),
    }

    let corrupt_cache = root.path().join("corrupt.json");
    fs::write(&corrupt_cache, "{not a valid cache envelope").expect("write corrupt cache");
    let (url, requests) = spawn_server(vec![ScriptedResponse {
        status: 200,
        body: catalog_body("repaired", 4096),
    }])
    .await;
    let client = ModelCatalogClient::new(&corrupt_cache)
        .expect("client")
        .with_source_url(url)
        .expect("source url");
    let repaired = client
        .load(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .await
        .expect("corrupt cache triggers fetch");
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert!(repaired.model("openai", "repaired").is_some());
}

#[tokio::test]
async fn refuses_symlinked_cache_path() {
    let root = tempfile::tempdir().expect("tempdir");
    let target = root.path().join("target.json");
    fs::write(&target, "do not touch").expect("target file");
    let cache_path = root.path().join("models.dev.json");
    symlink(&target, &cache_path).expect("symlink cache");
    let (url, requests) = spawn_server(vec![ScriptedResponse {
        status: 200,
        body: catalog_body("fresh", 1000),
    }])
    .await;
    let client = ModelCatalogClient::new(&cache_path)
        .expect("client")
        .with_source_url(url)
        .expect("source url");
    let error = client
        .load(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .await
        .expect_err("symlink cache must be refused");
    assert!(matches!(error, CatalogError::Cache(_)), "got {error:?}");
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read_to_string(&target).expect("target contents"),
        "do not touch"
    );
    assert!(fs::symlink_metadata(&cache_path)
        .expect("cache metadata")
        .file_type()
        .is_symlink());
}
