use atlas_core::protocol::{
    ErrorCode, ErrorPayload, Method, Request, RequestParseError, Response, ResponseParseError,
    ResponseResult, StatusInfo,
};
use atlas_core::state::AssistantState;
use bytes::BytesMut;
use tokio_util::codec::{Decoder, Encoder, LinesCodec, LinesCodecError};

fn status_info() -> StatusInfo {
    StatusInfo {
        daemon_version: "0.1.0".to_owned(),
        protocol_version: atlas_core::PROTOCOL_VERSION,
        pid: 4242,
        state: AssistantState::Idle,
        schema_version: 1,
        started_at: 1_700_000_000,
        uptime_seconds: 12,
    }
}

#[test]
fn requests_round_trip_for_every_method() {
    for (method, wire_name) in [
        (Method::Ping, "ping"),
        (Method::Status, "status"),
        (Method::Shutdown, "shutdown"),
    ] {
        let request = Request::new(7, method);
        assert_eq!(request.version, atlas_core::PROTOCOL_VERSION);
        let encoded = serde_json::to_string(&request).expect("serialize request");
        assert!(encoded.contains(&format!("\"method\":\"{wire_name}\"")));
        assert!(!encoded.contains('\n'));
        let decoded = Request::parse(&encoded).expect("parse request");
        assert_eq!(decoded, request);
        assert_eq!(decoded.method.as_str(), wire_name);
    }
}

#[test]
fn malformed_and_invalid_requests_are_rejected() {
    let error = Request::parse("{not json").expect_err("invalid JSON");
    assert!(matches!(error, RequestParseError::Json(_)));
    assert_eq!(error.id(), None);

    for missing in [
        r#"{"version":1,"id":4}"#,
        r#"{"version":1,"method":"ping"}"#,
        r#"{"version":1,"id":4,"method":"ping","extra":true}"#,
        r#"{"version":"1","id":4,"method":"ping"}"#,
    ] {
        let error = Request::parse(missing).expect_err("invalid envelope");
        assert!(matches!(error, RequestParseError::Json(_)), "{missing}");
    }

    let error =
        Request::parse(r#"{"version":2,"id":9,"method":"ping"}"#).expect_err("version must match");
    assert!(matches!(
        error,
        RequestParseError::UnsupportedVersion { id: 9, version: 2 }
    ));
    assert_eq!(error.id(), Some(9));

    let error = Request::parse(r#"{"version":1,"id":10,"method":"reboot"}"#)
        .expect_err("unknown method must fail");
    assert!(matches!(
        error,
        RequestParseError::UnknownMethod { id: 10, .. }
    ));
    assert_eq!(error.id(), Some(10));
}

#[test]
fn responses_round_trip_success_and_error() {
    for (result, expected_type) in [
        (ResponseResult::Pong, "pong"),
        (ResponseResult::Status(status_info()), "status"),
        (ResponseResult::Shutdown, "shutdown"),
    ] {
        let response = Response::ok(11, result.clone());
        let encoded = serde_json::to_string(&response).expect("serialize response");
        assert!(encoded.contains("\"version\":1"));
        assert!(encoded.contains("\"id\":11"));
        assert!(encoded.contains(&format!("\"type\":\"{expected_type}\"")));
        assert!(!encoded.contains("\"error\""));
        let decoded = Response::parse(&encoded).expect("parse response");
        assert_eq!(decoded, response);
        assert!(decoded.error.is_none());
    }

    let response = Response::error(12, ErrorCode::UnknownMethod, "no such method");
    let encoded = serde_json::to_string(&response).expect("serialize error response");
    assert!(encoded.contains("\"code\":\"unknown_method\""));
    assert!(!encoded.contains("\"result\""));
    let decoded = Response::parse(&encoded).expect("parse error response");
    assert_eq!(decoded, response);
    assert!(decoded.result.is_none());
    assert_eq!(
        decoded.error,
        Some(ErrorPayload {
            code: ErrorCode::UnknownMethod,
            message: "no such method".to_owned(),
        })
    );
}

#[test]
fn rejects_invalid_response_shapes() {
    let both = r#"{"version":1,"id":1,"result":{"type":"pong"},"error":{"code":"invalid_request","message":"x"}}"#;
    let error = Response::parse(both).expect_err("both result and error");
    assert!(matches!(error, ResponseParseError::Invalid { id: 1, .. }));

    let neither = r#"{"version":1,"id":2}"#;
    let error = Response::parse(neither).expect_err("neither result nor error");
    assert!(matches!(error, ResponseParseError::Invalid { id: 2, .. }));

    let future = r#"{"version":99,"id":3,"result":{"type":"pong"}}"#;
    let error = Response::parse(future).expect_err("future version");
    assert!(matches!(
        error,
        ResponseParseError::UnsupportedVersion { id: 3, version: 99 }
    ));

    let unknown_field = r#"{"version":1,"id":4,"result":{"type":"pong"},"extra":true}"#;
    assert!(matches!(
        Response::parse(unknown_field).expect_err("unknown field"),
        ResponseParseError::Json(_)
    ));

    assert!(matches!(
        Response::parse("{broken").expect_err("broken JSON"),
        ResponseParseError::Json(_)
    ));
}

#[test]
fn line_framing_reassembles_split_chunks_and_rejects_oversize() {
    let mut encoder = LinesCodec::new();
    let mut encoded = BytesMut::new();
    encoder
        .encode(
            r#"{"version":1,"id":1,"method":"ping"}"#.to_owned(),
            &mut encoded,
        )
        .expect("encode line");
    assert_eq!(encoded[encoded.len() - 1], b'\n');

    let mut decoder = LinesCodec::new_with_max_length(128);
    let mut buffer = BytesMut::new();
    buffer.extend_from_slice(&encoded[..7]);
    assert!(decoder.decode(&mut buffer).expect("partial").is_none());
    buffer.extend_from_slice(&encoded[7..]);
    let line = decoder
        .decode(&mut buffer)
        .expect("complete line")
        .expect("line present");
    assert_eq!(line, r#"{"version":1,"id":1,"method":"ping"}"#);
    assert!(buffer.is_empty());

    let mut small = LinesCodec::new_with_max_length(16);
    let mut oversized = BytesMut::from(&b"0123456789abcdefX"[..]);
    let error = small.decode(&mut oversized).expect_err("over limit");
    assert!(matches!(error, LinesCodecError::MaxLineLengthExceeded));
}
