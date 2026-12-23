//! Incremental Server-Sent Events decoding over arbitrary byte chunks.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

#[derive(Debug, Default)]
pub(crate) struct SseDecoder {
    buffer: Vec<u8>,
    event: Option<String>,
    data_lines: Vec<String>,
}

impl SseDecoder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Result<Vec<SseEvent>, String> {
        self.buffer.extend_from_slice(bytes);
        let mut events = Vec::new();
        while let Some(newline) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let mut line_bytes: Vec<u8> = self.buffer.drain(..=newline).collect();
            line_bytes.pop();
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            self.process_line(&line_bytes, &mut events)?;
        }
        Ok(events)
    }

    pub(crate) fn finish(&mut self) -> Result<Vec<SseEvent>, String> {
        let mut events = Vec::new();
        if !self.buffer.is_empty() {
            let mut line_bytes = std::mem::take(&mut self.buffer);
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            self.process_line(&line_bytes, &mut events)?;
        }
        self.dispatch(&mut events);
        Ok(events)
    }

    fn process_line(
        &mut self,
        line_bytes: &[u8],
        events: &mut Vec<SseEvent>,
    ) -> Result<(), String> {
        let line = std::str::from_utf8(line_bytes)
            .map_err(|error| format!("SSE line is not valid UTF-8: {error}"))?;
        if line.is_empty() {
            self.dispatch(events);
            return Ok(());
        }
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "event" => self.event = Some(value.to_owned()),
            "data" => self.data_lines.push(value.to_owned()),
            _ => {}
        }
        Ok(())
    }

    fn dispatch(&mut self, events: &mut Vec<SseEvent>) {
        if self.data_lines.is_empty() {
            self.event = None;
            return;
        }
        let event = self.event.take();
        let data = std::mem::take(&mut self.data_lines).join("\n");
        events.push(SseEvent { event, data });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_in_chunks(input: &[u8], chunk_size: usize) -> Vec<SseEvent> {
        let mut decoder = SseDecoder::new();
        let mut events = Vec::new();
        for chunk in input.chunks(chunk_size) {
            events.extend(decoder.feed(chunk).expect("feed valid SSE"));
        }
        events.extend(decoder.finish().expect("finish valid SSE"));
        events
    }

    #[test]
    fn decodes_events_split_at_every_byte_and_multibyte_utf8() {
        let input = "event: content_block_delta\ndata: {\"text\":\"héllo\"}\n\ndata: [DONE]\n\n";
        let events = decode_in_chunks(input.as_bytes(), 1);
        assert_eq!(
            events,
            vec![
                SseEvent {
                    event: Some("content_block_delta".to_owned()),
                    data: "{\"text\":\"héllo\"}".to_owned(),
                },
                SseEvent {
                    event: None,
                    data: "[DONE]".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn joins_multiple_data_lines_and_handles_crlf_and_comments() {
        let input = ": keepalive\r\ndata: one\r\ndata: two\r\n\r\n";
        let events = decode_in_chunks(input.as_bytes(), 3);
        assert_eq!(
            events,
            vec![SseEvent {
                event: None,
                data: "one\ntwo".to_owned(),
            }]
        );
    }

    #[test]
    fn rejects_invalid_utf8_lines() {
        let mut decoder = SseDecoder::new();
        let error = decoder
            .feed(&[0xff, b'\n'])
            .expect_err("invalid UTF-8 must fail");
        assert!(error.contains("UTF-8"), "error was {error:?}");
    }
}
