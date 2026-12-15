//! HTTP/1 message boundaries and request/response pairing. The consumer
//! chooses where the evidence lives. This module retains no packet bodies.
use crate::l7::{inspect_l7, L7Protocol};
use std::collections::VecDeque;
const TCP_FLAG_FIN: u8 = 1;
const TCP_FLAG_SYN: u8 = 2;
const TCP_FLAG_RST: u8 = 4;
const TCP_FLAG_ACK: u8 = 16;
#[derive(Clone, Copy)]
pub struct HttpPayload<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
    pub payload_offset: usize,
}
pub struct HttpResponse<'a> {
    pub code: u16,
    pub elapsed: Option<i128>,
    pub summary: &'a str,
    pub detail: &'a str,
    pub id: usize,
}
pub trait HttpSink {
    fn next_id(&self) -> usize;
    fn push(&mut self, event: L7TransactionEvent);
    fn respond(&mut self, index: usize, reply: HttpResponse<'_>);
}
impl L7TransactionEvent {
    pub fn respond(&mut self, reply: HttpResponse<'_>) {
        let HttpResponse {
            code,
            elapsed,
            summary,
            detail,
            id,
        } = reply;
        let event = self;
        let time = elapsed.map_or_else(
            || "—".into(),
            |ns| format!("{:.2} ms", ns as f64 / 1_000_000.0),
        );
        event.primary = format!("{} · {code} · {time}", event.object);
        event.status = code.to_string();
        event.rtt_ns = elapsed;
        event.secondary_summary.push_str(&format!(" ↔ {}", summary));
        event
            .detail
            .push_str(&format!("\n\n{detail}\n{HTTP_FIRST_BYTE_LABEL} {time}"));
        event.evidence.push((id, "HTTP 响应"));
    }
}
pub struct L7TransactionEvent {
    pub focus: usize,
    pub offset: usize,
    pub kind: &'static str,
    pub primary: String,
    pub object: String,
    pub status: String,
    pub rtt_ns: Option<i128>,
    pub secondary_summary: String,
    pub detail: String,
    pub evidence: Vec<(usize, &'static str)>,
}

pub const HTTP_PENDING_LIMIT: usize = 16;
const HTTP_MESSAGES_PER_FRAME: usize = 32;
pub const HTTP_FIRST_BYTE_LABEL: &str = "响应首字节耗时";

#[derive(Default)]
pub struct HttpConnection {
    syn: Option<(usize, u32)>,
    finished: [bool; 2],
    stopped: bool,
    framing_uncertain: bool,
    next_seq: [Option<u32>; 2],
    body_end: [Option<u32>; 2],
    chunked_body: [Option<HttpChunkedBody>; 2],
    client: Option<usize>,
    pending: VecDeque<HttpRequest>,
    overflow: usize,
    // A successful overflow response could establish a tunnel. Preserve that
    // boundary without storing the overflow requests themselves.
    overflow_connect: bool,
}

struct HttpRequest {
    event: usize,
    header_end: u32,
    timestamp: Option<i128>,
    method: String,
}

impl HttpConnection {
    fn observe_tcp(&mut self, direction: usize, tcp: crate::TcpHeaderInfo) -> (u32, usize) {
        let syn = tcp.flags & TCP_FLAG_SYN != 0;
        if syn
            && tcp.flags & TCP_FLAG_ACK == 0
            && (self.syn != Some((direction, tcp.seq)) || self.finished == [true, true])
        {
            *self = Self {
                syn: Some((direction, tcp.seq)),
                ..Self::default()
            };
        }

        let seq = tcp.seq.wrapping_add(u32::from(syn));
        let mut overlap = 0;
        let fin = tcp.flags & TCP_FLAG_FIN != 0;
        if syn || fin || tcp.payload_len > 0 {
            let end = seq
                .wrapping_add(tcp.payload_len as u32)
                .wrapping_add(u32::from(fin));
            let next = &mut self.next_seq[direction];
            if let Some(expected) = *next {
                let distance = expected.wrapping_sub(seq) as i32;
                if distance < 0 {
                    self.framing_uncertain = true;
                }
                overlap = distance.max(0) as usize;
                if (end.wrapping_sub(expected) as i32) > 0 {
                    *next = Some(end);
                }
            } else {
                *next = Some(end);
            }
        }
        if fin {
            self.finished[direction] = true;
        }
        (seq, overlap)
    }

    fn consume_chunked(&mut self, direction: usize, payload: &[u8]) -> Option<usize> {
        let Some(body) = &mut self.chunked_body[direction] else {
            return Some(0);
        };
        if self.framing_uncertain {
            return None;
        }
        match body.consume(payload) {
            Ok(Some(consumed)) => {
                self.chunked_body[direction] = None;
                Some(consumed)
            }
            Ok(None) => None,
            Err(()) => {
                self.framing_uncertain = true;
                None
            }
        }
    }
}

#[derive(Clone, Copy)]
enum HttpBodyFraming {
    Fixed(u32),
    Chunked,
    CloseDelimited,
    Uncertain,
}

const HTTP_CHUNK_LINE_LIMIT: usize = 8192;

#[derive(Default)]
enum HttpChunkPhase {
    #[default]
    Size,
    Data(u64),
    DataCr,
    DataLf,
    Trailers,
}

#[derive(Default)]
struct HttpChunkedBody {
    phase: HttpChunkPhase,
    line: Vec<u8>,
}

impl HttpChunkedBody {
    // The caller passes only new, contiguous TCP bytes. Return the offset of
    // the next message once the empty line after the trailers is consumed.
    fn consume(&mut self, payload: &[u8]) -> Result<Option<usize>, ()> {
        use HttpChunkPhase::*;
        let mut offset = 0;
        while let Some(&byte) = payload.get(offset) {
            match self.phase {
                Data(remaining) => {
                    let consumed = remaining.min((payload.len() - offset) as u64);
                    offset += consumed as usize;
                    self.phase = match remaining - consumed {
                        0 => DataCr,
                        remaining => Data(remaining),
                    };
                }
                DataCr if byte == b'\r' => {
                    self.phase = DataLf;
                    offset += 1;
                }
                DataLf if byte == b'\n' => {
                    self.phase = Size;
                    offset += 1;
                }
                DataCr | DataLf => return Err(()),
                Size | Trailers => {
                    offset += 1;
                    if byte != b'\n' {
                        if self.line.len() == HTTP_CHUNK_LINE_LIMIT
                            || self.line.ends_with(b"\r")
                            || (byte.is_ascii_control() && !matches!(byte, b'\t' | b'\r'))
                        {
                            return Err(());
                        }
                        self.line.push(byte);
                        continue;
                    }
                    let line = self.line.strip_suffix(b"\r").ok_or(())?;
                    if matches!(self.phase, Size) {
                        let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
                        let (size, extensions) = line.split_at(digits);
                        let size = std::str::from_utf8(size).map_err(|_| ())?;
                        let size = u64::from_str_radix(size, 16).map_err(|_| ())?;
                        if extensions.last().is_some_and(u8::is_ascii_whitespace)
                            || !http_parameters(extensions, true).is_some_and(<[u8]>::is_empty)
                        {
                            return Err(());
                        }
                        self.phase = if size == 0 { Trailers } else { Data(size) };
                    } else if line.is_empty() {
                        return Ok(Some(offset));
                    } else {
                        http_field_line(line).ok_or(())?;
                    }
                    self.line.clear();
                }
            }
        }
        Ok(None)
    }
}

fn http_token(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = bytes
        .iter()
        .take_while(|&&byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte))
        .count();
    (len > 0).then(|| bytes.split_at(len))
}

fn http_field_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let (name, rest) = http_token(line)?;
    let value = rest.strip_prefix(b":")?;
    (!value.iter().any(|b| b.is_ascii_control() && *b != b'\t')).then_some((name, value))
}

// Transfer coding parameters require values. Chunk extensions can also be bare tokens.
fn http_parameters(mut rest: &[u8], allow_bare: bool) -> Option<&[u8]> {
    rest = rest.trim_ascii_start();
    while let Some(parameter) = rest.strip_prefix(b";") {
        rest = http_token(parameter.trim_ascii_start())?
            .1
            .trim_ascii_start();
        if let Some(value) = rest.strip_prefix(b"=") {
            let value = value.trim_ascii_start();
            rest = if let Some(mut quoted) = value.strip_prefix(b"\"") {
                loop {
                    match quoted {
                        [b'"', tail @ ..] => break tail,
                        [b'\\', _, tail @ ..] | [_, tail @ ..] => quoted = tail,
                        [] => return None,
                    }
                }
            } else {
                http_token(value)?.1
            };
            rest = rest.trim_ascii_start();
        } else if !allow_bare {
            return None;
        }
    }
    Some(rest)
}

fn http_transfer_codings(mut value: &[u8], mut chunked: bool) -> Option<bool> {
    let mut has_coding = false;
    loop {
        value = value.trim_ascii_start();
        if let Some(rest) = value.strip_prefix(b",") {
            value = rest;
            continue;
        }
        if value.is_empty() {
            return has_coding.then_some(chunked);
        }
        if chunked {
            return None;
        }
        let (coding, rest) = http_token(value)?;
        has_coding = true;
        chunked = coding.eq_ignore_ascii_case(b"chunked");
        let rest = if chunked {
            rest.trim_ascii_start()
        } else {
            http_parameters(rest, false)?
        };
        if rest.is_empty() {
            return Some(chunked);
        }
        value = rest.strip_prefix(b",")?;
    }
}

fn http_body_framing(
    header: &[u8],
    response: Option<u16>,
    request_method: Option<&str>,
) -> HttpBodyFraming {
    use HttpBodyFraming::*;
    if let Some(code) = response {
        if (100..200).contains(&code)
            || matches!(code, 204 | 304)
            || request_method == Some("HEAD")
            || (request_method == Some("CONNECT") && (200..300).contains(&code))
        {
            return Fixed(0);
        }
        if request_method.is_none() {
            return Uncertain;
        }
    }
    let mut length = None;
    let mut transfer_chunked = None;
    let lines = header.strip_suffix(b"\r\n").expect("complete HTTP header");
    let mut lines = lines.split_inclusive(|&byte| byte == b'\n');
    let start_line = lines.next().expect("complete HTTP start line");
    for line in lines {
        let Some((name, value)) = line.strip_suffix(b"\r\n").and_then(http_field_line) else {
            return Uncertain;
        };
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            transfer_chunked = http_transfer_codings(value, transfer_chunked.unwrap_or(false));
            if transfer_chunked.is_none() {
                return Uncertain;
            }
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            let value = value.trim_ascii();
            let parsed = std::str::from_utf8(value)
                .ok()
                .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|value| value.parse::<i32>().ok())
                .map(|length| length as u32);
            let Some(parsed) = parsed else {
                return Uncertain;
            };
            if length
                .replace(parsed)
                .is_some_and(|previous| previous != parsed)
            {
                return Uncertain;
            }
        }
    }
    if let Some(chunked) = transfer_chunked {
        let http11 = if response.is_some() {
            start_line.starts_with(b"HTTP/1.1 ")
        } else {
            start_line.ends_with(b" HTTP/1.1\r\n")
        };
        return if http11 && chunked && length.is_none() {
            Chunked
        } else {
            Uncertain
        };
    }
    match (length, response) {
        (Some(length), _) => Fixed(length),
        (None, Some(_)) => CloseDelimited,
        (None, None) => Fixed(0),
    }
}

#[allow(clippy::too_many_arguments)]
fn observe_http(
    connection: &mut HttpConnection,
    transactions: &mut impl HttpSink,
    segment: HttpPayload<'_>,
    direction: usize,
    seq: u32,
    overlap: usize,
    missing_payload: bool,
    ack: Option<u32>,
    id: usize,
    timestamp: Option<i128>,
    transport: crate::ObservedTransport<'_>,
) {
    let mut offset = overlap;
    if offset >= segment.payload.len() {
        return;
    }
    let Some(consumed) = connection.consume_chunked(direction, &segment.payload[offset..]) else {
        return;
    };
    offset += consumed;
    if let Some(end) = connection.body_end[direction] {
        let remaining = end.wrapping_sub(seq.wrapping_add(offset as u32)) as i32;
        offset += remaining.max(0) as usize;
        if offset > segment.payload.len() {
            return;
        }
        connection.body_end[direction] = None;
    }
    for _ in 0..HTTP_MESSAGES_PER_FRAME {
        if offset >= segment.payload.len() {
            return;
        }
        let payload = &segment.payload[offset..];
        let header_len = payload
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .map(|at| at + 4);
        let header = &payload[..header_len.unwrap_or(payload.len())];
        let Some(layer) = inspect_l7(
            true,
            segment.src_port,
            segment.dst_port,
            header,
            segment.payload_offset + offset,
        )
        .filter(|layer| layer.protocol == L7Protocol::Http) else {
            break;
        };
        let starts_at = seq.wrapping_add(offset as u32);
        let field = |name: &str| layer.fields.iter().find(|field| field.name == name);
        let method = field("HTTP Method").map(|field| field.value.as_str());
        let response = field("HTTP Status Code").and_then(|field| field.value.parse::<u16>().ok());
        let interim = response.is_some_and(|code| (100..200).contains(&code) && code != 101);
        let label = if method.is_some() {
            "HTTP 请求"
        } else {
            "HTTP 响应"
        };
        let status = match (method, interim) {
            (Some(_), _) => "未配对请求",
            (_, true) => "信息响应",
            _ => "未配对响应",
        };
        let mut evidence = vec![(id, label)];
        let mut detail = format!(
            "{} → {}\n{}",
            transport.source, transport.destination, layer.summary
        );
        for field in &layer.fields {
            if matches!(
                field.name.as_str(),
                "HTTP Request Line" | "HTTP Status Line"
            ) || ["Host", "Content-Type", "User-Agent", "Server"]
                .iter()
                .any(|name| {
                    field.name.get(13..).is_some_and(|header| {
                        field.name.starts_with("HTTP Header: ") && header.eq_ignore_ascii_case(name)
                    })
                })
            {
                detail.push_str(&format!("\n{}  {}", field.name, field.value));
            }
        }
        let client = *connection.client.get_or_insert(if method.is_some() {
            direction
        } else {
            1 - direction
        });
        let expected_direction = (client == direction) == method.is_some();
        let queued_method =
            (response.is_some() && expected_direction && !connection.framing_uncertain)
                .then(|| {
                    connection
                        .pending
                        .front()
                        .map(|request| request.method.as_str())
                })
                .flatten();
        let framing = if let Some(header_len) = header_len {
            let framing = http_body_framing(header, response, queued_method);
            if let (HttpBodyFraming::Fixed(length), false) = (framing, missing_payload) {
                let body_start = offset + header_len;
                let captured = (length as usize).min(segment.payload.len() - body_start);
                if captured > 0 {
                    detail.push_str(&format!(
                        "\nHTTP Body  {captured} / {length} bytes captured"
                    ));
                }
                offset = body_start + captured;
                if captured < length as usize {
                    connection.body_end[direction] = Some(
                        starts_at
                            .wrapping_add(header_len as u32)
                            .wrapping_add(length),
                    );
                }
            }
            framing
        } else {
            detail.push_str("\nHTTP 首部不完整");
            HttpBodyFraming::Uncertain
        };
        let trusted = expected_direction
            && !connection.framing_uncertain
            && (!missing_payload || matches!(framing, HttpBodyFraming::Chunked))
            && !matches!(framing, HttpBodyFraming::Uncertain);
        if header_len.is_some() && !trusted {
            detail.push_str("\nHTTP 消息边界未确认");
        } else if matches!(framing, HttpBodyFraming::CloseDelimited) {
            detail.push_str("\nHTTP 正文以连接关闭为界");
        }
        let mut stop = trusted && response == Some(101);
        if let (Some(code), false) = (response, interim) {
            if trusted {
                if let Some(request) = connection.pending.front() {
                    if ack.is_some_and(|ack| ack.wrapping_sub(request.header_end) as i32 >= 0) {
                        let request = connection.pending.pop_front().expect("pending front");
                        let elapsed = timestamp.zip(request.timestamp).and_then(|(rep, req)| {
                            rep.checked_sub(req).filter(|delta| *delta >= 0)
                        });
                        transactions.respond(
                            request.event,
                            HttpResponse {
                                code,
                                elapsed,
                                summary: &layer.summary,
                                detail: &detail,
                                id,
                            },
                        );
                        evidence.clear();
                        stop |= request.method == "CONNECT" && (200..300).contains(&code);
                    } else {
                        connection.framing_uncertain = true;
                    }
                } else if connection.overflow > 0 && ack.is_some() {
                    connection.overflow -= 1;
                    stop |= connection.overflow_connect && (200..300).contains(&code);
                    if connection.overflow == 0 {
                        connection.overflow_connect = false;
                    }
                }
            }
        }
        if !evidence.is_empty() {
            let request_line = field("HTTP Request Line");
            let object = request_line
                .and_then(|field| {
                    field
                        .value
                        .rsplit_once(' ')
                        .map(|(target, _)| target.to_owned())
                })
                .unwrap_or_else(|| {
                    layer
                        .summary
                        .strip_prefix("HTTP ")
                        .unwrap_or(&layer.summary)
                        .to_owned()
                });
            if let (Some(method), Some(header_len)) = (method, header_len) {
                if trusted {
                    if connection.pending.len() < HTTP_PENDING_LIMIT && connection.overflow == 0 {
                        connection.pending.push_back(HttpRequest {
                            event: transactions.next_id(),
                            header_end: starts_at.wrapping_add(header_len as u32),
                            timestamp,
                            method: method.to_owned(),
                        });
                    } else {
                        connection.overflow += 1;
                        connection.overflow_connect |= method == "CONNECT";
                    }
                }
            }
            transactions.push(L7TransactionEvent {
                focus: id,
                offset: layer.offset,
                kind: "HTTP",
                primary: layer.summary.clone(),
                object,
                status: status.into(),
                rtt_ns: None,
                secondary_summary: layer.summary,
                detail,
                evidence,
            });
        }
        if stop {
            connection.stopped = true;
            connection.pending.clear();
            return;
        }
        if !trusted {
            connection.framing_uncertain = true;
            return;
        }
        match framing {
            HttpBodyFraming::Fixed(_) => {}
            HttpBodyFraming::Chunked => {
                offset += header_len.expect("complete chunked header");
                connection.chunked_body[direction] = Some(HttpChunkedBody::default());
                let Some(consumed) =
                    connection.consume_chunked(direction, &segment.payload[offset..])
                else {
                    return;
                };
                offset += consumed;
            }
            _ => {
                connection.framing_uncertain = true;
                return;
            }
        }
    }
    if offset < segment.payload.len() {
        connection.framing_uncertain = true;
    }
}

impl HttpConnection {
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        transactions: &mut impl HttpSink,
        tcp: crate::TcpHeaderInfo,
        reverse: bool,
        transport_payload: Option<HttpPayload<'_>>,
        http_start: bool,
        complete: bool,
        id: usize,
        timestamp: Option<i128>,
        transport: crate::ObservedTransport<'_>,
    ) {
        let connection = self;
        let direction = usize::from(reverse);
        let (seq, overlap) = connection.observe_tcp(direction, tcp);

        let has_new_payload = overlap < tcp.payload_len;
        let missing_payload = has_new_payload
            && transport_payload.map_or(0, |segment| segment.payload.len()) < tcp.payload_len;
        if has_new_payload
            && ((!complete && !missing_payload) || (connection.client.is_none() && !http_start))
        {
            connection.framing_uncertain = true;
        }
        if !connection.stopped
            && tcp.flags & TCP_FLAG_RST == 0
            && (connection.client.is_some() || http_start)
        {
            if let Some(payload) = transport_payload {
                observe_http(
                    connection,
                    transactions,
                    payload,
                    direction,
                    seq,
                    overlap,
                    missing_payload,
                    (tcp.flags & TCP_FLAG_ACK != 0).then_some(tcp.ack),
                    id,
                    timestamp,
                    transport,
                );
            }
        }
        // A capture can contain a complete chunked header before losing the body.
        connection.framing_uncertain |= missing_payload
            || (tcp.flags & TCP_FLAG_FIN != 0 && connection.chunked_body[direction].is_some());
        if tcp.flags & TCP_FLAG_RST != 0 || connection.finished == [true, true] {
            connection.stopped = true;
            connection.pending.clear();
        }
    }
}
