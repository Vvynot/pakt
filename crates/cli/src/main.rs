mod analysis;
mod original_stream;

use protocol_analyzer_core::{decode_frame_summary, Capture, PacketAddressFilter};
use std::{
    env,
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::Path,
    process,
};
const USAGE: &str = "Usage: pakt-cli interfaces | analyze <capture> | inspect <capture> [--mac <m>] [--src-mac <m>] [--dst-mac <m>] [--ip <ip>] [--src-ip <ip>] [--dst-ip <ip>] [--protocol <p>] | attribution <capture> | query <capture> <start-ns> <end-ns> [section | --section <section>] [--mac <m>] [--src-mac <m>] [--dst-mac <m>] [--ip <ip>] [--src-ip <ip>] [--dst-ip <ip>] [--protocol <p>] | export-original <capture> <destination> | export-range <capture> <start-ns> <end-ns> <destination> [--section <section>] | capture <interface> <seconds> <output.pcap>";

#[cfg(any(target_os = "linux", target_os = "windows", test))]
static CAPTURE_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "windows")]
extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    CAPTURE_STOP.store(true, std::sync::atomic::Ordering::Release);
    1
}

#[cfg(target_os = "windows")]
fn install_capture_ctrl_handler() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
    }
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
}

#[cfg(target_os = "linux")]
extern "C" fn capture_stop_signal(_sig: std::ffi::c_int) {
    CAPTURE_STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(target_os = "linux")]
fn install_capture_ctrl_handler() {
    const SIGINT: std::ffi::c_int = 2;
    const SIGTERM: std::ffi::c_int = 15;
    extern "C" {
        fn signal(sig: std::ffi::c_int, handler: extern "C" fn(std::ffi::c_int)) -> usize;
    }
    unsafe {
        let _ = signal(SIGINT, capture_stop_signal);
        let _ = signal(SIGTERM, capture_stop_signal);
    }
}

fn arg_str<'a>(arg: &'a OsStr, label: &str) -> Result<&'a str, Box<dyn std::error::Error>> {
    arg.to_str()
        .ok_or_else(|| format!("invalid UTF-8 in {label}").into())
}

fn run(out: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<OsString> = env::args_os().collect();
    run_args(out, &args)
}
fn run_args<S: AsRef<OsStr>>(
    out: &mut impl Write,
    args: &[S],
) -> Result<(), Box<dyn std::error::Error>> {
    if args.len() < 2 {
        return Err(USAGE.into());
    }
    let Some(cmd) = args[1].as_ref().to_str() else {
        return Err(USAGE.into());
    };
    match cmd {
        "-h" | "--help" if args.len() == 2 => {
            writeln!(out, "{USAGE}")?;
            return Ok(());
        }
        "interfaces" if args.len() == 2 => {
            #[cfg(target_os = "linux")]
            {
                for i in protocol_analyzer_core::linux::list_interfaces()? {
                    writeln!(
                        out,
                        "{}\ttype={}\tstate={}\t{}",
                        i.name,
                        i.hardware_type.map_or("unknown".into(), |v| v.to_string()),
                        i.state.unwrap_or("unknown".into()),
                        if i.supported {
                            "supported"
                        } else {
                            "unsupported"
                        }
                    )?;
                }
                return Ok(());
            }
            #[cfg(target_os = "windows")]
            {
                use protocol_analyzer_core::windows::WindowsBackendKind;
                for i in protocol_analyzer_core::windows::list_interfaces()? {
                    let backend = match i.backend {
                        WindowsBackendKind::RawSocket => "raw-sio-rcvall",
                        WindowsBackendKind::Pktmon => "pktmon-l2",
                    };
                    let mac = i.mac.as_deref().unwrap_or("-");
                    writeln!(
                        out,
                        "{}\tbackend={}\tmac={}\t{}",
                        i.id, backend, mac, i.name
                    )?;
                }
                return Ok(());
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                return Err("interface listing is only implemented for Linux and Windows".into());
            }
        }
        "capture" if args.len() == 5 => {
            #[cfg(target_os = "linux")]
            {
                use std::sync::atomic::Ordering;

                let interface = arg_str(args[2].as_ref(), "interface")?;
                let seconds = arg_str(args[3].as_ref(), "capture duration")?
                    .parse::<u64>()
                    .map_err(|e| e.to_string())?;
                if seconds == 0 || seconds > 3600 {
                    return Err("capture duration must be 1..=3600 seconds".into());
                }
                let output_path = Path::new(args[4].as_ref());
                let (path, mut sidecar) = reserve_metadata(output_path)?;
                CAPTURE_STOP.store(false, Ordering::Release);
                install_capture_ctrl_handler();
                let result = protocol_analyzer_core::linux::capture_to_pcap_interruptible(
                    interface,
                    seconds,
                    output_path,
                    &CAPTURE_STOP,
                )
                .map_err(|e| {
                    format!(
                        "{e}; {} is an incomplete reservation, not capture provenance",
                        path.display()
                    )
                })?;
                let stop_reason = if CAPTURE_STOP.load(Ordering::Acquire) {
                    "interrupted"
                } else {
                    "duration-complete"
                };
                let metadata=format!("backend=linux-af-packet\ninterface={interface:?}\nlinktype=1\nsnaplen=65535\ntimestamp=kernel-so-timestampns-realtime\npackets={}\ntruncated={}\nkernel_dropped={:?}\nfiltered=unknown\ndirection=not-recorded\nstop={stop_reason}\nstate=complete\n",result.packets,result.truncated,result.dropped);
                sidecar
                    .write_all(metadata.as_bytes())
                    .and_then(|_| sidecar.flush())
                    .map_err(|e| {
                        format!(
                            "capture saved to {}; metadata {} is incomplete: {e}",
                            output_path.display(),
                            path.display()
                        )
                    })?;
                writeln!(
                    out,
                    "captured={} kernel_dropped={:?} truncated={} metadata={}",
                    result.packets,
                    result.dropped,
                    result.truncated,
                    path.display()
                )?;
                return Ok(());
            }
            #[cfg(target_os = "windows")]
            {
                use protocol_analyzer_core::{
                    windows::{
                        windows_parse::{parse_windows_interface_id, WindowsInterfaceId},
                        WindowsLiveCapture,
                    },
                    LivePcapngWriter,
                };
                use std::sync::atomic::Ordering;
                use std::time::{Duration, Instant};

                let interface = arg_str(args[2].as_ref(), "interface")?;
                let seconds = arg_str(args[3].as_ref(), "capture duration")?
                    .parse::<u64>()
                    .map_err(|e| e.to_string())?;
                if seconds == 0 || seconds > 3600 {
                    return Err("capture duration must be 1..=3600 seconds".into());
                }
                let target = parse_windows_interface_id(interface)?;
                let output_path = Path::new(args[4].as_ref());
                let (output_file, path, mut sidecar) = reserve_capture_output(output_path)?;
                let (backend_tag, linktype, retention_note) = match target {
                    WindowsInterfaceId::Raw(_) => ("windows-raw-sio-rcvall", 101u32, None),
                    WindowsInterfaceId::Pktmon(_) => (
                        "windows-pktmon-live",
                        1u32,
                        Some("Independent adapter stream, maximum 9000 captured bytes per packet. Other link types excluded."),
                    ),
                };
                let cap = match WindowsLiveCapture::start_interface(target, "", false) {
                    Ok(cap) => cap,
                    Err(e) => {
                        drop(output_file);
                        let _ = std::fs::remove_file(output_path);
                        return Err(format!(
                            "{e}; {} is an incomplete reservation, not capture provenance",
                            path.display()
                        )
                        .into());
                    }
                };
                let source = cap.source();
                let mut writer = match LivePcapngWriter::new(
                    io::BufWriter::with_capacity(64 * 1024, output_file),
                    linktype,
                    1_000_000_000,
                    0,
                    0,
                    source.interface.as_deref(),
                    None,
                ) {
                    Ok(writer) => writer,
                    Err(e) => {
                        drop(cap);
                        return Err(format!(
                            "{e}; {} is an incomplete reservation, not capture provenance",
                            path.display()
                        )
                        .into());
                    }
                };
                CAPTURE_STOP.store(false, Ordering::Release);
                install_capture_ctrl_handler();
                let terminal = drive_windows_capture(
                    Duration::from_secs(seconds),
                    Duration::from_secs(2),
                    &CAPTURE_STOP,
                    |n| cap.drain(n),
                    || cap.state(),
                    || cap.stop(),
                    std::thread::sleep,
                    Instant::now,
                    |obs| writer.write_observation(&obs),
                );
                let stats = cap.stats();
                let queue_dropped = stats.queue_dropped;
                drop(cap);
                let packets = writer.packets();
                let truncated = writer.truncated();
                let finish_result = writer.finish().and_then(|buf_writer| {
                    let file = buf_writer
                        .into_inner()
                        .map_err(|e| e.into_error().to_string())?;
                    file.sync_all().map_err(|e| e.to_string())
                });
                let terminal = match (terminal, finish_result) {
                    (
                        WindowsCaptureOutcome::Complete | WindowsCaptureOutcome::Interrupted,
                        Err(e),
                    ) => WindowsCaptureOutcome::Failed(format!(
                        "failed to flush capture output: {e}"
                    )),
                    (other, _) => other,
                };
                let retained_output = match &terminal {
                    WindowsCaptureOutcome::Complete | WindowsCaptureOutcome::Interrupted => true,
                    WindowsCaptureOutcome::Failed(_) | WindowsCaptureOutcome::StopTimeout => {
                        packets > 0
                    }
                };
                let metadata = format_windows_capture_metadata(
                    backend_tag,
                    interface,
                    linktype,
                    packets,
                    truncated,
                    queue_dropped,
                    retention_note,
                    &terminal,
                    retained_output,
                );
                sidecar
                    .write_all(metadata.as_bytes())
                    .and_then(|_| sidecar.flush())
                    .map_err(|e| {
                        format!(
                            "capture saved to {}; metadata {} is incomplete: {e}",
                            output_path.display(),
                            path.display()
                        )
                    })?;
                match terminal {
                    WindowsCaptureOutcome::Complete | WindowsCaptureOutcome::Interrupted => {
                        writeln!(
                            out,
                            "captured={packets} queue_dropped={queue_dropped} truncated={truncated} metadata={}",
                            path.display()
                        )?;
                        return Ok(());
                    }
                    WindowsCaptureOutcome::Failed(reason) => {
                        let suffix = if retained_output {
                            format!(
                                "partial capture ({packets} packets) retained at {}",
                                output_path.display()
                            )
                        } else {
                            "no packets captured".into()
                        };
                        return Err(format!(
                            "capture failed: {reason}; {suffix}; metadata={}",
                            path.display()
                        )
                        .into());
                    }
                    WindowsCaptureOutcome::StopTimeout => {
                        let suffix = if retained_output {
                            format!(
                                "partial capture ({packets} packets) retained at {}",
                                output_path.display()
                            )
                        } else {
                            "no packets captured".into()
                        };
                        return Err(format!(
                            "capture worker did not stop within timeout; {suffix}; metadata={}",
                            path.display()
                        )
                        .into());
                    }
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                return Err("live capture backend is only implemented for Linux and Windows".into());
            }
        }
        "analyze" if args.len() == 3 => return analysis::analyze(out, Path::new(args[2].as_ref())),
        "export-original" if args.len() == 4 => {
            original_stream::export(Path::new(args[2].as_ref()), Path::new(args[3].as_ref()))?;
            writeln!(out, "exported original capture")?;
            return Ok(());
        }
        "attribution" if args.len() == 3 => {
            let cap = Capture::open(Path::new(args[2].as_ref()))?;
            print_attribution(out, &cap)?;
        }
        "inspect" if args.len() >= 3 => {
            let (filter, _) = parse_filter_flags(&args[3..], false)?;
            let cap = Capture::open(Path::new(args[2].as_ref()))?;
            writeln!(
                out,
                "format={} packets={} truncated={} dropped={:?} filtered={:?}",
                cap.format,
                cap.packets.len(),
                cap.quality.truncated,
                cap.quality.dropped,
                cap.quality.filtered
            )?;
            for p in &cap.packets {
                if !filter.is_empty() && !filter.matches(&decode_frame_summary(p.linktype, &p.data))
                {
                    continue;
                }
                print_packet(out, p)?;
            }
        }
        "query" if args.len() >= 5 => {
            let a = number(arg_str(args[3].as_ref(), "start timestamp")?)?;
            let b = number(arg_str(args[4].as_ref(), "end timestamp")?)?;
            if a > b {
                return Err("start must be <= end".into());
            }
            let (positional_section, flag_slice) = match args.get(5) {
                Some(arg) if arg.as_ref().to_str().is_some_and(|s| s.starts_with("--")) => {
                    (None, &args[5..])
                }
                Some(arg) => {
                    let text = arg.as_ref().to_str().ok_or("invalid section")?;
                    (
                        Some(text.parse::<u32>().map_err(|_| "invalid section")?),
                        &args[6..],
                    )
                }
                None => (None, &args[5..]),
            };
            let (filter, flag_section) = parse_filter_flags(flag_slice, true)?;
            let section = match (positional_section, flag_section) {
                (Some(_), Some(_)) => {
                    return Err(
                        "specify section either positionally or via --section, not both".into(),
                    )
                }
                (Some(s), None) | (None, Some(s)) => Some(s),
                (None, None) => None,
            };
            let cap = Capture::open(Path::new(args[2].as_ref()))?;
            let ids = select_time_range(&cap, a, b, section)?;
            for i in ids {
                let p = &cap.packets[i];
                if !filter.is_empty() && !filter.matches(&decode_frame_summary(p.linktype, &p.data))
                {
                    continue;
                }
                print_packet(out, p)?;
            }
        }
        "export-range" if args.len() == 6 || args.len() == 8 => {
            let a = number(arg_str(args[3].as_ref(), "start timestamp")?)?;
            let b = number(arg_str(args[4].as_ref(), "end timestamp")?)?;
            if a > b {
                return Err("start must be <= end".into());
            }
            let section = if args.len() == 8 {
                if args[6].as_ref().to_str() != Some("--section") {
                    return Err(USAGE.into());
                }
                let text = args[7].as_ref().to_str().ok_or("invalid section")?;
                Some(text.parse().map_err(|_| "invalid section")?)
            } else {
                None
            };
            let cap = Capture::open(Path::new(args[2].as_ref()))?;
            export_range(out, &cap, a, b, section, Path::new(args[5].as_ref()))?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
fn parse_filter_flags<S: AsRef<OsStr>>(
    args: &[S],
    allow_section: bool,
) -> Result<(PacketAddressFilter, Option<u32>), Box<dyn std::error::Error>> {
    let mut filter = PacketAddressFilter::default();
    let mut section = None;
    let mut i = 0;
    while i < args.len() {
        let Some(flag) = args[i].as_ref().to_str() else {
            return Err(USAGE.into());
        };
        let known = matches!(
            flag,
            "--mac" | "--src-mac" | "--dst-mac" | "--ip" | "--src-ip" | "--dst-ip" | "--protocol"
        ) || (allow_section && flag == "--section");
        if !known {
            return Err(USAGE.into());
        }
        let raw_value = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        let value = arg_str(raw_value.as_ref(), flag)?;
        match flag {
            "--mac" => filter.mac = Some(PacketAddressFilter::normalize_mac(value)?),
            "--src-mac" => filter.src_mac = Some(PacketAddressFilter::normalize_mac(value)?),
            "--dst-mac" => filter.dst_mac = Some(PacketAddressFilter::normalize_mac(value)?),
            "--ip" => filter.ip = Some(PacketAddressFilter::normalize_ip(value)?),
            "--src-ip" => filter.src_ip = Some(PacketAddressFilter::normalize_ip(value)?),
            "--dst-ip" => filter.dst_ip = Some(PacketAddressFilter::normalize_ip(value)?),
            "--protocol" => filter.protocol = Some(PacketAddressFilter::normalize_protocol(value)?),
            "--section" => {
                if section.is_some() {
                    return Err("duplicate --section flag".into());
                }
                section = Some(value.parse().map_err(|_| "invalid section")?);
            }
            _ => unreachable!(),
        }
        i += 2;
    }
    Ok((filter, section))
}

fn select_time_range(
    cap: &Capture,
    start_ns: i128,
    end_ns: i128,
    section: Option<u32>,
) -> Result<Vec<usize>, Box<dyn std::error::Error>> {
    let sections: std::collections::BTreeSet<_> = cap.packets.iter().map(|p| p.section).collect();
    if section.is_none() && sections.len() > 1 {
        return Err(
            "capture has multiple sections; specify --section to query one clock domain".into(),
        );
    }
    if let Some(section) = section {
        if !sections.contains(&section) {
            return Err(format!("section {section} is not present in this capture").into());
        }
    }
    Ok(match section {
        Some(section) => cap.query_time_in_section(section, start_ns, end_ns),
        None => cap.query_time(start_ns, end_ns),
    })
}

fn export_range(
    out: &mut impl Write,
    cap: &Capture,
    start_ns: i128,
    end_ns: i128,
    section: Option<u32>,
    destination: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let ids = select_time_range(cap, start_ns, end_ns, section)?;
    cap.export_selection(&ids, destination)?;
    writeln!(out, "exported={} format={}", ids.len(), cap.format)?;
    Ok(())
}
fn print_attribution(out: &mut impl Write, cap: &Capture) -> io::Result<()> {
    let mut direct = 0usize;
    let mut effective = 0usize;
    let mut unknown = 0usize;
    for (i, p) in cap.packets.iter().enumerate() {
        let attr = cap.attribution(i);
        let direction = match cap.packet_direction(i) {
            Some(protocol_analyzer_core::PacketDirection::Inbound) => "inbound",
            Some(protocol_analyzer_core::PacketDirection::Outbound) => "outbound",
            None => "unknown",
        };
        let (proc, eff) = attr.as_ref().map_or((None, None), |a| {
            (a.process.as_ref(), a.effective_process.as_ref())
        });
        direct += usize::from(proc.is_some());
        effective += usize::from(eff.is_some());
        if proc.is_none() && eff.is_none() {
            unknown += 1;
        }
        writeln!(out,
            "{{\"type\":\"frame\",\"frame_id\":{},\"time_ns\":{},\"section\":{},\"interface_id\":{},\"linktype\":{},\"interface_direction\":\"{}\",\"attribution_availability\":\"{}\",\"direct\":{},\"effective\":{}}}",
            p.arrival,
            p.timestamp_ns.map_or("null".to_owned(), |n| n.to_string()),
            p.section, p.interface_id, p.linktype, direction,
            if attr.is_some() { "recorded" } else { "unknown" },
            identity_json(proc), identity_json(eff))?;
    }
    writeln!(out, "{{\"type\":\"summary\",\"frames\":{},\"direct_available\":{},\"effective_available\":{},\"unknown\":{}}}", cap.packets.len(), direct, effective, unknown)
}
fn identity_json(id: Option<&protocol_analyzer_core::pktap::ProcessIdentity>) -> String {
    let Some(id) = id else { return "null".into() };
    let pid = id.pid.map_or("null".to_owned(), |p| p.to_string());
    let name = id
        .name
        .as_ref()
        .map_or("null".to_owned(), |s| format!("\"{}\"", json_escape(s)));
    format!("{{\"pid\":{pid},\"name\":{name}}}")
}
fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Debug, Eq, PartialEq)]
enum WindowsCaptureOutcome {
    Complete,
    Interrupted,
    Failed(String),
    StopTimeout,
}

#[cfg(any(target_os = "windows", test))]
#[allow(clippy::too_many_arguments)]
fn drive_windows_capture(
    duration: std::time::Duration,
    stop_timeout: std::time::Duration,
    stop_requested: &std::sync::atomic::AtomicBool,
    mut drain: impl FnMut(usize) -> Vec<protocol_analyzer_core::Observation>,
    mut state: impl FnMut() -> protocol_analyzer_core::windows::State,
    mut stop: impl FnMut(),
    mut sleep: impl FnMut(std::time::Duration),
    mut now: impl FnMut() -> std::time::Instant,
    mut on_frame: impl FnMut(protocol_analyzer_core::Observation) -> Result<(), String>,
) -> WindowsCaptureOutcome {
    use protocol_analyzer_core::windows::{Outcome, State};
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let end = now() + duration;
    let mut ended_early = None;
    let mut interrupted = false;
    let mut write_error: Option<String> = None;

    let mut consume = |frames: Vec<protocol_analyzer_core::Observation>,
                       write_error: &mut Option<String>|
     -> bool {
        for frame in frames {
            if let Err(err) = on_frame(frame) {
                *write_error = Some(err);
                return false;
            }
        }
        true
    };

    loop {
        if !consume(drain(4096), &mut write_error) {
            break;
        }
        if let State::Finished(outcome) = state() {
            ended_early = Some(outcome);
            break;
        }
        if stop_requested.load(Ordering::Acquire) {
            interrupted = true;
            break;
        }
        let current = now();
        if current >= end {
            break;
        }
        let remaining = end.saturating_duration_since(current);
        sleep(remaining.min(Duration::from_millis(25)));
    }

    if let Some(err) = write_error {
        stop();
        let stop_deadline = now() + stop_timeout;
        while !matches!(state(), State::Finished(_)) && now() < stop_deadline {
            let _ = drain(4096);
            sleep(Duration::from_millis(10));
        }
        return WindowsCaptureOutcome::Failed(err);
    }

    if let Some(early) = ended_early {
        let _ = consume(drain(usize::MAX), &mut write_error);
        if let Some(err) = write_error {
            return WindowsCaptureOutcome::Failed(err);
        }
        match early {
            Outcome::Failed(err) => WindowsCaptureOutcome::Failed(err.to_string()),
            Outcome::UserStopped => WindowsCaptureOutcome::Failed(
                "capture worker stopped unexpectedly before duration elapsed".into(),
            ),
            Outcome::Completed => WindowsCaptureOutcome::Complete,
        }
    } else {
        stop();
        let stop_deadline = now() + stop_timeout;
        let mut final_state = state();
        while !matches!(final_state, State::Finished(_)) && now() < stop_deadline {
            if !consume(drain(4096), &mut write_error) {
                break;
            }
            sleep(Duration::from_millis(10));
            final_state = state();
        }
        if write_error.is_none() {
            let _ = consume(drain(usize::MAX), &mut write_error);
        } else {
            while !matches!(final_state, State::Finished(_)) && now() < stop_deadline {
                let _ = drain(4096);
                sleep(Duration::from_millis(10));
                final_state = state();
            }
        }
        if let Some(err) = write_error {
            return WindowsCaptureOutcome::Failed(err);
        }
        match final_state {
            State::Finished(Outcome::UserStopped | Outcome::Completed) => {
                if interrupted {
                    WindowsCaptureOutcome::Interrupted
                } else {
                    WindowsCaptureOutcome::Complete
                }
            }
            State::Finished(Outcome::Failed(err)) => WindowsCaptureOutcome::Failed(err.to_string()),
            State::Starting | State::Running | State::Stopping => {
                WindowsCaptureOutcome::StopTimeout
            }
        }
    }
}

#[cfg(any(target_os = "windows", test))]
#[allow(clippy::too_many_arguments)]
fn format_windows_capture_metadata(
    backend_tag: &str,
    interface: &str,
    linktype: u32,
    packets: u64,
    truncated: u64,
    queue_dropped: u64,
    retention_note: Option<&str>,
    outcome: &WindowsCaptureOutcome,
    retained_output: bool,
) -> String {
    let (stop_str, state_str, failure) = match outcome {
        WindowsCaptureOutcome::Complete => ("duration-complete", "complete", None),
        WindowsCaptureOutcome::Interrupted => ("interrupted", "complete", None),
        WindowsCaptureOutcome::Failed(reason) => (
            "failed",
            if retained_output { "partial" } else { "failed" },
            Some(reason.as_str()),
        ),
        WindowsCaptureOutcome::StopTimeout => (
            "stop-timeout",
            if retained_output { "partial" } else { "failed" },
            Some("capture worker did not stop within timeout"),
        ),
    };
    let mut metadata = format!(
        "backend={backend_tag}\ninterface={interface:?}\nlinktype={linktype}\npackets={packets}\ntruncated={truncated}\nkernel_dropped=unknown\napplication_dropped={queue_dropped}\nfiltered=unknown\ndirection=not-recorded\n",
    );
    if let Some(note) = retention_note {
        metadata.push_str(&format!("retention_warning={note:?}\n"));
    }
    metadata.push_str(&format!("stop={stop_str}\nstate={state_str}\n"));
    if let Some(reason) = failure {
        metadata.push_str(&format!("failure={reason:?}\n"));
    }
    metadata
}

#[cfg(any(target_os = "windows", test))]
fn reserve_capture_output(
    output: &Path,
) -> Result<(std::fs::File, std::path::PathBuf, std::fs::File), String> {
    let output_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(|e| format!("cannot create {}: {e}; no capture started", output.display()))?;
    match reserve_metadata(output) {
        Ok((meta_path, sidecar)) => Ok((output_file, meta_path, sidecar)),
        Err(err) => {
            drop(output_file);
            let _ = std::fs::remove_file(output);
            Err(err)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn reserve_metadata(
    output: &std::path::Path,
) -> Result<(std::path::PathBuf, std::fs::File), String> {
    let mut name = output.as_os_str().to_os_string();
    name.push(".meta.txt");
    let path = std::path::PathBuf::from(name);
    let mut sidecar = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| {
            format!(
                "cannot reserve metadata {}: {e}; no capture started",
                path.display()
            )
        })?;
    sidecar
        .write_all(b"protocol-analyzer-capture-metadata-v1\nstate=incomplete\n")
        .and_then(|_| sidecar.flush())
        .map_err(|e| {
            format!(
                "metadata reservation {} failed: {e}; no capture started",
                path.display()
            )
        })?;
    Ok((path, sidecar))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_reservation_preserves_existing_files() {
        let root = std::env::temp_dir().join(format!("pa-cli-sidecar-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let out = root.join("old.pcap");
        let meta = root.join("old.pcap.meta.txt");
        std::fs::write(&meta, b"old metadata").unwrap();
        assert!(reserve_metadata(&out).is_err());
        assert!(!out.exists());
        assert_eq!(std::fs::read(&meta).unwrap(), b"old metadata");
        std::fs::remove_file(&meta).unwrap();
        std::fs::write(&out, b"old capture").unwrap();
        let (path, file) = reserve_metadata(&out).unwrap();
        drop(file);
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out)
            .is_err());
        assert_eq!(std::fs::read(&out).unwrap(), b"old capture");
        assert!(std::fs::read_to_string(path)
            .unwrap()
            .contains("state=incomplete"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn range_export_requires_section_for_mixed_clock_capture_and_preserves_half_open_range() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/timeline_edge_cases.pcapng");
        let cap = Capture::open(root).unwrap();
        let dir = std::env::temp_dir().join(format!("pa-cli-range-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();

        let mut output = Vec::new();
        assert!(export_range(
            &mut output,
            &cap,
            1_500_000_000,
            2_000_000_000,
            None,
            &dir.join("ambiguous.pcapng")
        )
        .is_err());
        assert!(!dir.join("ambiguous.pcapng").exists());

        export_range(
            &mut output,
            &cap,
            1_500_000_000,
            2_000_000_000,
            Some(0),
            &dir.join("selected.pcapng"),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "exported=1 format=pcapng\n"
        );
        let exported = Capture::open(dir.join("selected.pcapng")).unwrap();
        assert_eq!(exported.packets.len(), 1);
        assert_eq!(exported.packets[0].timestamp_ns, Some(1_500_000_000));
        assert_eq!(exported.packets[0].section, 0);

        let existing = dir.join("existing.pcapng");
        std::fs::write(&existing, b"keep").unwrap();
        assert!(export_range(
            &mut Vec::new(),
            &cap,
            1_500_000_000,
            2_000_000_000,
            Some(0),
            &existing
        )
        .is_err());
        assert_eq!(std::fs::read(existing).unwrap(), b"keep");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn query_rejects_multi_section_without_section_and_supports_positional_or_flag() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/timeline_edge_cases.pcapng");
        let path = fixture.to_str().unwrap().to_owned();
        let make = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        // Omitting section on a multi-section capture must fail.
        let mut out = Vec::new();
        let err = run_args(
            &mut out,
            &make(&["cli", "query", &path, "1500000000", "2000000000"]),
        )
        .unwrap_err();
        assert!(err.to_string().contains("multiple sections"), "{err}");

        // Positional section continues to work for backward compatibility.
        let mut out_pos = Vec::new();
        run_args(
            &mut out_pos,
            &make(&["cli", "query", &path, "1500000000", "2000000000", "0"]),
        )
        .unwrap();
        let text_pos = String::from_utf8(out_pos).unwrap();
        assert_eq!(text_pos.lines().count(), 1);
        assert!(text_pos.contains("section=0"));

        // --section flag produces the same result.
        let mut out_flag = Vec::new();
        run_args(
            &mut out_flag,
            &make(&[
                "cli",
                "query",
                &path,
                "1500000000",
                "2000000000",
                "--section",
                "0",
            ]),
        )
        .unwrap();
        assert_eq!(String::from_utf8(out_flag).unwrap(), text_pos);

        // Missing section number is rejected.
        assert!(run_args(
            &mut Vec::new(),
            &make(&[
                "cli",
                "query",
                &path,
                "1500000000",
                "2000000000",
                "--section",
                "9",
            ]),
        )
        .is_err());
    }

    #[test]
    fn inspect_and_query_support_mac_ip_and_protocol_filters() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        let path = fixture.to_str().unwrap().to_owned();
        let make = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        // Filter by protocol icmpv4 -> ICMP frames only.
        let mut out = Vec::new();
        run_args(
            &mut out,
            &make(&["cli", "inspect", &path, "--protocol", "icmpv4"]),
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 5, "{text}"); // 1 header + 4 ICMP frames
        assert!(lines[1..].iter().all(|line| line.contains("\tICMP\t")));

        // Filter by --src-ip and --protocol on inspect.
        let mut out = Vec::new();
        run_args(
            &mut out,
            &make(&[
                "cli",
                "inspect",
                &path,
                "--src-ip",
                "192.0.2.10",
                "--protocol",
                "TCP",
            ]),
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}"); // header + 1 TCP frame

        // Filter on query with --ip and --protocol.
        let cap = Capture::open(&fixture).unwrap();
        let (min_t, max_t) = cap.time_range().unwrap();
        let mut out = Vec::new();
        run_args(
            &mut out,
            &make(&[
                "cli",
                "query",
                &path,
                &min_t.to_string(),
                &(max_t + 1).to_string(),
                "--ip",
                "203.0.113.24",
                "--protocol",
                "tcp",
            ]),
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("\tTCP\t"));

        // Invalid MAC address is rejected cleanly.
        assert!(run_args(
            &mut Vec::new(),
            &make(&["cli", "inspect", &path, "--mac", "not-a-mac"]),
        )
        .is_err());
    }

    #[test]
    fn windows_raw_capture_breaks_early_on_worker_failure_and_marks_partial_receipt() {
        use protocol_analyzer_core::{
            windows::{CaptureError, ErrorKind, Outcome, State},
            LivePcapngWriter, Observation,
        };
        use std::cell::Cell;
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};

        let sample_obs = || Observation {
            timestamp_ticks: Some(1_000_000_000),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 101,
            original_len: 20,
            data: vec![0x45; 20],
        };

        let clock = Cell::new(Instant::now());
        let mut sleeps = 0usize;
        let mut stop_called = false;
        let mut sent_once = false;
        let stop_flag = AtomicBool::new(false);
        let mut writer = LivePcapngWriter::new(
            Vec::new(),
            101,
            1_000_000_000,
            0,
            0,
            Some("raw:192.168.1.10"),
            None,
        )
        .unwrap();
        let outcome = drive_windows_capture(
            Duration::from_secs(60),
            Duration::from_secs(2),
            &stop_flag,
            |_| {
                if !sent_once {
                    sent_once = true;
                    vec![sample_obs()]
                } else {
                    Vec::new()
                }
            },
            || {
                State::Finished(Outcome::Failed(CaptureError::new(
                    ErrorKind::Stream,
                    "socket reset",
                )))
            },
            || stop_called = true,
            |d| {
                sleeps += 1;
                clock.set(clock.get() + d);
            },
            || clock.get(),
            |obs| writer.write_observation(&obs),
        );
        assert_eq!(writer.packets(), 1);
        assert_eq!(
            sleeps, 0,
            "early failure must break out of wait loop immediately"
        );
        assert!(!stop_called);
        assert_eq!(
            outcome,
            WindowsCaptureOutcome::Failed("socket reset".into())
        );

        let partial_receipt = format_windows_capture_metadata(
            "windows-raw-sio-rcvall",
            "raw:192.168.1.10",
            101,
            writer.packets(),
            writer.truncated(),
            0,
            None,
            &outcome,
            true,
        );
        assert!(
            partial_receipt.contains("stop=failed\n"),
            "{partial_receipt}"
        );
        assert!(
            partial_receipt.contains("state=partial\n"),
            "{partial_receipt}"
        );
        assert!(
            !partial_receipt.contains("stop=duration-complete"),
            "{partial_receipt}"
        );
        assert!(
            !partial_receipt.contains("state=complete"),
            "{partial_receipt}"
        );
    }

    #[test]
    fn windows_raw_capture_stop_timeout_marks_timeout_and_never_complete() {
        use protocol_analyzer_core::windows::{Outcome, State};
        use std::cell::Cell;
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};

        // Timeout case: worker stays Stopping after stop() past stop_timeout.
        let clock = Cell::new(Instant::now());
        let stopped = Cell::new(false);
        let stop_flag = AtomicBool::new(false);
        let outcome = drive_windows_capture(
            Duration::from_millis(50),
            Duration::from_millis(30),
            &stop_flag,
            |_| Vec::new(),
            || {
                if stopped.get() {
                    State::Stopping
                } else {
                    State::Running
                }
            },
            || stopped.set(true),
            |d| clock.set(clock.get() + d),
            || clock.get(),
            |_| Ok(()),
        );
        assert!(stopped.get());
        assert_eq!(outcome, WindowsCaptureOutcome::StopTimeout);

        let failed_receipt = format_windows_capture_metadata(
            "windows-raw-sio-rcvall",
            "raw:192.168.1.10",
            101,
            0,
            0,
            0,
            None,
            &outcome,
            false,
        );
        assert!(
            failed_receipt.contains("stop=stop-timeout\n"),
            "{failed_receipt}"
        );
        assert!(
            failed_receipt.contains("state=failed\n"),
            "{failed_receipt}"
        );
        assert!(
            !failed_receipt.contains("stop=duration-complete"),
            "{failed_receipt}"
        );
        assert!(
            !failed_receipt.contains("state=complete"),
            "{failed_receipt}"
        );

        // Clean completion case: worker transitions to Finished(UserStopped) on stop().
        let clock = Cell::new(Instant::now());
        let stopped = Cell::new(false);
        let ok_outcome = drive_windows_capture(
            Duration::from_millis(50),
            Duration::from_millis(30),
            &stop_flag,
            |_| Vec::new(),
            || {
                if stopped.get() {
                    State::Finished(Outcome::UserStopped)
                } else {
                    State::Running
                }
            },
            || stopped.set(true),
            |d| clock.set(clock.get() + d),
            || clock.get(),
            |_| Ok(()),
        );
        assert_eq!(ok_outcome, WindowsCaptureOutcome::Complete);
        let ok_receipt = format_windows_capture_metadata(
            "windows-raw-sio-rcvall",
            "raw:192.168.1.10",
            101,
            3,
            0,
            0,
            None,
            &ok_outcome,
            true,
        );
        assert!(
            ok_receipt.contains("stop=duration-complete\n"),
            "{ok_receipt}"
        );
        assert!(ok_receipt.contains("state=complete\n"), "{ok_receipt}");
    }

    #[test]
    fn reserve_capture_output_fails_before_capture_when_destination_exists() {
        let root = std::env::temp_dir().join(format!(
            "pa-cli-reserve-out-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        let out = root.join("existing.pcapng");
        let meta = root.join("existing.pcapng.meta.txt");

        // Pre-existing destination fails immediately and does NOT leave a stale .meta.txt.
        std::fs::write(&out, b"keep-capture").unwrap();
        assert!(reserve_capture_output(&out).is_err());
        assert_eq!(std::fs::read(&out).unwrap(), b"keep-capture");
        assert!(!meta.exists());

        // Pre-existing .meta.txt fails and does NOT leave an empty destination file behind.
        std::fs::remove_file(&out).unwrap();
        std::fs::write(&meta, b"keep-meta").unwrap();
        assert!(reserve_capture_output(&out).is_err());
        assert!(!out.exists());
        assert_eq!(std::fs::read(&meta).unwrap(), b"keep-meta");

        // Clean reservation succeeds when neither file exists.
        std::fs::remove_file(&meta).unwrap();
        let (file, meta_path, sidecar) = reserve_capture_output(&out).unwrap();
        assert_eq!(meta_path, meta);
        drop(file);
        drop(sidecar);
        assert!(out.exists() && meta.exists());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn windows_streaming_capture_handles_empty_output_and_ctrl_c_cleanly() {
        use protocol_analyzer_core::{
            windows::{Outcome, State},
            LivePcapngWriter, Observation,
        };
        use std::cell::Cell;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        // 1. 0-packet completion emits a valid empty PCAPNG.
        let clock = Cell::new(Instant::now());
        let stopped = Cell::new(false);
        let stop_flag = AtomicBool::new(false);
        let mut empty_writer = LivePcapngWriter::new(
            Vec::new(),
            101,
            1_000_000_000,
            0,
            0,
            Some("raw:192.168.1.10"),
            None,
        )
        .unwrap();
        let outcome = drive_windows_capture(
            Duration::from_millis(20),
            Duration::from_millis(30),
            &stop_flag,
            |_| Vec::new(),
            || {
                if stopped.get() {
                    State::Finished(Outcome::UserStopped)
                } else {
                    State::Running
                }
            },
            || stopped.set(true),
            |d| clock.set(clock.get() + d),
            || clock.get(),
            |obs| empty_writer.write_observation(&obs),
        );
        assert_eq!(outcome, WindowsCaptureOutcome::Complete);
        assert_eq!(empty_writer.packets(), 0);
        let empty_cap = Capture::from_bytes(empty_writer.finish().unwrap()).unwrap();
        assert_eq!(empty_cap.format, "pcapng");
        assert!(empty_cap.packets.is_empty());

        // 2. Ctrl-C (CAPTURE_STOP) interrupts early, stops worker, drains tail, and marks interrupted.
        CAPTURE_STOP.store(false, Ordering::Release);
        let clock = Cell::new(Instant::now());
        let stopped = Cell::new(false);
        let mut polls = 0usize;
        let mut writer = LivePcapngWriter::new(
            Vec::new(),
            101,
            1_000_000_000,
            0,
            0,
            Some("raw:192.168.1.10"),
            None,
        )
        .unwrap();
        let make_obs = |ts: u64| Observation {
            timestamp_ticks: Some(ts),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 101,
            original_len: 20,
            data: vec![0x45; 20],
        };
        let interrupted = drive_windows_capture(
            Duration::from_secs(3600),
            Duration::from_secs(2),
            &CAPTURE_STOP,
            |_| {
                polls += 1;
                if polls == 1 {
                    CAPTURE_STOP.store(true, Ordering::Release);
                    vec![make_obs(1_000_000_000)]
                } else if polls == 2 {
                    vec![make_obs(2_000_000_000)]
                } else {
                    Vec::new()
                }
            },
            || {
                if stopped.get() {
                    State::Finished(Outcome::UserStopped)
                } else {
                    State::Running
                }
            },
            || stopped.set(true),
            |d| clock.set(clock.get() + d),
            || clock.get(),
            |obs| writer.write_observation(&obs),
        );
        CAPTURE_STOP.store(false, Ordering::Release);
        assert!(stopped.get());
        assert_eq!(interrupted, WindowsCaptureOutcome::Interrupted);
        assert_eq!(writer.packets(), 2);
        let meta = format_windows_capture_metadata(
            "windows-raw-sio-rcvall",
            "raw:192.168.1.10",
            101,
            writer.packets(),
            writer.truncated(),
            0,
            None,
            &interrupted,
            true,
        );
        assert!(meta.contains("stop=interrupted\n"), "{meta}");
        assert!(meta.contains("state=complete\n"), "{meta}");
        let cap = Capture::from_bytes(writer.finish().unwrap()).unwrap();
        assert_eq!(cap.packets.len(), 2);
    }

    #[test]
    fn non_utf8_arguments_do_not_panic_and_non_utf8_paths_work() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let root = std::env::temp_dir().join(format!(
                "pa-cli-nonutf8-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir(&root).unwrap();
            let input = root.join(OsStr::from_bytes(b"cap-\xff.pcap"));
            let exported = root.join(OsStr::from_bytes(b"out-\xfe.pcap"));

            // Non-UTF-8 paths must never panic even when the filesystem rejects creating them (e.g. macOS APFS).
            match std::fs::write(&input, include_bytes!("../../../fixtures/demo_traffic.pcap")) {
                Ok(()) => {
                    let mut out = Vec::new();
                    run_args(
                        &mut out,
                        &[
                            OsString::from("pakt-cli"),
                            OsString::from("inspect"),
                            input.as_os_str().to_os_string(),
                        ],
                    )
                    .unwrap();
                    assert!(String::from_utf8(out).unwrap().starts_with("format=pcap "));

                    let mut analyze_out = Vec::new();
                    run_args(
                        &mut analyze_out,
                        &[
                            OsString::from("pakt-cli"),
                            OsString::from("analyze"),
                            input.as_os_str().to_os_string(),
                        ],
                    )
                    .unwrap();
                    assert!(String::from_utf8(analyze_out)
                        .unwrap()
                        .contains("\"type\":\"summary\""));

                    let mut export_out = Vec::new();
                    run_args(
                        &mut export_out,
                        &[
                            OsString::from("pakt-cli"),
                            OsString::from("export-original"),
                            input.as_os_str().to_os_string(),
                            exported.as_os_str().to_os_string(),
                        ],
                    )
                    .unwrap();
                    assert_eq!(
                        std::fs::read(&exported).unwrap(),
                        std::fs::read(&input).unwrap()
                    );
                }
                Err(err) if cfg!(not(target_os = "linux")) => {
                    let _ = err;
                    assert!(run_args(
                        &mut Vec::new(),
                        &[
                            OsString::from("pakt-cli"),
                            OsString::from("inspect"),
                            input.as_os_str().to_os_string(),
                        ],
                    )
                    .is_err());
                }
                Err(err) => panic!("failed to create non-UTF-8 fixture on Linux: {err}"),
            }

            // Non-UTF-8 subcommand or flag value returns a clean error instead of panicking.
            let bad = OsStr::from_bytes(b"bad-\xff").to_os_string();
            assert!(run_args(&mut Vec::new(), &[OsString::from("pakt-cli"), bad.clone()]).is_err());
            let err = run_args(
                &mut Vec::new(),
                &[
                    OsString::from("pakt-cli"),
                    OsString::from("inspect"),
                    input.as_os_str().to_os_string(),
                    OsString::from("--protocol"),
                    bad,
                ],
            )
            .unwrap_err();
            assert!(err.to_string().contains("invalid UTF-8"), "{err}");

            std::fs::remove_dir_all(&root).unwrap();
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            let bad = OsString::from_wide(&[0xD800]);
            assert!(run_args(&mut Vec::new(), &[OsString::from("pakt-cli"), bad.clone()]).is_err());
            let err = run_args(
                &mut Vec::new(),
                &[
                    OsString::from("pakt-cli"),
                    OsString::from("inspect"),
                    OsString::from("nonexistent.pcap"),
                    OsString::from("--protocol"),
                    bad,
                ],
            )
            .unwrap_err();
            assert!(err.to_string().contains("invalid UTF-8"), "{err}");
        }
    }

    #[test]
    fn help_and_argument_validation_fail_cleanly_before_opening_capture() {
        let make = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        for flag in ["-h", "--help"] {
            let mut out = Vec::new();
            run_args(&mut out, &make(&["pakt-cli", flag])).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.starts_with("Usage: pakt-cli "), "{text}");
        }

        // Unknown subcommands and bad arg counts print USAGE before attempting Capture::open.
        for bad in [
            &["pakt-cli"][..],
            &["pakt-cli", "bogus", "/nonexistent/file.pcap"][..],
            &["pakt-cli", "analyze", "/nonexistent/file.pcap", "extra"][..],
            &["pakt-cli", "attribution", "/nonexistent/file.pcap", "extra"][..],
            &["pakt-cli", "export-original", "/nonexistent/file.pcap"][..],
            &["pakt-cli", "inspect", "/nonexistent/file.pcap", "--bogus"][..],
            &["pakt-cli", "inspect", "/nonexistent/file.pcap", "--section"][..],
        ] {
            let err = run_args(&mut Vec::new(), &make(bad)).unwrap_err();
            assert_eq!(err.to_string(), USAGE, "args={bad:?}");
        }

        // Known flag missing its value still reports missing value.
        let err = run_args(
            &mut Vec::new(),
            &make(&["pakt-cli", "inspect", "/nonexistent/file.pcap", "--protocol"]),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "missing value for --protocol");
    }
}
fn number(s: &str) -> Result<i128, String> {
    s.parse()
        .map_err(|_| "invalid timestamp in nanoseconds".into())
}
fn print_packet(out: &mut impl Write, p: &protocol_analyzer_core::Packet) -> io::Result<()> {
    writeln!(
        out,
        "{}\t{}\tsection={} interface={} linktype={}\t{}/{}\t{}\t{}",
        p.arrival,
        p.timestamp_ns.map_or("unknown".into(), |n| n.to_string()),
        p.section,
        p.interface_id,
        p.linktype,
        p.data.len(),
        p.original_len,
        p.protocol,
        p.summary
    )
}
fn main() {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if let Err(e) = run(&mut out) {
        if e.downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
        {
            return;
        }
        eprintln!("{e}");
        process::exit(1);
    }
}
