//! tcpdump writes the end-of-run counters on a separate diagnostic socket.
//! This report belongs to exactly one run. A UI poll never waits on that socket.
use std::{
    sync::{Condvar, Mutex},
    time::Duration,
};

#[derive(Default)]
pub(super) struct Report {
    bytes: Mutex<Option<Vec<u8>>>,
    completed: Condvar,
}

impl Report {
    pub fn finish(&self, bytes: Vec<u8>) {
        *self.bytes.lock().unwrap_or_else(|e| e.into_inner()) = Some(bytes);
        self.completed.notify_all();
    }

    pub fn complete(&self) -> bool {
        self.bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn diagnostics(&self) -> Vec<u8> {
        self.bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default()
    }

    pub fn dropped(&self) -> Option<u64> {
        let bytes = self.bytes.lock().unwrap_or_else(|e| e.into_inner());
        parse_summary(bytes.as_deref()?)
    }

    /// Called only by the index writer after data EOF. A delayed inherited
    /// descriptor must not prevent the committed recording from being sealed.
    pub fn for_seal(&self, timeout: Duration) -> Option<u64> {
        let bytes = self.bytes.lock().unwrap_or_else(|e| e.into_inner());
        let (bytes, _) = self
            .completed
            .wait_timeout_while(bytes, timeout, |b| b.is_none())
            .unwrap_or_else(|e| e.into_inner());
        parse_summary(bytes.as_deref()?)
    }
}

fn count(text: &str, suffix: &str) -> Option<u64> {
    let (raw, unit) = text.trim().strip_suffix(suffix)?.split_once(' ')?;
    if !matches!(unit, "packet" | "packets") || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

// Apple tcpdump's print_stats uses newlines for the final summary, commas
// for the shorter status form. Require the three adjacent named counters.
// An absent report (including on errors) is different from an explicit zero.
fn parse_summary(bytes: &[u8]) -> Option<u64> {
    if bytes.len() >= super::STDERR_LIMIT || !bytes.ends_with(b"\n") {
        return None;
    }
    let mut stage = 0;
    let mut result = None;
    for line in std::str::from_utf8(bytes).ok()?.lines() {
        let line = line.strip_prefix("tcpdump: ").unwrap_or(line);
        for field in line.split(',').map(str::trim) {
            if count(field, " captured").is_some() {
                stage = 1;
                result = None;
            } else if stage == 1 && count(field, " received by filter").is_some() {
                stage = 2;
            } else if stage == 2 {
                result = count(field, " dropped by kernel");
                stage = 0;
            } else if field.contains("dropped by kernel") || field.contains("pcap_stats:") {
                return None;
            } else {
                stage = 0;
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    const SUMMARY: &[u8] = b"tcpdump: listening on pktap0\n11 packets captured\n16 packets received by filter\n5 packets dropped by kernel\n";

    #[test]
    fn drop_count_is_never_inferred_from_a_difference() {
        assert_eq!(parse_summary(SUMMARY), Some(5));
        assert_eq!(parse_summary(b"tcpdump: 1 packet captured, 9 packets received by filter, 0 packets dropped by kernel\n"), Some(0));
        assert_eq!(parse_summary(b"1 packet captured\n8 packets received by filter\n1 packet dropped by kernel\n6 drops by metadata filter\n"), Some(1));
        for bad in [
            b"warning: 14 packets dropped by kernel\n".as_slice(),
            &SUMMARY[..SUMMARY.len()-1],
            b"1 packet captured\n8 packets received by filter\n-1 packet dropped by kernel\n",
            b"1 packet captured\n8 packets received by filter\n18446744073709551616 packets dropped by kernel\n",
            b"1 packet captured\n8 packets received by filter\n0 packets dropped by interface\n",
            b"pcap_stats: unavailable\n", b"",
        ] {
            assert_eq!(parse_summary(bad), None);
        }
        assert_eq!(
            parse_summary(&[SUMMARY, b"1 packet captured\n"].concat()),
            None
        );
        assert_eq!(
            parse_summary(&[vec![b' '; super::super::STDERR_LIMIT], SUMMARY.to_vec()].concat()),
            None
        );
    }

    #[test]
    fn recording_waits_only_for_its_own_report() {
        let report = Report::default();
        assert!(!report.complete());
        assert_eq!(report.for_seal(Duration::ZERO), None);
        std::thread::scope(|s| {
            s.spawn(|| report.finish(SUMMARY.to_vec()));
            assert_eq!(report.for_seal(Duration::from_secs(2)), Some(5));
        });
        assert_eq!(report.dropped(), Some(5));
        assert_eq!(Report::default().dropped(), None);
    }
}
