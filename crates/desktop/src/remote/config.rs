//! Persistent, validated remote SSH capture configuration (`remote-config.json`).
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use super::valid_host;

const SCHEMA: &str = "protocol-analyzer-remote-config-v1";
const MAX_BYTES: usize = 64 * 1024;
const MAX_PATH_LEN: usize = 512;
const MAX_CMD_LEN: usize = 1024;
pub const MAX_TAG_CHARS: usize = 32;
const MAX_ID_LEN: usize = 64;
static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

// A portable installation has no implicitly trusted or preselected SSH target.
// Named hosts and deployment paths come only from a saved configuration.
pub const DEFAULT_HOST: &str = "";
pub const DEFAULT_AGENT_BIN: &str = "protocol-analyzer-agent";
pub const DEFAULT_STATE_DIR: &str = "/run/protocol-analyzer";
pub const DEFAULT_LIVE_TAIL_FRAMES: u64 = 5_000;
pub const MAX_LIVE_TAIL_FRAMES: u64 = 500_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteHostProfile {
    pub id: String,
    pub tag: String,
    pub config: RemoteConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteTargetOs {
    Linux,
    Windows,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteProfile {
    pub config: RemoteConfig,
    /// Missing and null JSON fields keep the legacy path-based inference.
    pub target_os: Option<RemoteTargetOs>,
}

impl RemoteProfile {
    pub fn effective_target_os(&self) -> RemoteTargetOs {
        self.target_os
            .unwrap_or_else(|| self.config.inferred_target_os())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteFeedErrorDetails<'a> {
    Retryable(&'a str),
    RequiresReload(&'a str),
}

impl<'a> RemoteFeedErrorDetails<'a> {
    pub fn new(message: &'a str, requires_reload: bool) -> Self {
        if requires_reload {
            Self::RequiresReload(message)
        } else {
            Self::Retryable(message)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteConfigStore {
    pub active_id: String,
    pub profiles: Vec<RemoteHostProfile>,
    // Keep existing settings struct literals compatible while the store owns
    // the optional per-host override.
    target_os: std::collections::BTreeMap<String, RemoteTargetOs>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteConfig {
    pub host: String,
    pub port: Option<u16>,
    pub agent_bin: String,
    pub state_dir: String,
    pub strict_host_key: bool,
    pub auto_connect: bool,
    /// Initial frame window for running sessions. Zero pulls the full history.
    pub live_tail_frames: u64,
    pub ssh_identity: String,
    pub service_start_command: String,
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.to_owned(),
            port: None,
            agent_bin: DEFAULT_AGENT_BIN.to_owned(),
            state_dir: DEFAULT_STATE_DIR.to_owned(),
            strict_host_key: true,
            auto_connect: false,
            live_tail_frames: DEFAULT_LIVE_TAIL_FRAMES,
            ssh_identity: String::new(),
            service_start_command: String::new(),
        }
    }
}

fn path_has_control(path: &str) -> bool {
    path.chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

fn trim_path(value: &str) -> &str {
    value.trim_matches(|c: char| {
        c.is_whitespace() && !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}')
    })
}

#[cfg(test)]
pub fn valid_remote_path(value: &str) -> bool {
    if config_path_is_windows(value.trim()) {
        return valid_windows_path(value);
    }
    valid_posix_path(value)
}

fn valid_posix_path(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_PATH_LEN
        && !trimmed.starts_with('-')
        && !path_has_control(value)
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/+:@-\\".contains(&b))
}

fn valid_windows_path(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.encode_utf16().count() <= MAX_PATH_LEN
        && !trimmed.starts_with('-')
        && !path_has_control(value)
        && !trimmed.contains(['"', '<', '>', '|', '*', '?', ';', '&', '$', '`'])
}

/// Returns true when `path` is a Windows drive-letter absolute path (`[A-Za-z]:/` or `[A-Za-z]:\`).
pub fn is_windows_remote_path(path: &str) -> bool {
    let bytes = path.trim().as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
}

fn config_path_is_windows(path: &str) -> bool {
    is_windows_remote_path(path) || path.to_ascii_lowercase().ends_with(".exe")
}

/// Sanitize a validated Windows path so a trailing backslash never escapes a closing double quote.
fn windows_arg_path(path: &str) -> String {
    let trimmed = path.trim();
    let without_trailing = trimmed.trim_end_matches('\\');
    if without_trailing.len() == 2 && without_trailing.as_bytes()[1] == b':' {
        format!("{without_trailing}/")
    } else {
        without_trailing.to_owned()
    }
}

pub fn valid_identity_path(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty()
        || (trimmed.len() <= MAX_CMD_LEN
            && !trimmed.starts_with('-')
            && !trimmed.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')))
}

pub fn valid_start_command(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty()
        || (trimmed.len() <= MAX_CMD_LEN
            && !trimmed.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')))
}

/// POSIX single-quote escaping safe for any `/bin/sh` remote command.
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub(super) const WINDOWS_AGENT_NOT_READY: &str = "PA_WINDOWS_AGENT_NOT_READY_V1";
const POWERSHELL_ENCODED: &str =
    "powershell.exe -NoLogo -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand ";
const POWERSHELL_UTF8_PREAMBLE: &str =
    "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding; ";
const WINDOWS_CMD_LIMIT: usize = 8_191;

/// Windows PowerShell expects Base64 over UTF-16LE, with no BOM.
pub(super) fn powershell_encoded_command(script: &str) -> Result<String, String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let full = format!("{POWERSHELL_UTF8_PREAMBLE}{script}");
    let bytes: Vec<_> = full.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut command = String::from(POWERSHELL_ENCODED);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        command.push(ALPHABET[(a >> 2) as usize] as char);
        command.push(ALPHABET[((a & 3) << 4 | b >> 4) as usize] as char);
        command.push(if chunk.len() > 1 {
            ALPHABET[((b & 15) << 2 | c >> 6) as usize] as char
        } else {
            '='
        });
        command.push(if chunk.len() > 2 {
            ALPHABET[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    if command.len() > WINDOWS_CMD_LIMIT {
        return Err(format!(
            "远端 Windows 命令编码后为 {} 个字符，超过 cmd.exe 的 8,191 字符上限，请缩短采集代理路径或状态目录路径。",
            command.len()
        ));
    }
    Ok(command)
}

fn powershell_literal(value: &str) -> String {
    let mut literal = String::from("'");
    for c in value.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            literal.push(c);
        }
        literal.push(c);
    }
    literal.push('\'');
    literal
}

#[cfg(test)]
pub(super) fn decoded_powershell(command: &str) -> String {
    let encoded = command
        .strip_prefix(POWERSHELL_ENCODED)
        .expect("PowerShell command");
    let mut bytes = Vec::new();
    let (mut bits, mut pending) = (0u16, 0);
    for digit in encoded.bytes().take_while(|digit| *digit != b'=') {
        let value = match digit {
            b'A'..=b'Z' => digit - b'A',
            b'a'..=b'z' => digit - b'a' + 26,
            b'0'..=b'9' => digit - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid Base64 digit"),
        };
        bits = (bits << 6) | u16::from(value);
        pending += 6;
        if pending >= 8 {
            pending -= 8;
            bytes.push((bits >> pending) as u8);
        }
    }
    let wide: Vec<_> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16(&wide).unwrap()
}

impl RemoteConfig {
    pub fn normalized(&self) -> Self {
        let agent_bin = trim_path(&self.agent_bin);
        let state_dir = trim_path(&self.state_dir);
        Self {
            host: self.host.trim().to_owned(),
            port: self.port,
            agent_bin: if agent_bin.is_empty() {
                DEFAULT_AGENT_BIN.to_owned()
            } else {
                agent_bin.to_owned()
            },
            state_dir: if state_dir.is_empty() {
                DEFAULT_STATE_DIR.to_owned()
            } else {
                state_dir.to_owned()
            },
            strict_host_key: self.strict_host_key,
            auto_connect: self.auto_connect,
            live_tail_frames: self.live_tail_frames.min(MAX_LIVE_TAIL_FRAMES),
            ssh_identity: self.ssh_identity.trim().to_owned(),
            service_start_command: self.service_start_command.trim().to_owned(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_for(self.inferred_target_os())
    }

    fn validate_for(&self, target_os: RemoteTargetOs) -> Result<(), String> {
        let host = self.host.trim();
        if !host.is_empty() && !valid_host(host) {
            return Err("SSH 主机格式无效，请输入主机别名、user@host、IPv4 或 IPv6 地址".into());
        }
        if self.port == Some(0) {
            return Err("SSH 端口号必须在 1–65535 之间".into());
        }
        let valid_path = if target_os == RemoteTargetOs::Windows {
            valid_windows_path
        } else {
            valid_posix_path
        };
        if !valid_path(&self.agent_bin) {
            return Err("远端采集代理路径包含非法字符、为空或过长".into());
        }
        if !valid_path(&self.state_dir) {
            return Err("远端状态目录包含非法字符、为空或过长".into());
        }
        if !valid_identity_path(&self.ssh_identity) {
            return Err("SSH 私钥路径无效".into());
        }
        if !valid_start_command(&self.service_start_command) {
            return Err("远端启动命令不能包含换行或空字节".into());
        }
        Ok(())
    }

    pub fn bridge_command(&self) -> Result<String, String> {
        self.bridge_command_for(self.inferred_target_os())
    }

    pub(super) fn bridge_command_for(&self, target_os: RemoteTargetOs) -> Result<String, String> {
        let cfg = self.normalized();
        cfg.validate_for(target_os)?;
        if target_os == RemoteTargetOs::Windows {
            let bin = powershell_literal(&windows_arg_path(&cfg.agent_bin));
            let dir = powershell_literal(&windows_arg_path(&cfg.state_dir));
            return powershell_encoded_command(&format!(
                concat!(
                    "$ErrorActionPreference = 'Stop'; $bin = {bin}; $dir = {dir}; ",
                    "$cmd = if ($bin.Contains([char]92) -or $bin.Contains('/')) {{ ",
                    "(Get-Item -LiteralPath $bin -ErrorAction Stop).FullName ",
                    "}} else {{ (Get-Command -Name ([Management.Automation.WildcardPattern]::Escape($bin)) ",
                    "-CommandType Application -ErrorAction Stop).Source }}; ",
                    "$endpoint = [IO.Path]::Combine($dir, 'agent.endpoint'); ",
                    "try {{ $null = Get-Item -LiteralPath $endpoint -ErrorAction Stop }} ",
                    "catch [System.Management.Automation.ItemNotFoundException] {{ ",
                    "[Console]::Error.WriteLine('{not_ready}'); exit 44 }}; ",
                    "& $cmd bridge --state-dir $dir; exit $LASTEXITCODE"
                ),
                bin = bin,
                dir = dir,
                not_ready = WINDOWS_AGENT_NOT_READY,
            ));
        }
        Ok(format!(
            "{} bridge --state-dir {}",
            shell_quote(&cfg.agent_bin),
            shell_quote(&cfg.state_dir)
        ))
    }

    pub fn service_start_command_resolved(&self) -> Result<String, String> {
        self.service_command(self.inferred_target_os(), false)
    }

    pub fn service_restart_command_resolved(&self) -> Result<String, String> {
        self.service_command(self.inferred_target_os(), true)
    }

    fn inferred_target_os(&self) -> RemoteTargetOs {
        let windows = config_path_is_windows(self.agent_bin.trim())
            || is_windows_remote_path(&self.state_dir)
            || self
                .service_start_command
                .split_ascii_whitespace()
                .any(|word| {
                    let word = word.trim_matches(['"', '\'']);
                    config_path_is_windows(word)
                        || word.eq_ignore_ascii_case("powershell")
                        || word.eq_ignore_ascii_case("cmd.exe")
                });
        if windows {
            RemoteTargetOs::Windows
        } else {
            RemoteTargetOs::Linux
        }
    }

    pub(super) fn service_command(
        &self,
        target_os: RemoteTargetOs,
        restart: bool,
    ) -> Result<String, String> {
        let cfg = self.normalized();
        cfg.validate_for(target_os)?;
        if !cfg.service_start_command.is_empty() {
            return Ok(cfg.service_start_command);
        }
        if target_os == RemoteTargetOs::Windows {
            if !is_windows_remote_path(&cfg.agent_bin) || !is_windows_remote_path(&cfg.state_dir) {
                return Err(
                    "远端采集代理和状态目录必须为绝对路径（如 C:\\...），才能自动管理采集服务"
                        .into(),
                );
            }
            let bin = powershell_literal(&windows_arg_path(&cfg.agent_bin));
            let dir = powershell_literal(&windows_arg_path(&cfg.state_dir));
            // Compare the executable (allowing optional `.exe` suffix) and the
            // `serve --state-dir <dir>` prefix (allowing trailing CLI flags such
            // as `--quota-bytes` / `--auto-prune-stopped` / `--capture-interface`).
            // The directory is normalized before equality so sibling paths never match.
            let prepare = if restart {
                r"foreach ($agent in $agents) { $p = Get-Process -Id $agent.ProcessId -ErrorAction SilentlyContinue; if ($p) { if ($p.CloseMainWindow()) { $null = $p.WaitForExit(1500) }; if (-not $p.HasExited) { Stop-Process -Id $agent.ProcessId -Force -ErrorAction Stop; Wait-Process -Id $agent.ProcessId -Timeout 3 -ErrorAction SilentlyContinue } } }; "
            } else {
                r"if ($agents.Count -gt 0) { if ($old) { exit 0 }; $proc = Get-Process -Id $agents[0].ProcessId -ErrorAction SilentlyContinue }; "
            };
            return powershell_encoded_command(&format!(
                concat!(
                    r#"$ErrorActionPreference = 'Stop'; "#,
                    r#"$bin = [IO.Path]::GetFullPath({bin}); $binExe = if ($bin -match '\.exe$') {{ $bin }} else {{ $bin + '.exe' }}; "#,
                    r#"$dirArg = {dir}; $dir = [IO.Path]::GetFullPath($dirArg); "#,
                    r#"$target = $dir.TrimEnd([char]92); $quote = [char]34; "#,
                    r#"$pattern = '^\s*(?:{{0}}[^{{0}}]+{{0}}|\S+)(?:\.exe)?\s+serve\s+--state-dir\s+(?:{{0}}([^{{0}}]+){{0}}|(\S+))(?:\s+.*)?$' -f $quote; "#,
                    r#"$agents = @(Get-CimInstance Win32_Process | Where-Object {{ "#,
                    r#"if (($_.ExecutablePath -ne $bin -and $_.ExecutablePath -ne $binExe) -or $_.CommandLine -notmatch $pattern) {{ return $false }}; "#,
                    r#"$candidate = $Matches[1] + $Matches[2]; $candidate -match '^[A-Za-z]:[/\\]' -and "#,
                    r#"[IO.Path]::GetFullPath($candidate).TrimEnd([char]92) -eq $target }}); "#,
                    // The agent replaces stale endpoint files atomically under its state lock.
                    // Compare the token captured before stopping the old process, then let SSH
                    // hello confirm readiness.
                    r#"$endpoint = Join-Path $dir 'agent.endpoint'; "#,
                    r#"function EndpointToken {{ param($text) "#,
                    r#"if ($text -cmatch '^\s*([0-9]{{1,5}})\s+([0-9a-f]{{64}})\s*$' -and "#,
                    r#"[int]$Matches[1] -gt 0 -and [int]$Matches[1] -le 65535) {{ $Matches[2] }} }}; "#,
                    r#"$old = EndpointToken (Get-Content -Raw -LiteralPath $endpoint -ErrorAction SilentlyContinue); "#,
                    r#"{prepare}[IO.Directory]::CreateDirectory($dir) | Out-Null; "#,
                    r#"if (-not $proc -or $proc.HasExited) {{ $argDir = $quote + $dirArg + $quote; $proc = Start-Process -WindowStyle Hidden -FilePath $bin -PassThru -ArgumentList 'serve','--state-dir',$argDir }}; "#,
                    r#"for ($i = 0; $i -lt 100; $i++) {{ $proc.Refresh(); if ($proc.HasExited) {{ exit 44 }}; "#,
                    r#"$current = EndpointToken (Get-Content -Raw -LiteralPath $endpoint -ErrorAction SilentlyContinue); "#,
                    r#"if ($current -and $current -cne $old) {{ exit 0 }}; Start-Sleep -Milliseconds 100 }}; exit 44"#,
                ),
                bin = bin,
                dir = dir,
                prepare = prepare,
            ));
        }
        if !cfg.state_dir.starts_with('/') {
            return Err("远端状态目录必须为绝对路径（以 / 开头），才能自动管理采集服务".into());
        }
        if cfg.state_dir.trim_matches('/').is_empty()
            || cfg.state_dir.split('/').any(|part| matches!(part, "." | ".."))
        {
            return Err("请选择独立的远端录制目录。".into());
        }
        let bin = shell_quote(&cfg.agent_bin);
        let dir = shell_quote(cfg.state_dir.trim_end_matches('/'));
        let prepare = if restart {
            // Match the entire command line by effective UID. In particular, the
            // SSH command itself and daemons for sibling state directories cannot match.
            // The new agent clears any stale socket after acquiring its state-directory lock.
            concat!(
                r#"uid=$(id -u) || exit 1; "#,
                r#"matching_pids() { rows=$(LC_ALL=C ps -e -ww -o uid= -o pid= -o args=) || return 1; "#,
                r#"printf '%s\n' "$rows" | awk -v uid="$uid" -v target="$bin serve --state-dir $dir" '"#,
                r#"$1 == uid && $2 ~ /^[0-9]+$/ && $2 > 1 { pid = $2; "#,
                r#"sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+/, ""); if ($0 == target) print pid }'; }; "#,
                r#"pids=$(matching_pids) || exit 1; "#,
                r#"for old_pid in $pids; do kill -TERM "$old_pid" 2>/dev/null || :; done; "#,
                r#"i=0; while :; do pids=$(matching_pids) || exit 1; [ -z "$pids" ] && break; "#,
                r#"if [ "$i" -ge 15 ]; then printf '%s\n' '旧采集代理未在 1.5 秒内退出' >&2; exit 45; fi; "#,
                r#"sleep 0.1; i=$((i+1)); done; "#,
                r#"if probe; then printf '%s\n' '仍有采集代理在使用此状态目录，请通过其服务管理器重启' >&2; exit 45; fi; "#,
            )
        } else {
            "probe && exit 0; "
        };
        Ok(format!(
            "bin={bin}; dir={dir}; \
case \"$bin\" in \
*/*) [ -x \"$bin\" ] || {{ printf '%s: not found or not executable\\n' \"$bin\" >&2; exit 127; }} ;; \
*) command -v \"$bin\" >/dev/null 2>&1 || {{ printf '%s: command not found\\n' \"$bin\" >&2; exit 127; }} ;; \
esac; \
umask 077; \
mkdir -p \"$dir\" || exit 1; \
owner=$(stat -c '%a:%u' \"$dir\" 2>/dev/null || stat -f '%Lp:%u' \"$dir\") || exit 1; \
[ ! -L \"$dir\" ] && [ \"$owner\" = \"700:$(id -u)\" ] || {{ printf '%s\\n' '请选择当前用户独占的录制目录（权限 700），原目录未更改。' >&2; exit 46; }}; \
probe() {{ \"$bin\" bridge --state-dir \"$dir\" </dev/null >/dev/null 2>&1; }}; \
{prepare}\
log=$(mktemp \"$dir/.start.XXXXXXXX\") || exit 1; \
trap 'rm -f \"$log\"' EXIT; \
nohup \"$bin\" serve --state-dir \"$dir\" </dev/null >\"$log\" 2>&1 & pid=$!; \
i=0; \
while [ \"$i\" -lt 100 ]; do \
probe && exit 0; \
kill -0 \"$pid\" 2>/dev/null || break; \
sleep 0.1; \
i=$((i+1)); \
done; \
[ -r \"$log\" ] && head -c 2048 \"$log\" >&2; \
exit 44"
        ))
    }

    #[cfg(test)]
    pub fn load_from(path: &Path) -> io::Result<Self> {
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(err),
        };
        let mut bytes = Vec::new();
        file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "remote config file too large",
            ));
        }
        decode(&bytes)
    }

    #[cfg(test)]
    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        let bytes = encode(self)?;
        write_atomic_private(path, &bytes)
    }
}

pub fn normalize_tag(raw: &str, host: &str, empty_fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !matches!(c, '\0' | '\r' | '\n'))
        .take(MAX_TAG_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if !cleaned.is_empty() {
        return cleaned.to_owned();
    }
    let host_fallback: String = host.trim().chars().take(MAX_TAG_CHARS).collect();
    if !host_fallback.is_empty() {
        host_fallback
    } else {
        empty_fallback.to_owned()
    }
}

fn valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn slug_base(tag: &str, host: &str) -> String {
    let build = |input: &str| {
        let mut slug = String::new();
        let mut prev_dash = false;
        for ch in input.chars() {
            if ch.is_ascii_alphanumeric() {
                slug.push(ch.to_ascii_lowercase());
                prev_dash = false;
            } else if matches!(ch, '-' | '_' | ' ' | '.' | '@' | ':')
                && !slug.is_empty()
                && !prev_dash
            {
                slug.push('-');
                prev_dash = true;
            }
            if slug.len() >= 24 {
                break;
            }
        }
        slug.trim_matches('-').to_owned()
    };
    let from_tag = build(tag);
    if !from_tag.is_empty() {
        return from_tag;
    }
    let from_host = build(host);
    if !from_host.is_empty() {
        return from_host;
    }
    "host".to_owned()
}

fn unique_id_in(used: &[String], preferred: &str, tag: &str, host: &str) -> String {
    let base = if valid_profile_id(preferred.trim()) {
        preferred.trim().to_owned()
    } else {
        slug_base(tag, host)
    };
    if !used.iter().any(|existing| existing == &base) {
        return base;
    }
    for suffix in 2u32.. {
        let suffix_str = format!("-{suffix}");
        let max_prefix = MAX_ID_LEN.saturating_sub(suffix_str.len());
        let prefix: String = base.chars().take(max_prefix).collect();
        let candidate = format!("{prefix}{suffix_str}");
        if !used.iter().any(|existing| existing == &candidate) {
            return candidate;
        }
    }
    unreachable!("u32 suffix space exhausted")
}

impl RemoteHostProfile {
    pub fn normalized(&self) -> Self {
        let config = self.config.normalized();
        let tag = normalize_tag(&self.tag, &config.host, "主机");
        let id = if valid_profile_id(self.id.trim()) {
            self.id.trim().to_owned()
        } else {
            slug_base(&tag, &config.host)
        };
        Self { id, tag, config }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_for(self.config.inferred_target_os())
    }

    fn validate_for(&self, target_os: RemoteTargetOs) -> Result<(), String> {
        let tag = self.tag.trim();
        if tag.is_empty() {
            return Err("主机标签名不能为空".into());
        }
        if tag.chars().count() > MAX_TAG_CHARS {
            return Err(format!("主机标签名不能超过 {MAX_TAG_CHARS} 个字符"));
        }
        if tag.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
            return Err("主机标签名不能包含换行或空字节".into());
        }
        if !valid_profile_id(&self.id) {
            return Err("主机标签 ID 格式无效".into());
        }
        self.config.validate_for(target_os)
    }
}

impl Default for RemoteConfigStore {
    fn default() -> Self {
        Self::from_single(RemoteConfig::default())
    }
}

impl RemoteConfigStore {
    pub fn from_single(config: RemoteConfig) -> Self {
        let config = config.normalized();
        let tag = normalize_tag("", &config.host, "默认主机");
        Self {
            active_id: "default".to_owned(),
            target_os: Default::default(),
            profiles: vec![RemoteHostProfile {
                id: "default".to_owned(),
                tag,
                config,
            }],
        }
    }

    pub fn normalized(&self) -> Self {
        let mut profiles = Vec::with_capacity(self.profiles.len().max(1));
        let mut used_ids = Vec::with_capacity(self.profiles.len().max(1));
        let mut target_os = std::collections::BTreeMap::new();
        for profile in &self.profiles {
            let mut normalized = profile.normalized();
            normalized.id = unique_id_in(
                &used_ids,
                &normalized.id,
                &normalized.tag,
                &normalized.config.host,
            );
            if let Some(os) = self.target_os.get(&profile.id) {
                target_os.insert(normalized.id.clone(), *os);
            }
            used_ids.push(normalized.id.clone());
            profiles.push(normalized);
        }
        if profiles.is_empty() {
            return Self::default();
        }
        let active_id = if profiles.iter().any(|p| p.id == self.active_id) {
            self.active_id.clone()
        } else {
            profiles[0].id.clone()
        };
        Self {
            active_id,
            profiles,
            target_os,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.profiles.is_empty() {
            return Err("至少需要保留一个远端主机配置".into());
        }
        let mut seen = std::collections::HashSet::with_capacity(self.profiles.len());
        for profile in &self.profiles {
            let target = self
                .target_os
                .get(&profile.id)
                .copied()
                .unwrap_or_else(|| profile.config.inferred_target_os());
            profile.validate_for(target)?;
            if !seen.insert(profile.id.as_str()) {
                return Err(format!("存在重复的主机标签 ID：{}", profile.id));
            }
        }
        if !self.profiles.iter().any(|p| p.id == self.active_id) {
            return Err("当前选中的远端主机标签不存在".into());
        }
        Ok(())
    }

    #[cfg_attr(test, allow(dead_code))]
    pub fn load() -> io::Result<Self> {
        let path = application_path()?;
        Self::load_from(&path)
    }

    pub fn load_from(path: &Path) -> io::Result<Self> {
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(err),
        };
        let mut bytes = Vec::new();
        file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "remote config file too large",
            ));
        }
        decode_store(&bytes)
    }

    #[cfg_attr(test, allow(dead_code))]
    pub fn load_default() -> (Self, Option<String>) {
        match Self::load() {
            Ok(store) => (store, None),
            Err(err) => (Self::default(), Some(err.to_string())),
        }
    }

    #[cfg_attr(test, allow(dead_code))]
    pub fn save(&self) -> io::Result<()> {
        let path = application_path()?;
        self.save_to(&path)
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        let bytes = encode_store(self)?;
        write_atomic_private(path, &bytes)
    }

    pub fn save_default(&self) -> Result<(), String> {
        self.save()
            .map_err(|err| format!("保存远端配置失败：{err}"))
    }

    pub fn active(&self) -> &RemoteHostProfile {
        self.profiles
            .iter()
            .find(|p| p.id == self.active_id)
            .unwrap_or_else(|| &self.profiles[0])
    }

    #[cfg(test)]
    pub fn active_mut(&mut self) -> &mut RemoteHostProfile {
        let idx = self
            .profiles
            .iter()
            .position(|p| p.id == self.active_id)
            .unwrap_or(0);
        &mut self.profiles[idx]
    }

    pub fn active_config(&self) -> &RemoteConfig {
        &self.active().config
    }

    pub fn profile(&self, id: &str) -> Option<&RemoteHostProfile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn active_remote_profile(&self) -> RemoteProfile {
        let active = self.active();
        RemoteProfile {
            config: active.config.clone(),
            target_os: self.target_os.get(&active.id).copied(),
        }
    }

    pub fn set_target_os(
        &mut self,
        id: &str,
        target_os: Option<RemoteTargetOs>,
    ) -> Result<(), String> {
        let profile = self.profile(id).ok_or("远端主机标签不存在")?;
        profile.validate_for(target_os.unwrap_or_else(|| profile.config.inferred_target_os()))?;
        if let Some(os) = target_os {
            self.target_os.insert(id.to_owned(), os);
        } else {
            self.target_os.remove(id);
        }
        Ok(())
    }

    pub fn select_profile(&mut self, id: &str) -> bool {
        if self.profiles.iter().any(|p| p.id == id) {
            self.active_id = id.to_owned();
            true
        } else {
            false
        }
    }

    pub fn upsert_profile(&mut self, profile: RemoteHostProfile) {
        let mut normalized = profile.normalized();
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.id == normalized.id) {
            *existing = normalized;
        } else {
            let used: Vec<String> = self.profiles.iter().map(|p| p.id.clone()).collect();
            normalized.id = unique_id_in(
                &used,
                &normalized.id,
                &normalized.tag,
                &normalized.config.host,
            );
            self.profiles.push(normalized);
        }
        if !self.profiles.iter().any(|p| p.id == self.active_id) {
            self.active_id = self.profiles[0].id.clone();
        }
    }

    #[cfg(test)]
    pub fn add_profile(&mut self, tag: String, config: RemoteConfig) -> String {
        let id = self.add_profile_inactive(tag, config);
        self.active_id = id.clone();
        id
    }

    pub fn add_profile_inactive(&mut self, tag: String, config: RemoteConfig) -> String {
        let config = config.normalized();
        let tag = normalize_tag(&tag, &config.host, "主机");
        let used: Vec<String> = self.profiles.iter().map(|p| p.id.clone()).collect();
        let id = unique_id_in(&used, "", &tag, &config.host);
        self.profiles.push(RemoteHostProfile {
            id: id.clone(),
            tag,
            config,
        });
        if !self.profiles.iter().any(|p| p.id == self.active_id) {
            self.active_id = id.clone();
        }
        id
    }

    pub fn remove_profile(&mut self, id: &str) -> bool {
        if self.profiles.len() <= 1 {
            return false;
        }
        let Some(pos) = self.profiles.iter().position(|p| p.id == id) else {
            return false;
        };
        self.profiles.remove(pos);
        self.target_os.remove(id);
        if self.active_id == id {
            let next_idx = pos.min(self.profiles.len() - 1);
            self.active_id = self.profiles[next_idx].id.clone();
        }
        true
    }
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "remote config parent missing")
    })?;
    let parent_existed = if parent.as_os_str().is_empty() {
        true
    } else {
        match fs::symlink_metadata(parent) {
            Ok(_) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(err),
        }
    };
    if !parent_existed {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)?;
        }
    }
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".remote-config.json.tmp.{}.{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);
    let write_result = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

pub fn application_path() -> io::Result<PathBuf> {
    if let Some(override_path) = std::env::var_os("PROTOCOL_ANALYZER_REMOTE_CONFIG") {
        let path = PathBuf::from(override_path);
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "remote config override must be an absolute file path",
            ));
        }
        return Ok(path);
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "HOME unavailable"))?;
        Ok(PathBuf::from(home)
            .join("Library/Application Support/Protocol Analyzer/remote-config.json"))
    }
    #[cfg(target_os = "windows")]
    {
        let base = ["APPDATA", "LOCALAPPDATA"]
            .into_iter()
            .find_map(|key| {
                std::env::var_os(key)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "APPDATA unavailable"))?;
        Ok(base.join("Protocol Analyzer").join("remote-config.json"))
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            return Ok(xdg.join("protocol-analyzer").join("remote-config.json"));
        }
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "HOME unavailable"))?;
        Ok(home
            .join(".config")
            .join("protocol-analyzer")
            .join("remote-config.json"))
    }
}

fn encode_store(store: &RemoteConfigStore) -> io::Result<Vec<u8>> {
    let store = store.normalized();
    store
        .validate()
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    let active = store.active();
    let cfg = &active.config;
    let encode_os = |id: &str| {
        store.target_os.get(id).map(|os| match os {
            RemoteTargetOs::Linux => "linux",
            RemoteTargetOs::Windows => "windows",
        })
    };
    let profiles_json: Vec<Value> = store
        .profiles
        .iter()
        .map(|profile| {
            json!({
                "id": profile.id,
                "tag": profile.tag,
                "target_os": encode_os(&profile.id),
                "host": profile.config.host,
                "port": profile.config.port,
                "agent_bin": profile.config.agent_bin,
                "state_dir": profile.config.state_dir,
                "strict_host_key": profile.config.strict_host_key,
                "auto_connect": profile.config.auto_connect,
                "live_tail_frames": profile.config.live_tail_frames,
                "ssh_identity": profile.config.ssh_identity,
                "service_start_command": profile.config.service_start_command,
            })
        })
        .collect();
    let bytes = serde_json::to_vec_pretty(&json!({
        "schema": SCHEMA,
        "host": cfg.host,
        "port": cfg.port,
        "agent_bin": cfg.agent_bin,
        "state_dir": cfg.state_dir,
        "strict_host_key": cfg.strict_host_key,
        "auto_connect": cfg.auto_connect,
        "live_tail_frames": cfg.live_tail_frames,
        "ssh_identity": cfg.ssh_identity,
        "service_start_command": cfg.service_start_command,
        "active_profile_id": store.active_id,
        "target_os": encode_os(&active.id),
        "profiles": profiles_json,
    }))
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if bytes.len() > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "remote config too large",
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
fn encode(config: &RemoteConfig) -> io::Result<Vec<u8>> {
    let cfg = config.normalized();
    cfg.validate()
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    let bytes = serde_json::to_vec_pretty(&json!({
        "schema": SCHEMA,
        "host": cfg.host,
        "port": cfg.port,
        "agent_bin": cfg.agent_bin,
        "state_dir": cfg.state_dir,
        "strict_host_key": cfg.strict_host_key,
        "auto_connect": cfg.auto_connect,
        "live_tail_frames": cfg.live_tail_frames,
        "ssh_identity": cfg.ssh_identity,
        "service_start_command": cfg.service_start_command,
    }))
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if bytes.len() > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "remote config too large",
        ));
    }
    Ok(bytes)
}

fn decode_target_os(value: Option<&Value>) -> io::Result<Option<RemoteTargetOs>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(name)) if name.eq_ignore_ascii_case("linux") => {
            Ok(Some(RemoteTargetOs::Linux))
        }
        Some(Value::String(name)) if name.eq_ignore_ascii_case("windows") => {
            Ok(Some(RemoteTargetOs::Windows))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid remote config field 'target_os'",
        )),
    }
}

fn decode_config_object(
    obj: &serde_json::Map<String, Value>,
    target_os: Option<RemoteTargetOs>,
) -> io::Result<RemoteConfig> {
    let port = match obj.get("port") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid remote config port")
            })?;
            let port = u16::try_from(raw).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "remote config port out of range",
                )
            })?;
            if port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "remote config port cannot be zero",
                ));
            }
            Some(port)
        }
    };
    let str_or = |key: &str, default: &str| -> io::Result<String> {
        match obj.get(key) {
            None => Ok(default.to_owned()),
            Some(Value::String(value)) => Ok(value.clone()),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid remote config field '{key}': expected string"),
            )),
        }
    };
    let bool_or = |key: &str, default: bool| -> io::Result<bool> {
        match obj.get(key) {
            None => Ok(default),
            Some(Value::Bool(value)) => Ok(*value),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid remote config field '{key}': expected boolean"),
            )),
        }
    };
    let live_tail_frames = match obj.get("live_tail_frames") {
        None => DEFAULT_LIVE_TAIL_FRAMES,
        Some(value) => value.as_u64().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid remote config field 'live_tail_frames': expected unsigned integer",
            )
        })?,
    };
    let cfg = RemoteConfig {
        host: str_or("host", DEFAULT_HOST)?,
        port,
        agent_bin: str_or("agent_bin", DEFAULT_AGENT_BIN)?,
        state_dir: str_or("state_dir", DEFAULT_STATE_DIR)?,
        strict_host_key: bool_or("strict_host_key", true)?,
        auto_connect: bool_or("auto_connect", false)?,
        live_tail_frames,
        ssh_identity: str_or("ssh_identity", "")?,
        service_start_command: str_or("service_start_command", "")?,
    }
    .normalized();
    cfg.validate_for(target_os.unwrap_or_else(|| cfg.inferred_target_os()))
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    Ok(cfg)
}

fn decode_store(bytes: &[u8]) -> io::Result<RemoteConfigStore> {
    let root: Value = serde_json::from_slice(bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let obj = root
        .as_object()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid remote config JSON"))?;
    if let Some(schema_value) = obj.get("schema") {
        let schema = schema_value.as_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid remote config field 'schema': expected string",
            )
        })?;
        if schema != SCHEMA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported remote config schema",
            ));
        }
    }
    let active_profile_id = match obj.get("active_profile_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) => Some(id.clone()),
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid remote config field 'active_profile_id': expected string",
            ))
        }
    };
    if let Some(profiles_value) = obj.get("profiles") {
        let entries = profiles_value.as_array().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid remote config field 'profiles': expected array",
            )
        })?;
        if !entries.is_empty() {
            let mut profiles = Vec::with_capacity(entries.len());
            let mut target_os = std::collections::BTreeMap::new();
            let mut used_ids = Vec::with_capacity(entries.len());
            for entry in entries {
                let item = entry.as_object().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid remote config profile entry: expected object",
                    )
                })?;
                let id = match item.get("id") {
                    None => String::new(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid remote config profile field 'id': expected string",
                        ))
                    }
                };
                let tag = match item.get("tag") {
                    None => String::new(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid remote config profile field 'tag': expected string",
                        ))
                    }
                };
                let target = decode_target_os(item.get("target_os"))?;
                let config = decode_config_object(item, target)?;
                let mut profile = RemoteHostProfile { id, tag, config }.normalized();
                profile.id =
                    unique_id_in(&used_ids, &profile.id, &profile.tag, &profile.config.host);
                used_ids.push(profile.id.clone());
                if let Some(os) = target {
                    target_os.insert(profile.id.clone(), os);
                }
                profiles.push(profile);
            }
            let store = RemoteConfigStore {
                active_id: active_profile_id.unwrap_or_default(),
                profiles,
                target_os,
            }
            .normalized();
            store
                .validate()
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
            return Ok(store);
        }
    }
    let target_os = decode_target_os(obj.get("target_os"))?;
    let cfg = decode_config_object(obj, target_os)?;
    let mut store = RemoteConfigStore::from_single(cfg);
    store
        .set_target_os(&store.active_id.clone(), target_os)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(store)
}

#[cfg(test)]
fn decode(bytes: &[u8]) -> io::Result<RemoteConfig> {
    decode_store(bytes).map(|store| store.active_config().clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!(
                "pa-remote-cfg-{tag}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
            .join("remote-config.json")
    }

    #[test]
    fn default_config_is_safe_and_non_blocking() {
        let cfg = RemoteConfig::default();
        assert_eq!(cfg.host, DEFAULT_HOST);
        assert_eq!(cfg.port, None);
        assert_eq!(cfg.agent_bin, DEFAULT_AGENT_BIN);
        assert_eq!(cfg.state_dir, DEFAULT_STATE_DIR);
        assert!(cfg.strict_host_key);
        assert!(!cfg.auto_connect);
        assert!(cfg.ssh_identity.is_empty());
        assert!(cfg.service_start_command.is_empty());
        assert!(cfg.validate().is_ok());
        assert_eq!(
            cfg.bridge_command().unwrap(),
            format!("'{DEFAULT_AGENT_BIN}' bridge --state-dir '{DEFAULT_STATE_DIR}'")
        );
    }

    #[test]
    fn decode_defaults_missing_host_but_preserves_explicit_empty_host() {
        let missing_host = decode(br#"{"schema":"protocol-analyzer-remote-config-v1"}"#).unwrap();
        assert_eq!(missing_host.host, DEFAULT_HOST);
        assert_eq!(missing_host.agent_bin, DEFAULT_AGENT_BIN);
        assert_eq!(missing_host.state_dir, DEFAULT_STATE_DIR);

        let cleared_host =
            decode(br#"{"schema":"protocol-analyzer-remote-config-v1","host":""}"#).unwrap();
        assert!(cleared_host.host.is_empty());

        let legacy_placeholder = decode(
            br#"{"schema":"protocol-analyzer-remote-config-v1","host":"","port":null,"agent_bin":"protocol-analyzer-agent","state_dir":"/run/protocol-analyzer","strict_host_key":false,"auto_connect":false,"ssh_identity":"","service_start_command":""}"#,
        )
        .unwrap();
        assert!(legacy_placeholder.host.is_empty());
        assert!(!legacy_placeholder.strict_host_key);
    }

    #[test]
    fn legacy_configs_default_to_the_recommended_live_tail() {
        let single = decode(br#"{"host":"lab-a"}"#).unwrap();
        assert_eq!(single.live_tail_frames, DEFAULT_LIVE_TAIL_FRAMES);

        let store = decode_store(
            br#"{"profiles":[
                {"id":"old","host":"lab-a"},
                {"id":"new","host":"lab-b","live_tail_frames":0}
            ]}"#,
        )
        .unwrap();
        assert_eq!(store.active_config().live_tail_frames, 5_000);
        assert_eq!(store.profile("new").unwrap().config.live_tail_frames, 0);
    }

    #[test]
    fn live_tail_roundtrips_in_single_and_multi_profile_configs() {
        let path = temp_path("live-tail");
        let mut store = RemoteConfigStore::default();
        for live_tail_frames in [0, 5_000, 20_000] {
            let config = RemoteConfig {
                live_tail_frames,
                ..RemoteConfig::default()
            };
            config.save_to(&path).unwrap();
            assert_eq!(RemoteConfig::load_from(&path).unwrap(), config);

            store.add_profile(format!("Tail {live_tail_frames}"), config);
            store.save_to(&path).unwrap();
            assert_eq!(RemoteConfigStore::load_from(&path).unwrap(), store);
            assert_eq!(
                RemoteConfig::load_from(&path).unwrap(),
                *store.active_config()
            );
            let raw: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(raw["live_tail_frames"], live_tail_frames);
        }
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn live_tail_is_clamped_on_normalize_and_load() {
        let config = RemoteConfig {
            live_tail_frames: u64::MAX,
            ..RemoteConfig::default()
        };
        assert_eq!(config.normalized().live_tail_frames, MAX_LIVE_TAIL_FRAMES);
        let loaded = decode(br#"{"live_tail_frames":500001}"#).unwrap();
        assert_eq!(loaded.live_tail_frames, MAX_LIVE_TAIL_FRAMES);
    }

    #[test]
    fn save_and_load_roundtrip_preserves_fields_and_private_permissions() {
        let path = temp_path("roundtrip");
        let missing = RemoteConfig::load_from(&path).unwrap();
        assert_eq!(missing, RemoteConfig::default());

        let expected = RemoteConfig {
            host: "admin@2001:db8::1".into(),
            port: Some(2222),
            agent_bin: "/opt/pa/bin/protocol-analyzer-agent".into(),
            state_dir: "/var/run/pa-state".into(),
            strict_host_key: true,
            auto_connect: true,
            live_tail_frames: DEFAULT_LIVE_TAIL_FRAMES,
            ssh_identity: "/home/analyst/.ssh/id_ed25519".into(),
            service_start_command: "systemctl start protocol-analyzer-agent".into(),
        };
        expected.save_to(&path).unwrap();
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = RemoteConfig::load_from(&path).unwrap();
        assert_eq!(loaded, expected);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn validation_rejects_injection_and_invalid_values() {
        let mut cfg = RemoteConfig::default();
        cfg.host = "-oProxyCommand=evil".into();
        assert!(cfg.validate().is_err());

        cfg.host = "host;id".into();
        assert!(cfg.validate().is_err());

        cfg.host = "2001:db8::42".into();
        assert!(cfg.validate().is_ok());

        cfg.port = Some(0);
        assert!(cfg.validate().is_err());
        cfg.port = Some(22);

        cfg.agent_bin = "agent;rm -rf /".into();
        assert!(cfg.validate().is_err());
        cfg.agent_bin = "/usr/local/bin/protocol-analyzer-agent".into();

        cfg.state_dir = "/run/$(id)".into();
        assert!(cfg.validate().is_err());
        cfg.state_dir = "/run/protocol-analyzer".into();

        cfg.ssh_identity = "-F/tmp/evil".into();
        assert!(cfg.validate().is_err());
        cfg.ssh_identity.clear();

        cfg.service_start_command = "cmd1\ncmd2".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn decode_rejects_wrong_json_types_instead_of_silently_falling_back() {
        for bad_json in [
            r#"{"schema":1}"#,
            r#"{"schema":null}"#,
            r#"{"schema":true}"#,
            r#"{"host":123}"#,
            r#"{"host":null}"#,
            r#"{"agent_bin":false}"#,
            r#"{"state_dir":[]}"#,
            r#"{"ssh_identity":{}}"#,
            r#"{"service_start_command":42}"#,
            r#"{"live_tail_frames":-1}"#,
            r#"{"live_tail_frames":"5000"}"#,
            r#"{"strict_host_key":"true"}"#,
            r#"{"strict_host_key":1}"#,
            r#"{"strict_host_key":null}"#,
            r#"{"auto_connect":"true"}"#,
            r#"{"auto_connect":0}"#,
            r#"{"auto_connect":null}"#,
            r#"{"port":"22"}"#,
        ] {
            let err = decode(bad_json.as_bytes()).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidData,
                "expected InvalidData for {bad_json}, got {err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn save_to_only_restricts_newly_created_parent_dir_and_preserves_existing_dir_mode() {
        let existing_parent = temp_path("existing-dir").parent().unwrap().to_path_buf();
        fs::create_dir_all(&existing_parent).unwrap();
        fs::set_permissions(&existing_parent, fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = RemoteConfig::default();
        let file_in_existing = existing_parent.join("remote-config.json");
        cfg.save_to(&file_in_existing).unwrap();

        let existing_mode = fs::metadata(&existing_parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            existing_mode, 0o755,
            "save_to must not chmod an already-existing parent directory"
        );
        let file_mode = fs::metadata(&file_in_existing)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);

        let new_parent = existing_parent.join("created-subdir");
        let file_in_new = new_parent.join("remote-config.json");
        cfg.save_to(&file_in_new).unwrap();
        let new_dir_mode = fs::metadata(&new_parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            new_dir_mode, 0o700,
            "newly created parent directory should have mode 0o700"
        );
        let new_file_mode = fs::metadata(&file_in_new).unwrap().permissions().mode() & 0o777;
        assert_eq!(new_file_mode, 0o600);

        let _ = fs::remove_dir_all(&existing_parent);
    }

    #[test]
    fn fresh_install_has_no_trusted_target_or_site_specific_path() {
        let store = RemoteConfigStore::load_from(&temp_path("fresh-install")).unwrap();
        let cfg = store.active_config();
        assert!(cfg.host.is_empty());
        assert!(!cfg.auto_connect);
        assert!(cfg.strict_host_key);
        assert_eq!(cfg.agent_bin, "protocol-analyzer-agent");
        assert_eq!(cfg.state_dir, "/run/protocol-analyzer");
        assert_eq!(decode_store(&encode_store(&store).unwrap()).unwrap(), store);
    }

    #[test]
    fn service_start_command_resolved_synthesizes_safe_daemon_command() {
        let cfg = RemoteConfig::default();
        let cmd = cfg.service_start_command_resolved().unwrap();
        assert!(!cmd.contains('\n'));
        assert!(cmd.contains(&shell_quote(DEFAULT_AGENT_BIN)));
        assert!(cmd.contains(&shell_quote(DEFAULT_STATE_DIR)));
        assert!(cmd.contains("exit 127"));
        assert!(cmd.contains("bridge --state-dir"));
        assert!(cmd.contains("mkdir -p"));
        assert!(!cmd.contains("chmod"));
        assert!(cmd.contains("exit 46"));
        assert!(cmd.contains("umask 077"));
        assert!(cmd.contains("nohup"));
        assert!(cmd.contains("serve --state-dir"));
        assert!(cmd.contains("</dev/null"));
        assert!(cmd.contains("kill -0 \"$pid\""));
        assert!(cmd.contains("head -c 2048 \"$log\" >&2"));
        assert!(cmd.contains("exit 44"));

        #[cfg(unix)]
        {
            let status = std::process::Command::new("/bin/sh")
                .args(["-n", "-c", &cmd])
                .status()
                .unwrap();
            assert!(
                status.success(),
                "synthesized POSIX /bin/sh command failed syntax check"
            );
        }

        let explicit = RemoteConfig {
            service_start_command: "  systemctl start pa-agent  ".into(),
            ..RemoteConfig::default()
        };
        assert_eq!(
            explicit.service_start_command_resolved().unwrap(),
            "systemctl start pa-agent"
        );

        let relative_state = RemoteConfig {
            state_dir: "relative/state".into(),
            service_start_command: String::new(),
            ..RemoteConfig::default()
        };
        let err = relative_state.service_start_command_resolved().unwrap_err();
        assert!(err.contains("绝对路径"));
    }

    #[test]
    fn service_restart_uses_explicit_command_or_requires_absolute_state_dir() {
        let mut cfg = RemoteConfig {
            service_start_command: "  systemctl restart pa-agent  ".into(),
            state_dir: "relative/state".into(),
            ..RemoteConfig::default()
        };
        assert_eq!(
            cfg.service_restart_command_resolved().unwrap(),
            "systemctl restart pa-agent"
        );
        cfg.service_start_command.clear();
        assert!(cfg
            .service_restart_command_resolved()
            .unwrap_err()
            .contains("绝对路径"));
    }

    #[cfg(unix)]
    #[test]
    fn service_restart_replaces_only_the_matching_daemon_and_waits_for_readiness() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let temp = temp_path("restart");
        let root = temp.parent().unwrap();
        fs::create_dir(root).unwrap();
        let bin = root.join("test-agent");
        fs::write(
            &bin,
            r#"#!/bin/sh
case "$1" in
bridge) test -f "$3/pid" ;;
serve)
    trap 'rm -f "$3/pid"; exit 0' TERM
    sleep 0.1
    echo "$$" > "$3/pid"
    while :; do sleep 0.05; done
    ;;
esac
"#,
        )
        .unwrap();
        let ps = root.join("ps");
        // Supply a process table for these fixture processes only. This also
        // runs on development machines that restrict reading the process table.
        fs::write(
            &ps,
            r#"#!/bin/sh
root=${0%/*}
uid=$(id -u)
for dir in "$root/state" "$root/state-other" "$root/state-extra" "$root/state-other-owner"; do
    [ -f "$dir/pid" ] || continue
    pid=$(cat "$dir/pid")
    case "$dir" in
        */state-extra) args="$root/state --capture-interface lo" ;;
        */state-other-owner) uid=$((uid+1)); args="$root/state" ;;
        *) args=$dir ;;
    esac
    printf '  %s  %s %s serve --state-dir %s\n' "$uid" "$pid" "$root/test-agent" "$args"
done
"#,
        )
        .unwrap();
        for executable in [&bin, &ps] {
            fs::set_permissions(executable, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let cfg = RemoteConfig {
            agent_bin: bin.to_str().unwrap().into(),
            state_dir: root.join("state").to_str().unwrap().into(),
            ..RemoteConfig::default()
        };
        let start = cfg.service_start_command_resolved().unwrap();
        let restart = cfg.service_restart_command_resolved().unwrap();
        let syntax = Command::new("/bin/sh")
            .args(["-n", "-c", &restart])
            .status();
        let scenario = r#"
root=$1
start=$2
restart=$3
PATH="$root:$PATH"
cleanup() {
    for file in "$root"/*/pid; do
        [ -f "$file" ] && kill -TERM "$(cat "$file")" 2>/dev/null || :
    done
}
trap cleanup EXIT
mkdir "$root/state"
chmod 0755 "$root/state"
if /bin/sh -c "$start" 2>/dev/null; then exit 1; else [ "$?" = 46 ]; fi
[ "$(LC_ALL=C ls -ld "$root/state" | cut -c1-10)" = "drwxr-xr-x" ]
rmdir "$root/state"
mkdir -m 0700 "$root/private"
ln -s "$root/private" "$root/state"
if /bin/sh -c "$restart" 2>/dev/null; then exit 1; else [ "$?" = 46 ]; fi
[ ! -e "$root/private/pid" ]
rm "$root/state"
/bin/sh -c "$restart"
before=$(cat "$root/state/pid")
/bin/sh -c "$start"
[ "$(cat "$root/state/pid")" = "$before" ]
for suffix in other extra other-owner; do
    dir="$root/state-$suffix"
    mkdir "$dir"
    "$root/test-agent" serve --state-dir "$dir" &
    n=0
    while [ ! -f "$dir/pid" ] && [ "$n" -lt 20 ]; do sleep 0.05; n=$((n+1)); done
    [ -f "$dir/pid" ]
done
/bin/sh -c "$restart"
[ "$(cat "$root/state/pid")" != "$before" ]
for suffix in other extra other-owner; do
    kill -0 "$(cat "$root/state-$suffix/pid")"
done
"#;
        let behavior = Command::new("/bin/sh")
            .args(["-e", "-c", scenario, "test"])
            .arg(root)
            .args([&start, &restart])
            .status();
        fs::remove_dir_all(root).unwrap();
        assert!(syntax.unwrap().success());
        assert!(behavior.unwrap().success());
    }

    #[test]
    fn store_roundtrips_multi_host_profiles_and_keeps_top_level_v1_compat() {
        let path = temp_path("multi-host");
        let mut store = RemoteConfigStore::default();
        assert_eq!(store.profiles.len(), 1);
        assert_eq!(store.active_id, "default");
        assert_eq!(store.active().tag, "默认主机");

        let capture_node_cfg = RemoteConfig {
            host: "analyst@198.51.100.10".into(),
            port: Some(2222),
            agent_bin: "/opt/pa/agent".into(),
            state_dir: "/var/run/pa".into(),
            strict_host_key: true,
            auto_connect: true,
            live_tail_frames: DEFAULT_LIVE_TAIL_FRAMES,
            ssh_identity: "/home/analyst/.ssh/id_ed25519".into(),
            service_start_command: String::new(),
        };
        let added_id = store.add_profile("capture-node".into(), capture_node_cfg.clone());
        assert_eq!(added_id, "capture-node");
        assert_eq!(store.active_id, "capture-node");
        assert_eq!(store.profiles.len(), 2);

        store.save_to(&path).unwrap();

        // Top-level fields match active profile for older builds.
        let raw: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(raw["schema"], SCHEMA);
        assert_eq!(raw["host"], "analyst@198.51.100.10");
        assert_eq!(raw["port"], 2222);
        assert_eq!(raw["active_profile_id"], "capture-node");
        assert_eq!(raw["profiles"].as_array().unwrap().len(), 2);

        // Legacy single-config loader reads the active profile seamlessly.
        let single_loaded = RemoteConfig::load_from(&path).unwrap();
        assert_eq!(single_loaded, capture_node_cfg);

        // Store loader restores both profiles and active selection.
        let loaded_store = RemoteConfigStore::load_from(&path).unwrap();
        assert_eq!(loaded_store, store);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn store_migrates_legacy_v1_and_build87_placeholders_per_profile() {
        // Legacy v1 single-host file without "profiles" synthesizes "default".
        let legacy_v1 =
            br#"{"schema":"protocol-analyzer-remote-config-v1","host":"lab-a","port":2200}"#;
        let store = decode_store(legacy_v1).unwrap();
        assert_eq!(store.active_id, "default");
        assert_eq!(store.profiles.len(), 1);
        assert_eq!(store.profiles[0].id, "default");
        assert_eq!(store.profiles[0].tag, "lab-a");
        assert_eq!(store.profiles[0].config.host, "lab-a");
        assert_eq!(store.profiles[0].config.port, Some(2200));

        // Legacy v1 with explicit empty host uses "默认主机" tag.
        let empty_v1 = br#"{"schema":"protocol-analyzer-remote-config-v1","host":""}"#;
        let empty_store = decode_store(empty_v1).unwrap();
        assert_eq!(empty_store.profiles[0].tag, "默认主机");
        assert!(empty_store.profiles[0].config.host.is_empty());

        // An explicitly empty legacy host must stay empty on a portable installation.
        let with_placeholder = br#"{
            "schema": "protocol-analyzer-remote-config-v1",
            "active_profile_id": "legacy",
            "profiles": [
                {
                    "id": "legacy",
                    "tag": "  ",
                    "host": "",
                    "port": null,
                    "agent_bin": "protocol-analyzer-agent",
                    "state_dir": "/run/protocol-analyzer",
                    "strict_host_key": false,
                    "auto_connect": false,
                    "ssh_identity": "",
                    "service_start_command": ""
                },
                {
                    "id": "legacy",
                    "tag": "a very long tag name that exceeds thirty two characters easily",
                    "host": "second-host"
                }
            ]
        }"#;
        let migrated = decode_store(with_placeholder).unwrap();
        assert_eq!(migrated.profiles.len(), 2);
        assert!(migrated.profiles[0].config.host.is_empty());
        assert!(!migrated.profiles[0].config.strict_host_key);
        assert_eq!(migrated.profiles[0].tag, "主机");
        // Duplicate IDs are deduplicated and overly long tags truncated to 32 chars.
        assert_ne!(migrated.profiles[0].id, migrated.profiles[1].id);
        assert!(migrated.profiles[1].tag.chars().count() <= MAX_TAG_CHARS);
    }

    #[test]
    fn store_crud_add_upsert_select_and_remove_preserves_invariants() {
        let mut store = RemoteConfigStore::default();
        // Cannot delete the last remaining profile.
        assert!(!store.remove_profile("default"));
        assert_eq!(store.profiles.len(), 1);

        let id1 = store.add_profile(
            "实验室".into(),
            RemoteConfig {
                host: "lab-1".into(),
                ..RemoteConfig::default()
            },
        );
        let id2 = store.add_profile(
            "实验室".into(),
            RemoteConfig {
                host: "lab-2".into(),
                ..RemoteConfig::default()
            },
        );
        assert_ne!(id1, id2);
        assert_eq!(store.active_id, id2);
        assert_eq!(store.profiles.len(), 3);

        // Select and upsert.
        assert!(store.select_profile(&id1));
        assert!(!store.select_profile("missing"));
        store.upsert_profile(RemoteHostProfile {
            id: id1.clone(),
            tag: "   ".into(),
            config: RemoteConfig {
                host: "lab-1-updated".into(),
                ..RemoteConfig::default()
            },
        });
        assert_eq!(store.active().tag, "lab-1-updated");
        assert_eq!(store.active_config().host, "lab-1-updated");

        // Removing active profile switches active_id to a valid remaining profile.
        assert!(store.remove_profile(&id1));
        assert_eq!(store.profiles.len(), 2);
        assert!(store.profile(&store.active_id).is_some());
    }

    #[test]
    fn explicit_target_os_round_trips_per_host_and_legacy_configs_infer() {
        let bytes = br#"{
            "active_profile_id": "win",
            "profiles": [
                {"id":"win","host":"win-box","agent_bin":"pa-agent","state_dir":"State Folder","target_os":"windows"},
                {"id":"legacy","host":"old-win","agent_bin":"C:/pa/agent.exe","state_dir":"C:/pa/state"},
                {"id":"linux","host":"linux-box","agent_bin":"/opt/pa/agent.exe","state_dir":"/var/lib/pa","target_os":"Linux"}
            ]
        }"#;
        let mut store = decode_store(bytes).unwrap();
        assert_eq!(
            store.active_remote_profile().effective_target_os(),
            RemoteTargetOs::Windows
        );
        assert!(store.select_profile("legacy"));
        let legacy = store.active_remote_profile();
        assert_eq!(legacy.target_os, None);
        assert_eq!(legacy.effective_target_os(), RemoteTargetOs::Windows);
        assert!(store.select_profile("linux"));
        assert_eq!(
            store.active_remote_profile().effective_target_os(),
            RemoteTargetOs::Linux
        );
        assert_eq!(decode_store(&encode_store(&store).unwrap()).unwrap(), store);
        assert!(decode_store(br#"{"target_os":"unknown"}"#).is_err());
        assert!(
            decode_store(br#"{"target_os":"windows","agent_bin":"C:/pa/agent.exe\n"}"#).is_err()
        );
    }

    #[test]
    fn windows_remote_paths_validate_and_generate_windows_commands() {
        let bin = r"C:\Program Files\采集工具🚀\agent.exe";
        let state = r"D:\我的 Capture\O'Brien";
        assert!(valid_remote_path(bin));
        assert!(valid_remote_path(state));
        for invalid in [
            "C:\\pa\\bad\nname",
            "C:\\pa\\bad\0name",
            "C:\\pa\\bad\tname",
            "C:\\pa\\bad\u{2028}name",
            r#"C:\pa\bad"name"#,
            r"C:\pa\bad|name",
        ] {
            assert!(!valid_remote_path(invalid));
        }
        assert!(is_windows_remote_path("c:/protocol-analyzer/agent.exe"));
        assert!(!is_windows_remote_path("/opt/pa/protocol-analyzer-agent"));
        assert!(!is_windows_remote_path("C:relative"));

        let cfg = RemoteConfig {
            host: "win-box".into(),
            agent_bin: bin.into(),
            state_dir: state.into(),
            ..RemoteConfig::default()
        };
        assert!(cfg.validate().is_ok());
        let command = cfg.bridge_command().unwrap();
        assert!(command.is_ascii());
        let bridge = decoded_powershell(&command);
        assert!(bridge.contains(POWERSHELL_UTF8_PREAMBLE));
        assert!(bridge.contains(bin));
        assert!(bridge.contains(r"D:\我的 Capture\O''Brien"));
        assert!(bridge.contains(WINDOWS_AGENT_NOT_READY));
        assert!(bridge.contains("bridge --state-dir $dir"));

        let start = decoded_powershell(&cfg.service_start_command_resolved().unwrap());
        let restart = decoded_powershell(&cfg.service_restart_command_resolved().unwrap());
        assert!(!start.contains("Stop-Process"));
        assert!(start.contains("if ($agents.Count -gt 0) { if ($old) { exit 0 };"));
        assert!(!start.contains("if ($agents.Count -gt 0) { exit 0 }"));
        assert!(restart.contains("CloseMainWindow()"));
        assert!(restart.contains("WaitForExit(1500)"));
        assert!(restart.contains("Stop-Process -Id $agent.ProcessId"));
        assert!(
            restart.find("CloseMainWindow()").unwrap() < restart.find("Stop-Process").unwrap()
        );
        assert!(restart.contains(".TrimEnd([char]92) -eq $target"));
        assert!(
            restart.find("$old = EndpointToken").unwrap() < restart.find("Stop-Process").unwrap()
        );
        assert!(restart.find("Stop-Process").unwrap() < restart.find("Start-Process").unwrap());
        for script in [start, restart] {
            assert!(script.contains(POWERSHELL_UTF8_PREAMBLE));
            assert!(script.contains(r#"(?:\.exe)?"#));
            assert!(script.contains(r#"(?:\s+.*)?$"#));
            assert!(script.contains("$binExe"));
            assert!(script.contains("Start-Process -WindowStyle Hidden -FilePath"));
            assert!(script.contains(bin));
            assert!(script.contains(r"D:\我的 Capture\O''Brien"));
            assert!(script.contains("'serve','--state-dir'"));
            assert!(script.contains("agent.endpoint"));
            assert!(script.contains("[0-9a-f]{64}"));
            assert!(script.contains("$i -lt 100"));
            assert!(script.contains("$current -and $current -cne $old"));
            assert!(!script.contains("LastWriteTimeUtc"));
            assert!(script.contains("exit 44"));
        }

        let long = RemoteConfig {
            agent_bin: format!(r"C:\{}agent.exe", "a".repeat(MAX_PATH_LEN - 12)),
            state_dir: format!(r"C:\{}", "a".repeat(MAX_PATH_LEN - 3)),
            ..cfg.clone()
        };
        assert!(long.service_start_command_resolved().unwrap().len() < 8191);
        assert!(long.service_restart_command_resolved().unwrap().len() < 8191);

        let escaped = RemoteConfig {
            agent_bin: format!(r"C:\{}agent.exe", "'".repeat(MAX_PATH_LEN - 12)),
            state_dir: format!(r"C:\{}", "'".repeat(MAX_PATH_LEN - 3)),
            ..cfg.clone()
        };
        assert!(escaped.validate().is_ok());
        let error = escaped.service_restart_command_resolved().unwrap_err();
        assert!(error.contains("cmd.exe 的 8,191 字符上限"));

        let bad_state_dir = RemoteConfig {
            state_dir: "relative/state".into(),
            ..cfg
        };
        assert!(bad_state_dir
            .service_start_command_resolved()
            .unwrap_err()
            .contains("绝对路径"));
    }
}
