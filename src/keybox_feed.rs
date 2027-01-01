//! Online Keybox catalogues.
//!
//! Three community catalogues are queried over HTTPS through the shared
//! hardened downloader (`webui_http`): evoker.qzz.io publishes a JSON index
//! with grading counts and per-file direct links; hq1026.top publishes the
//! channel list used by the TenS26 helper, including per-key security levels,
//! plus direct links behind a public read token; keybox.kowx712.cc only
//! exposes its list without authentication and guards its file endpoint behind
//! a browser challenge, so its entries are listed without an in-app download
//! link. Every fetched Keybox is installed through
//! [`keybox::install_keybox_xml`], which revalidates the XML, and each file
//! digest is checked against the published sha256 first. Catalogue state is
//! not consulted during KeyMint request processing.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use ureq::http::Uri;

use crate::{
    keybox,
    webui_http::{self, DownloadPolicy},
};

/// evoker.qzz.io: JSON index plus per-file direct links.
const EVOKER_HOST: &str = "evoker.qzz.io";
const EVOKER_INDEX_URL: &str = "https://evoker.qzz.io/keys.json";
/// keybox.kowx712.cc: list only; its file endpoint needs a browser challenge.
const KOWX_HOST: &str = "keybox.kowx712.cc";
const KOWX_INDEX_URL: &str = "https://keybox.kowx712.cc/api/keyboxes";
/// hq1026.top: TenS26 channel list plus per-file direct links. The public read
/// token authorizes listing and downloading only.
const HQ1026_HOST: &str = "hq1026.top";
const HQ1026_FALLBACK_HOST: &str = "ts32-fallback.pages.dev";
const HQ1026_PREFIX: &str = "/cobalt/v1";
const HQ1026_TOKEN_HEADER: &str = "X-TS32-Token";
const HQ1026_TOKEN: &str = "21ae6e8330fc0d28825fda54625b0f8e";
const HQ1026_STATUS_ROUTE: &str = "keyboxes-status";
const HQ1026_LIST_ROUTE: &str = "keyboxes";

/// Channel ids are offset per catalogue so they can never collide with each
/// other or with the small numeric ids a catalogue assigns to its entries.
const KOWX_ID_BASE: i64 = 1 << 28;
const EVOKER_ID_BASE: i64 = 1 << 30;
const EVOKER_ID_SPACE: u32 = 1 << 28;
const HQ1026_ID_BASE: i64 = 1 << 31;

const MAX_INDEX_BYTES: usize = 2 * 1024 * 1024;
const MAX_FEED_CHANNELS: usize = 1024;
const INDEX_TIMEOUT: Duration = Duration::from_secs(30);
const FILE_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const AUTO_UPDATE_WINDOW_SECS: i64 = 30 * 24 * 60 * 60;
const AUTO_UPDATE_STATE_PATH: &str = "/data/misc/keystore/omk/data/auto_keybox.json";
const MAX_AUTO_UPDATE_STATE_BYTES: usize = 1024;

#[derive(Debug, Serialize)]
struct FeedView {
    host: String,
    updated: String,
    stale: bool,
    channels: Vec<FeedChannelView>,
}

#[derive(Debug, Serialize)]
struct FeedChannelView {
    id: i64,
    name: String,
    brand: String,
    serial: String,
    /// Wall-clock text in the same `YYYY-MM-DD HH:MM` (UTC) form the WebUI
    /// date filter and expiry text consume.
    expires: String,
    /// Calendar date part, so the WebUI can filter on a plain date input.
    expires_date: String,
    /// Milliseconds since the Unix epoch, or `null` when the text is unusable.
    expires_at: Option<i64>,
    status: String,
    incomplete: bool,
    /// Whether the catalogue publishes a direct link this module can follow.
    downloadable: bool,
    /// Catalogue host the entry came from.
    source: String,
    /// Whether the chain is backed by an RKP key instead of a hardware root.
    rkp: bool,
    /// Lower-case SHA-256 the downloadable file must match; empty for list-only entries.
    sha256: String,
    /// Declared key security level: `tee`, `strongbox`, or empty when unknown.
    security_level: String,
    /// Green/red grading counts from the catalogue, or `null` when it publishes none.
    green: Option<i64>,
    red: Option<i64>,
}

#[derive(Debug, Serialize)]
struct FeedInstallView {
    name: String,
    sha256: String,
    bytes: usize,
}

#[derive(Serialize)]
struct AutoUpdateView {
    updated: bool,
    reason: &'static str,
    channel_id: Option<i64>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoUpdateState {
    enabled: bool,
    generation: u64,
    #[serde(default, rename = "last_attempt_at")]
    _last_attempt_at: u64,
}

/// One evoker.qzz.io index entry. Unknown fields are ignored on purpose: the
/// public index adds grading metadata over time.
#[derive(Debug, Deserialize)]
struct EvokerEntry {
    #[serde(default)]
    sha256_xml: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    manufacturer: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    crl_revoked: Option<bool>,
    #[serde(default)]
    chain_ok: Option<bool>,
    #[serde(default)]
    key_match: Option<bool>,
    #[serde(default)]
    root: Option<EvokerRoot>,
    #[serde(default)]
    serials: Option<Vec<String>>,
    #[serde(default)]
    green: Option<i64>,
    #[serde(default)]
    red: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct EvokerRoot {
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KowxIndex {
    #[serde(default)]
    keyboxes: Vec<KowxEntry>,
}

#[derive(Debug, Deserialize)]
struct KowxEntry {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    nearest_expiry: Option<String>,
    #[serde(default)]
    display: Option<bool>,
    #[serde(default)]
    is_rkp: Option<bool>,
}

/// hq1026.top status response used by the TenS26 helper.
#[derive(Debug, Deserialize)]
struct Hq1026Status {
    status: i64,
    #[serde(default)]
    updated: String,
    #[serde(default)]
    channels: Vec<Hq1026Channel>,
}

#[derive(Debug, Deserialize)]
struct Hq1026Channel {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    brand: String,
    #[serde(default)]
    serial: String,
    #[serde(default)]
    expires: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    keys: Vec<Hq1026Key>,
    #[serde(default)]
    rkp_issuance: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct Hq1026Key {
    #[serde(default)]
    security_level: String,
    #[serde(default)]
    chain_valid: Option<bool>,
}

/// One `{id}|{name}|{url}|{sha256}|{flag}` row of the hq1026 list response.
#[derive(Debug)]
struct Hq1026Row {
    id: i64,
    name: String,
    url: String,
    sha256: String,
}

/// One catalogue entry with the fields the downloader and automatic update
/// selector need; the WebUI only ever sees `view`.
#[derive(Debug)]
struct Channel {
    view: FeedChannelView,
    download_url: Option<Uri>,
    sha256: Option<String>,
    /// Certificate serials carried by the entry, used to cross-reference
    /// security levels published by another catalogue.
    serials: Vec<String>,
}

fn auto_update_enabled(generation: u64) -> bool {
    let Ok(metadata) = fs::symlink_metadata(AUTO_UPDATE_STATE_PATH) else {
        return false;
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_AUTO_UPDATE_STATE_BYTES as u64 {
        return false;
    }
    let Ok(contents) = fs::read(AUTO_UPDATE_STATE_PATH) else {
        return false;
    };
    if contents.len() > MAX_AUTO_UPDATE_STATE_BYTES {
        return false;
    }
    let Ok(state) = serde_json::from_slice::<AutoUpdateState>(&contents) else {
        return false;
    };
    state.enabled && state.generation == generation
}

fn policy(
    resource: &'static str,
    max_bytes: usize,
    max_size_label: &'static str,
    timeout: Duration,
) -> DownloadPolicy {
    DownloadPolicy {
        resource,
        redirect_allowlist: "the Keybox catalogue hosts",
        max_bytes,
        max_size_label,
        max_redirects: 0,
        timeout,
        connect_timeout: CONNECT_TIMEOUT,
    }
}

fn is_evoker_uri(uri: &Uri) -> bool {
    uri.scheme_str() == Some("https")
        && uri.host().is_some_and(|host| host.eq_ignore_ascii_case(EVOKER_HOST))
}

fn is_evoker_file_uri(uri: &Uri) -> bool {
    is_evoker_uri(uri) && uri.path().starts_with("/keys/")
}

fn is_kowx_uri(uri: &Uri) -> bool {
    uri.scheme_str() == Some("https")
        && uri.host().is_some_and(|host| host.eq_ignore_ascii_case(KOWX_HOST))
}

fn is_hq1026_uri(uri: &Uri) -> bool {
    if uri.scheme_str() != Some("https") {
        return false;
    }
    uri.host().is_some_and(|host| {
        host.eq_ignore_ascii_case(HQ1026_HOST) || host.eq_ignore_ascii_case(HQ1026_FALLBACK_HOST)
    })
}

fn is_hq1026_file_uri(uri: &Uri) -> bool {
    is_hq1026_uri(uri) && uri.path().starts_with("/cobalt/files/")
}

fn clean_text(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn normalize_sha256(value: &str) -> Option<String> {
    let normalized = value.trim().to_ascii_lowercase();
    (normalized.len() == 64 && normalized.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then_some(normalized)
}

fn evoker_channel_id(sha256: &str) -> Option<i64> {
    let prefix = u32::from_str_radix(sha256.get(..8)?, 16).ok()?;
    Some(EVOKER_ID_BASE + i64::from(prefix & (EVOKER_ID_SPACE - 1)))
}

/// Only `keys/<name>.xml` paths inside evoker's file directory are accepted.
fn evoker_relative_file(value: &str) -> Option<&str> {
    let file = value.trim();
    let rest = file.strip_prefix("keys/")?;
    if rest.is_empty() || rest.len() > 64 || !rest.ends_with(".xml") || rest.contains("..") {
        return None;
    }
    rest.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        .then_some(file)
}

/// Split `HH:MM:SS[.frac](Z|±HH:MM)` from its timezone offset.
fn split_timezone(value: &str) -> Option<(&str, i64)> {
    if let Some(clock) = value.strip_suffix('Z').or_else(|| value.strip_suffix('z')) {
        return Some((clock, 0));
    }
    let index = value.rfind(['+', '-'])?;
    let (clock, offset) = value.split_at(index);
    let sign = if offset.starts_with('-') { -1 } else { 1 };
    let offset = &offset[1..];
    let (hours, minutes) = offset.split_once(':').unwrap_or((offset, "0"));
    let hours: i64 = hours.parse().ok()?;
    let minutes: i64 = minutes.parse().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some((clock, sign * (hours * 3_600 + minutes * 60)))
}

fn parse_clock(value: &str) -> Option<(i64, i64, i64)> {
    let mut fields = value.split(':');
    let hour = fields.next()?.parse::<i64>().ok()?;
    let minute = fields.next()?.parse::<i64>().ok()?;
    let second = match fields.next() {
        Some(field) => field.split('.').next()?.parse::<i64>().ok()?,
        None => 0,
    };
    if fields.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    Some((hour, minute, second))
}

/// Parse an ISO-8601 or `YYYY-MM-DD HH:MM` timestamp into the
/// `(expires, expires_date, expires_at)` triple the WebUI consumes. A
/// fractional second or a `Z` suffix is accepted. Unusable text yields empty
/// strings and `None`.
fn parse_iso_expiry(raw: &str) -> (String, String, Option<i64>) {
    let trimmed = raw.trim();
    let (date_part, time_part) = trimmed
        .split_once('T')
        .or_else(|| trimmed.split_once(' '))
        .unwrap_or((trimmed, ""));
    let mut parts = date_part.split('-');
    let (Some(year), Some(month), Some(day)) = (parts.next(), parts.next(), parts.next()) else {
        return (String::new(), String::new(), None);
    };
    if parts.next().is_some() {
        return (String::new(), String::new(), None);
    }
    let (Ok(year), Ok(month), Ok(day)) =
        (year.parse::<i64>(), month.parse::<i64>(), day.parse::<i64>())
    else {
        return (String::new(), String::new(), None);
    };
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
    {
        return (String::new(), String::new(), None);
    }
    let date = format!("{year:04}-{month:02}-{day:02}");
    if time_part.is_empty() {
        return (date.clone(), date, None);
    }
    let Some((clock, offset_seconds)) = split_timezone(time_part) else {
        return (String::new(), String::new(), None);
    };
    let Some((hour, minute, second)) = parse_clock(clock) else {
        return (String::new(), String::new(), None);
    };
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second
        - offset_seconds;
    (format!("{date} {hour:02}:{minute:02}"), date, Some(seconds * 1_000))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = (month + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn build_evoker_channel(index: usize, entry: EvokerEntry) -> Option<Channel> {
    let sha256 = normalize_sha256(entry.sha256_xml.as_deref().unwrap_or(""))?;
    let id = evoker_channel_id(&sha256)?;
    let file = entry.file.as_deref().and_then(evoker_relative_file)?;
    let url: Uri = format!("https://{EVOKER_HOST}/{file}").parse().ok()?;
    let name = entry
        .filename
        .as_deref()
        .map(|value| clean_text(value, 64))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("keybox-{index}"));
    let brand = clean_text(entry.manufacturer.as_deref().unwrap_or(""), 64);
    let raw_status = entry.status.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let revoked = entry.crl_revoked.unwrap_or(false) || raw_status == "revoked";
    let status = if revoked {
        "revoked"
    } else if raw_status == "expired" {
        "expired"
    } else if raw_status == "strong" {
        "strong"
    } else if raw_status == "valid" {
        "valid"
    } else {
        "unknown"
    };
    let incomplete = entry.chain_ok == Some(false) || entry.key_match == Some(false);
    let rkp = entry
        .root
        .as_ref()
        .and_then(|root| root.kind.as_deref())
        .is_some_and(|kind| kind.eq_ignore_ascii_case("rkp"));
    let (expires, expires_date, expires_at) =
        parse_iso_expiry(entry.expires_at.as_deref().unwrap_or(""));
    let serials = entry.serials.unwrap_or_default();
    Some(Channel {
        view: FeedChannelView {
            id,
            name,
            brand,
            serial: String::new(),
            expires,
            expires_date,
            expires_at,
            status: status.to_string(),
            incomplete,
            downloadable: true,
            source: EVOKER_HOST.to_string(),
            rkp,
            sha256: sha256.clone(),
            security_level: String::new(),
            green: entry.green,
            red: entry.red,
        },
        download_url: Some(url),
        sha256: Some(sha256),
        serials,
    })
}

fn build_kowx_channel(entry: KowxEntry) -> Option<Channel> {
    if entry.id <= 0 || entry.display == Some(false) {
        return None;
    }
    let raw_status = entry.status.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let status = match raw_status.as_str() {
        "valid" => "valid",
        "expired" => "expired",
        "revoked" => "revoked",
        _ => "unknown",
    };
    let (expires, expires_date, expires_at) =
        parse_iso_expiry(entry.nearest_expiry.as_deref().unwrap_or(""));
    Some(Channel {
        view: FeedChannelView {
            id: KOWX_ID_BASE + entry.id,
            name: format!("TAKR {}", entry.id),
            brand: String::new(),
            serial: String::new(),
            expires,
            expires_date,
            expires_at,
            status: status.to_string(),
            incomplete: false,
            downloadable: false,
            source: KOWX_HOST.to_string(),
            rkp: entry.is_rkp.unwrap_or(false),
            sha256: String::new(),
            security_level: String::new(),
            green: None,
            red: None,
        },
        download_url: None,
        sha256: None,
        serials: Vec::new(),
    })
}

fn load_evoker() -> Result<(Vec<Channel>, String)> {
    let uri: Uri = EVOKER_INDEX_URL.parse().context("evoker Keybox index URL is invalid")?;
    let body = webui_http::download_https_utf8(
        uri,
        &policy("Keybox catalogue", MAX_INDEX_BYTES, "2 MiB", INDEX_TIMEOUT),
        is_evoker_uri,
    )?;
    let entries: Vec<EvokerEntry> =
        serde_json::from_str(&body).context("evoker Keybox index is not valid JSON")?;
    if entries.len() > MAX_FEED_CHANNELS {
        bail!("Keybox catalogue lists too many channels");
    }
    let mut seen = BTreeSet::new();
    let mut channels = Vec::with_capacity(entries.len());
    let mut updated = String::new();
    for (index, entry) in entries.into_iter().enumerate() {
        if let Some(stamp) = entry.updated_at.as_deref() {
            let stamp = clean_text(stamp, 64);
            if stamp > updated {
                updated = stamp;
            }
        }
        if let Some(channel) = build_evoker_channel(index, entry) {
            if seen.insert(channel.view.id) {
                channels.push(channel);
            }
        }
    }
    Ok((channels, updated))
}

fn load_kowx() -> Result<Vec<Channel>> {
    let uri: Uri =
        KOWX_INDEX_URL.parse().context("keybox.kowx712.cc Keybox index URL is invalid")?;
    let body = webui_http::download_https_utf8(
        uri,
        &policy("Keybox catalogue", MAX_INDEX_BYTES, "2 MiB", INDEX_TIMEOUT),
        is_kowx_uri,
    )?;
    let index: KowxIndex =
        serde_json::from_str(&body).context("keybox.kowx712.cc Keybox index is not valid JSON")?;
    if index.keyboxes.len() > MAX_FEED_CHANNELS {
        bail!("Keybox catalogue lists too many channels");
    }
    let mut seen = BTreeSet::new();
    let mut channels = Vec::with_capacity(index.keyboxes.len());
    for entry in index.keyboxes {
        if let Some(channel) = build_kowx_channel(entry) {
            if seen.insert(channel.view.id) {
                channels.push(channel);
            }
        }
    }
    Ok(channels)
}

/// A channel is `tee` or `strongbox` only when every key agrees; unknown or
/// mixed levels stay empty so the filter never guesses.
fn hq1026_security_level(keys: &[Hq1026Key]) -> String {
    let mut level = String::new();
    for key in keys {
        let normalized = key.security_level.trim().to_ascii_lowercase();
        if normalized != "tee" && normalized != "strongbox" {
            return String::new();
        }
        if level.is_empty() {
            level = normalized;
        } else if level != normalized {
            return String::new();
        }
    }
    level
}

fn build_hq1026_channel(channel: Hq1026Channel) -> Option<Channel> {
    let id = HQ1026_ID_BASE.checked_add(channel.id)?;
    if channel.id <= 0 {
        return None;
    }
    let name = clean_text(&channel.name, 64);
    let name = if name.is_empty() {
        format!("keybox-{}", channel.id)
    } else {
        name
    };
    let brand = clean_text(&channel.brand, 64);
    let serial = clean_text(&channel.serial, 128);
    let raw_status = channel.status.trim().to_ascii_lowercase();
    let status = match raw_status.as_str() {
        "ok" | "valid" | "strong" => "valid",
        "revoked" => "revoked",
        "expired" => "expired",
        _ => "unknown",
    };
    let incomplete = raw_status == "incomplete"
        || channel.keys.iter().any(|key| key.chain_valid == Some(false));
    let (expires, expires_date, expires_at) = parse_iso_expiry(&channel.expires);
    let security_level = hq1026_security_level(&channel.keys);
    let rkp = channel.rkp_issuance.is_some();
    let serials = if serial.is_empty() {
        Vec::new()
    } else {
        vec![serial.clone()]
    };
    Some(Channel {
        view: FeedChannelView {
            id,
            name,
            brand,
            serial,
            expires,
            expires_date,
            expires_at,
            status: status.to_string(),
            incomplete,
            downloadable: true,
            source: HQ1026_HOST.to_string(),
            rkp,
            sha256: String::new(),
            security_level,
            green: None,
            red: None,
        },
        download_url: None,
        sha256: None,
        serials,
    })
}

fn fetch_hq1026(
    route: &str,
    resource: &'static str,
    max_bytes: usize,
    max_size_label: &'static str,
    timeout: Duration,
) -> Result<String> {
    let mut last_error = None;
    for host in [HQ1026_HOST, HQ1026_FALLBACK_HOST] {
        let requested: Uri = match format!("https://{host}{HQ1026_PREFIX}/{route}").parse() {
            Ok(uri) => uri,
            Err(error) => {
                last_error = Some(anyhow::anyhow!("invalid hq1026 URL: {error}"));
                continue;
            }
        };
        match webui_http::download_https_utf8_with_headers(
            requested,
            &policy(resource, max_bytes, max_size_label, timeout),
            is_hq1026_uri,
            &[(HQ1026_TOKEN_HEADER, HQ1026_TOKEN)],
        ) {
            Ok(body) => return Ok(body),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no hq1026 host is configured")))
}

fn load_hq1026() -> Result<(Vec<Channel>, String)> {
    let body = fetch_hq1026(
        HQ1026_STATUS_ROUTE,
        "Keybox catalogue",
        MAX_INDEX_BYTES,
        "2 MiB",
        INDEX_TIMEOUT,
    )?;
    let status: Hq1026Status =
        serde_json::from_str(&body).context("hq1026 Keybox status is not valid JSON")?;
    if status.status != 0 {
        bail!("hq1026 Keybox status returned {}", status.status);
    }
    if status.channels.len() > MAX_FEED_CHANNELS {
        bail!("Keybox catalogue lists too many channels");
    }
    let mut seen = BTreeSet::new();
    let mut channels = Vec::with_capacity(status.channels.len());
    for channel in status.channels {
        if let Some(channel) = build_hq1026_channel(channel) {
            if seen.insert(channel.view.id) {
                channels.push(channel);
            }
        }
    }
    Ok((channels, clean_text(&status.updated, 64)))
}

/// Split the hq1026 list response into its `key=value` header and rows.
fn parse_hq1026_list(body: &str) -> Result<Vec<Hq1026Row>> {
    let mut status = None;
    let mut rows = Vec::new();
    let mut ids = BTreeSet::new();
    let mut in_body = false;
    for line in body.lines() {
        if !in_body {
            if line.trim().is_empty() {
                in_body = true;
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == "status" {
                    status = value.trim().parse::<i64>().ok();
                }
            }
            continue;
        }
        let fields: Vec<&str> = line.split('|').collect();
        if fields.len() < 4 {
            continue;
        }
        let Ok(id) = fields[0].trim().parse::<i64>() else {
            continue;
        };
        if id <= 0 || !ids.insert(id) {
            bail!("Keybox catalogue contains an invalid or duplicate channel id");
        }
        let url = fields[2].trim();
        let Some(sha256) = normalize_sha256(fields[3]) else {
            continue;
        };
        if url.is_empty() {
            continue;
        }
        if rows.len() >= MAX_FEED_CHANNELS {
            bail!("Keybox catalogue lists too many entries");
        }
        rows.push(Hq1026Row {
            id,
            name: fields[1].trim().to_string(),
            url: url.to_string(),
            sha256,
        });
    }
    match status {
        Some(0) => {}
        Some(code) => bail!("Keybox catalogue returned {code}"),
        None => bail!("Keybox catalogue has no status line"),
    }
    Ok(rows)
}

fn fetch_hq1026_list(id: i64) -> Result<Vec<Hq1026Row>> {
    let route = format!("{HQ1026_LIST_ROUTE}?id={id}");
    let body = fetch_hq1026(&route, "Keybox catalogue", MAX_INDEX_BYTES, "2 MiB", INDEX_TIMEOUT)?;
    parse_hq1026_list(&body)
}

fn download_hq1026_file(url: Uri, resource: &'static str) -> Result<String> {
    webui_http::download_https_utf8_with_headers(
        url,
        &policy(resource, keybox::MAX_KEYBOX_XML_BYTES, "64 KiB", FILE_TIMEOUT),
        is_hq1026_file_uri,
        &[(HQ1026_TOKEN_HEADER, HQ1026_TOKEN)],
    )
}

fn install_hq1026(channel_id: i64) -> Result<String> {
    if channel_id <= 0 {
        bail!("Keybox channel id must be positive");
    }
    let row = fetch_hq1026_list(channel_id)?
        .into_iter()
        .find(|row| row.id == channel_id)
        .with_context(|| format!("Keybox catalogue has no channel {channel_id}"))?;
    let url: Uri = row.url.parse().context("Keybox download URL is invalid")?;
    let contents = download_hq1026_file(url, "Keybox file")?;
    let digest = sha256_hex(contents.as_bytes());
    if digest != row.sha256 {
        bail!("Keybox file digest does not match the published sha256");
    }
    keybox::install_keybox_xml(contents.as_bytes())
        .context("failed to install the fetched Keybox")?;
    serde_json::to_string(&FeedInstallView {
        name: clean_text(&row.name, 64),
        sha256: digest,
        bytes: contents.len(),
    })
    .context("failed to serialize the Keybox install result")
}

fn download_file(url: Uri, resource: &'static str) -> Result<String> {
    webui_http::download_https_utf8(
        url,
        &policy(resource, keybox::MAX_KEYBOX_XML_BYTES, "64 KiB", FILE_TIMEOUT),
        is_evoker_file_uri,
    )
}

fn auto_update_view(
    updated: bool,
    reason: &'static str,
    channel_id: Option<i64>,
    name: Option<String>,
) -> Result<String> {
    serde_json::to_string(&AutoUpdateView { updated, reason, channel_id, name })
        .context("failed to serialize the automatic Keybox update result")
}

fn select_auto_update_channel(channels: &[Channel], minimum_expiry: i64) -> Option<&Channel> {
    channels
        .iter()
        .filter(|channel| channel.view.downloadable && !channel.view.incomplete)
        .filter(|channel| matches!(channel.view.status.as_str(), "strong" | "valid"))
        .filter_map(|channel| {
            let expiry = channel.view.expires_at? / 1_000;
            (expiry >= minimum_expiry).then_some((expiry, channel))
        })
        .max_by_key(|(expiry, _)| *expiry)
        .map(|(_, channel)| channel)
}

fn sha256_hex(contents: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, contents).as_ref())
}

/// WebUI: list the channels the online catalogues advertise.
pub fn feed_json() -> Result<String> {
    let mut channels = Vec::new();
    let mut host = None;
    let mut updated = String::new();
    let mut errors = Vec::new();
    match load_evoker() {
        Ok((list, stamp)) => {
            channels.extend(list);
            host = Some(EVOKER_HOST);
            updated = stamp;
        }
        Err(error) => errors.push(format!("evoker.qzz.io: {error:#}")),
    }
    match load_kowx() {
        Ok(list) => {
            channels.extend(list);
            if host.is_none() {
                host = Some(KOWX_HOST);
            }
        }
        Err(error) => errors.push(format!("keybox.kowx712.cc: {error:#}")),
    }
    match load_hq1026() {
        Ok((list, stamp)) => {
            channels.extend(list);
            if host.is_none() {
                host = Some(HQ1026_HOST);
            }
            if updated.is_empty() {
                updated = stamp;
            }
        }
        Err(error) => errors.push(format!("hq1026.top: {error:#}")),
    }
    let Some(host) = host else {
        bail!("Keybox catalogues are unreachable ({})", errors.join("; "));
    };
    if channels.len() > MAX_FEED_CHANNELS {
        bail!("Keybox catalogues list too many channels");
    }
    // Every source has its own id range, but guard against a duplicate anyway:
    // the WebUI keys its list on the id.
    let mut seen = BTreeSet::new();
    channels.retain(|channel| seen.insert(channel.view.id));
    // hq1026 publishes a per-key security level; entries from the other
    // catalogues inherit it when they carry the same certificate serial.
    let levels: BTreeMap<String, String> = {
        let mut map = BTreeMap::new();
        for channel in &channels {
            if !channel.view.security_level.is_empty() && !channel.view.serial.is_empty() {
                map.insert(
                    channel.view.serial.to_ascii_lowercase(),
                    channel.view.security_level.clone(),
                );
            }
        }
        map
    };
    for channel in &mut channels {
        if channel.view.security_level.is_empty() {
            let matched = channel
                .serials
                .iter()
                .find_map(|serial| levels.get(&serial.to_ascii_lowercase()))
                .cloned();
            if let Some(level) = matched {
                channel.view.security_level = level;
            }
        }
    }
    let view = FeedView {
        host: host.to_string(),
        updated,
        stale: false,
        channels: channels.into_iter().map(|channel| channel.view).collect(),
    };
    serde_json::to_string(&view).context("failed to serialize the Keybox catalogue")
}

/// WebUI: download one catalogue Keybox, verify its digest, install it.
pub fn install_json(id: i64) -> Result<String> {
    if id <= 0 {
        bail!("Keybox channel id must be positive");
    }
    if id >= HQ1026_ID_BASE {
        return install_hq1026(id - HQ1026_ID_BASE);
    }
    if id < EVOKER_ID_BASE {
        bail!(
            "Keybox channel {id} is listed by keybox.kowx712.cc without a direct download link; open https://keybox.kowx712.cc/ in a browser"
        );
    }
    let (channels, _) =
        load_evoker().context("failed to read the evoker.qzz.io Keybox catalogue")?;
    let channel = channels
        .into_iter()
        .find(|channel| channel.view.id == id)
        .with_context(|| format!("Keybox catalogue has no channel {id}"))?;
    let (url, sha256) = match (channel.download_url, channel.sha256) {
        (Some(url), Some(sha256)) => (url, sha256),
        _ => bail!("Keybox channel {id} has no verified download link"),
    };
    let contents = download_file(url, "Keybox file")?;
    let digest = sha256_hex(contents.as_bytes());
    if digest != sha256 {
        bail!("Keybox file digest does not match the published sha256");
    }
    keybox::install_keybox_xml(contents.as_bytes())
        .context("failed to install the fetched Keybox")?;
    serde_json::to_string(&FeedInstallView {
        name: channel.view.name,
        sha256: digest,
        bytes: contents.len(),
    })
    .context("failed to serialize the Keybox install result")
}

/// Refresh an invalid Keybox or one whose earliest certificate expires within
/// 30 days. Incomplete, revoked, expired, and short-lived channels are never
/// installed; only evoker.qzz.io entries have verified download links.
pub fn auto_update_json(generation: u64) -> Result<String> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("automatic Keybox update requires root");
    }
    if !auto_update_enabled(generation) {
        return auto_update_view(false, "disabled", None, None);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs() as i64;
    let minimum_expiry = now.saturating_add(AUTO_UPDATE_WINDOW_SECS);
    let current_contents = match fs::read(keybox::KEYBOX_PATH) {
        Ok(contents) => Some(contents),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("failed to read the active Keybox"),
    };
    let current_expiry = current_contents
        .as_deref()
        .and_then(|contents| keybox::minimum_keybox_certificate_expiry(contents).ok().flatten());
    if current_expiry.is_some_and(|expiry| expiry > minimum_expiry) {
        return auto_update_view(false, "not_due", None, None);
    }

    let (channels, _) =
        load_evoker().context("failed to read the evoker.qzz.io Keybox catalogue")?;
    let channel = select_auto_update_channel(&channels, minimum_expiry)
        .context("Keybox catalogue has no complete channel with a sufficiently long validity")?;
    let (url, sha256) = match (channel.download_url.clone(), channel.sha256.clone()) {
        (Some(url), Some(sha256)) => (url, sha256),
        _ => bail!("automatically selected Keybox has no verified download link"),
    };
    let contents = download_file(url, "Keybox file")?;
    if sha256_hex(contents.as_bytes()) != sha256 {
        bail!("Keybox file digest does not match the published sha256");
    }
    let actual_expiry = keybox::minimum_keybox_certificate_expiry(contents.as_bytes())?
        .context("automatically selected Keybox has no certificates")?;
    if actual_expiry < minimum_expiry {
        bail!("automatically selected Keybox certificate expiry does not match the catalogue");
    }
    keybox::validate_auto_update_keybox(contents.as_bytes(), minimum_expiry)?;

    if current_contents.as_deref().is_some_and(|current| sha256_hex(current) == sha256) {
        return auto_update_view(
            false,
            "unchanged",
            Some(channel.view.id),
            Some(channel.view.name.clone()),
        );
    }

    if !auto_update_enabled(generation) {
        return auto_update_view(false, "disabled", None, None);
    }

    if !keybox::install_keybox_xml_if_unchanged(
        contents.as_bytes(),
        current_contents.as_deref(),
        || auto_update_enabled(generation),
    )? {
        return auto_update_view(false, "active_keybox_changed", None, None);
    }
    auto_update_view(true, "updated", Some(channel.view.id), Some(channel.view.name.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evoker_entry(json: &str) -> EvokerEntry {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn iso_expiry_parses_offsets_fractions_and_zulu_suffix() {
        assert_eq!(
            parse_iso_expiry("2026-12-11T02:05:00+00:00"),
            ("2026-12-11 02:05".to_string(), "2026-12-11".to_string(), Some(1_796_954_700_000))
        );
        assert_eq!(
            parse_iso_expiry("2026-12-11T10:05:00+08:00"),
            ("2026-12-11 10:05".to_string(), "2026-12-11".to_string(), Some(1_796_954_700_000))
        );
        assert_eq!(
            parse_iso_expiry("2026-12-31T03:50:03.140321+00:00"),
            ("2026-12-31 03:50".to_string(), "2026-12-31".to_string(), Some(1_798_689_003_000))
        );
        let (expires, date, at) = parse_iso_expiry("2027-01-13T15:15:39Z");
        assert_eq!(expires, "2027-01-13 15:15");
        assert_eq!(date, "2027-01-13");
        assert_eq!(at, Some(1_799_853_339_000));
        assert_eq!(
            parse_iso_expiry("2026-12-11"),
            ("2026-12-11".to_string(), "2026-12-11".to_string(), None)
        );
        assert_eq!(parse_iso_expiry("not a date"), (String::new(), String::new(), None));
        assert_eq!(parse_iso_expiry("2026-02-30T12:00:00Z"), (String::new(), String::new(), None));
        assert_eq!(parse_iso_expiry("2024-02-29T12:00:00Z").1, "2024-02-29");
        assert_eq!(
            parse_iso_expiry("2027-01-02 06:07"),
            ("2027-01-02 06:07".to_string(), "2027-01-02".to_string(), Some(1_798_870_020_000))
        );
    }

    #[test]
    fn evoker_ids_are_stable_and_keep_the_shared_range() {
        let digest = "0fbf4628d3f2b58fd3de0067c509527be049f91180d1b6b5c99974549eab4aca";
        let first = evoker_channel_id(digest).unwrap();
        assert!(first >= EVOKER_ID_BASE);
        assert!(first < EVOKER_ID_BASE + i64::from(EVOKER_ID_SPACE));
        assert_eq!(first, evoker_channel_id(digest).unwrap());
        assert!(evoker_channel_id("zz").is_none());
    }

    #[test]
    fn evoker_files_must_stay_inside_the_keys_directory() {
        assert_eq!(
            evoker_relative_file("keys/0fbf4628d3f2b58f.xml"),
            Some("keys/0fbf4628d3f2b58f.xml")
        );
        for bad in [
            "../keys/a.xml",
            "keys/../a.xml",
            "keys/a b.xml",
            "other/a.xml",
            "keys/a.txt",
            "/keys/a.xml",
            "keys/",
        ] {
            assert!(evoker_relative_file(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn evoker_entries_map_to_downloadable_channels() {
        let entry = evoker_entry(
            r#"{
            "sha256_xml": "0fbf4628d3f2b58fd3de0067c509527be049f91180d1b6b5c99974549eab4aca",
            "file": "keys/0fbf4628d3f2b58f.xml",
            "filename": "evokerrkey613.xml",
            "expires_at": "2027-01-12T10:57:58+00:00",
            "manufacturer": "Xiaomi",
            "status": "strong",
            "crl_revoked": false,
            "chain_ok": true,
            "key_match": true,
            "root": {
                "kind": "rkp"
            },
            "serials": ["aa", "bb"],
            "green": 3,
            "red": 1
        }"#,
        );
        let channel = build_evoker_channel(0, entry).unwrap();
        assert_eq!(channel.view.name, "evokerrkey613.xml");
        assert_eq!(channel.view.brand, "Xiaomi");
        assert_eq!(channel.view.status, "strong");
        assert!(channel.view.downloadable);
        assert!(!channel.view.incomplete);
        assert!(channel.view.rkp);
        assert_eq!(channel.view.source, "evoker.qzz.io");
        assert_eq!(channel.view.green, Some(3));
        assert_eq!(channel.view.red, Some(1));
        assert!(channel.view.security_level.is_empty());
        assert_eq!(channel.serials, vec!["aa".to_string(), "bb".to_string()]);
        assert_eq!(channel.view.expires, "2027-01-12 10:57");
        assert_eq!(channel.view.expires_date, "2027-01-12");
        assert_eq!(
            channel.download_url.unwrap().to_string(),
            "https://evoker.qzz.io/keys/0fbf4628d3f2b58f.xml"
        );
        assert_eq!(
            channel.sha256.as_deref(),
            Some("0fbf4628d3f2b58fd3de0067c509527be049f91180d1b6b5c99974549eab4aca")
        );
    }

    #[test]
    fn evoker_entries_reject_bad_digest_file_or_chain() {
        let digest = "0fbf4628d3f2b58fd3de0067c509527be049f91180d1b6b5c99974549eab4aca";
        assert!(build_evoker_channel(0, evoker_entry(r#"{"file":"keys/a.xml"}"#)).is_none());
        let bad_file = format!(r#"{{"sha256_xml":"{digest}","file":"../evil/a.xml"}}"#);
        assert!(build_evoker_channel(0, evoker_entry(&bad_file)).is_none());

        let revoked = format!(
            r#"{{"sha256_xml":"{digest}","file":"keys/a.xml","status":"strong","crl_revoked":true}}"#
        );
        let channel = build_evoker_channel(0, evoker_entry(&revoked)).unwrap();
        assert_eq!(channel.view.status, "revoked");

        let broken = format!(
            r#"{{"sha256_xml":"{digest}","file":"keys/a.xml","status":"strong","chain_ok":false}}"#
        );
        let channel = build_evoker_channel(0, evoker_entry(&broken)).unwrap();
        assert!(channel.view.incomplete);

        let expired = format!(
            r#"{{"sha256_xml":"{digest}","file":"keys/a.xml","status":"expired","key_match":null}}"#
        );
        let channel = build_evoker_channel(0, evoker_entry(&expired)).unwrap();
        assert_eq!(channel.view.status, "expired");
        assert!(!channel.view.incomplete);
    }

    #[test]
    fn kowx_entries_are_listed_without_a_download_link() {
        let entry: KowxEntry = serde_json::from_str(
            r#"{"id":143,"status":"valid","nearest_expiry":"2027-01-13T15:15:39Z","display":true,"is_rkp":true}"#,
        )
        .unwrap();
        let channel = build_kowx_channel(entry).unwrap();
        assert_eq!(channel.view.id, KOWX_ID_BASE + 143);
        assert_eq!(channel.view.name, "TAKR 143");
        assert_eq!(channel.view.status, "valid");
        assert!(!channel.view.downloadable);
        assert!(channel.view.rkp);
        assert_eq!(channel.view.source, "keybox.kowx712.cc");
        assert!(channel.view.sha256.is_empty());
        assert!(channel.view.security_level.is_empty());
        assert!(channel.view.green.is_none());
        assert!(channel.download_url.is_none());
        assert!(channel.sha256.is_none());
        assert_eq!(channel.view.expires, "2027-01-13 15:15");
        assert!(build_kowx_channel(serde_json::from_str(r#"{"id":0}"#).unwrap()).is_none());
        assert!(build_kowx_channel(serde_json::from_str(r#"{"id":7,"display":false}"#).unwrap())
            .is_none());
    }

    #[test]
    fn automatic_selection_skips_incomplete_revoked_and_short_lived_channels() {
        let build = |index: usize, digest: &str, extra: &str| {
            let json = format!(
                r#"{{"sha256_xml":"{digest}","file":"keys/a.xml","filename":"k{index}","status":"strong"{extra}}}"#
            );
            build_evoker_channel(index, evoker_entry(&json)).unwrap()
        };
        let channels = vec![
            build(
                1,
                "1111111111111111111111111111111111111111111111111111111111111111",
                r#","expires_at":"2026-12-11T02:05:00+00:00""#,
            ),
            build(
                2,
                "2222222222222222222222222222222222222222222222222222222222222222",
                r#","expires_at":"2027-01-12T10:57:58+00:00""#,
            ),
            build(
                3,
                "3333333333333333333333333333333333333333333333333333333333333333",
                r#","expires_at":"2027-02-01T00:00:00+00:00","crl_revoked":true"#,
            ),
            build(
                4,
                "4444444444444444444444444444444444444444444444444444444444444444",
                r#","expires_at":"2027-03-01T00:00:00+00:00","chain_ok":false"#,
            ),
        ];
        let (_, date, at) = parse_iso_expiry("2026-12-01T00:00:00+00:00");
        assert_eq!(date, "2026-12-01");
        let selected = select_auto_update_channel(&channels, at.unwrap() / 1_000).unwrap();
        assert_eq!(selected.view.name, "k2");
    }

    #[test]
    fn hq1026_channels_expose_levels_and_downloadability() {
        let channel: Hq1026Channel = serde_json::from_str(
            r#"{"id":7,"name":"kb7","brand":"Xiaomi","serial":"fa8a808fbcfe16fcd6145aa8e86c3867","expires":"2027-01-02 06:07","status":"ok","keys":[{"security_level":"tee","chain_valid":true}],"rkp_issuance":{"schema":"rkp.issuance.v1"}}"#,
        )
        .unwrap();
        let built = build_hq1026_channel(channel).unwrap();
        assert_eq!(built.view.id, HQ1026_ID_BASE + 7);
        assert_eq!(built.view.name, "kb7");
        assert_eq!(built.view.brand, "Xiaomi");
        assert_eq!(built.view.serial, "fa8a808fbcfe16fcd6145aa8e86c3867");
        assert_eq!(built.view.status, "valid");
        assert_eq!(built.view.security_level, "tee");
        assert!(built.view.downloadable);
        assert!(built.view.rkp);
        assert!(!built.view.incomplete);
        assert_eq!(built.view.source, "hq1026.top");
        assert_eq!(built.view.expires, "2027-01-02 06:07");
        assert_eq!(built.view.expires_at, Some(1_798_870_020_000));
        assert!(built.view.green.is_none());
        assert_eq!(built.serials, vec!["fa8a808fbcfe16fcd6145aa8e86c3867".to_string()]);
        let invalid: Hq1026Channel = serde_json::from_str(r#"{"id":0,"name":"x"}"#).unwrap();
        assert!(build_hq1026_channel(invalid).is_none());
    }

    #[test]
    fn hq1026_security_level_requires_a_unanimous_known_level() {
        let level = |first: &str, second: &str| {
            hq1026_security_level(&[
                Hq1026Key { security_level: first.to_string(), chain_valid: None },
                Hq1026Key { security_level: second.to_string(), chain_valid: None },
            ])
        };
        assert_eq!(level("tee", "tee"), "tee");
        assert_eq!(level("strongbox", "StrongBox"), "strongbox");
        assert_eq!(level("tee", "strongbox"), "");
        assert_eq!(level("tee", "unknown"), "");
        assert_eq!(level("", ""), "");
    }

    #[test]
    fn hq1026_list_parsing_reads_rows_and_rejects_bad_status() {
        let digest = "7a6d56f369c530303474afde156005d4afa95fb0c6bb88b957280b9eda6c6203";
        let body = format!(
            "status=0\ncount=1\ndigest=sha256\n\n7|kb7|https://hq1026.top/cobalt/files/kb_x/keybox.xml|{digest}|1\n"
        );
        let rows = parse_hq1026_list(&body).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, 7);
        assert_eq!(rows[0].name, "kb7");
        assert_eq!(rows[0].sha256, digest);
        assert!(parse_hq1026_list("status=5\n\n").is_err());
        assert!(parse_hq1026_list("count=1\n\n").is_err());
        let bad = "status=0\n\n7|kb7|https://hq1026.top/cobalt/files/a.xml|deadbeef|1\n";
        assert!(parse_hq1026_list(bad).unwrap().is_empty());
        let duplicate = format!(
            "status=0\n\n1|a|https://hq1026.top/cobalt/files/a.xml|{digest}\n1|b|https://hq1026.top/cobalt/files/b.xml|{digest}\n"
        );
        assert!(parse_hq1026_list(&duplicate).is_err());
    }

    #[test]
    fn uri_checks_restrict_downloads_to_the_configured_catalogues() {
        assert!(is_evoker_file_uri(
            &"https://evoker.qzz.io/keys/0fbf4628d3f2b58f.xml".parse().unwrap()
        ));
        assert!(!is_evoker_file_uri(&"http://evoker.qzz.io/keys/a.xml".parse().unwrap()));
        assert!(!is_evoker_file_uri(&"https://example.com/keys/a.xml".parse().unwrap()));
        assert!(!is_evoker_file_uri(&"https://evoker.qzz.io/other/a.xml".parse().unwrap()));
        assert!(is_evoker_uri(&"https://evoker.qzz.io/keys.json".parse().unwrap()));
        assert!(!is_evoker_uri(&"https://evoker.qzz.io.evil.example/keys.json".parse().unwrap()));
        assert!(is_kowx_uri(&"https://keybox.kowx712.cc/api/keyboxes".parse().unwrap()));
        assert!(!is_kowx_uri(&"https://example.com/api/keyboxes".parse().unwrap()));
        assert!(is_hq1026_uri(&"https://hq1026.top/cobalt/v1/keyboxes-status".parse().unwrap()));
        assert!(!is_hq1026_uri(&"http://hq1026.top/cobalt/v1/keyboxes-status".parse().unwrap()));
        assert!(!is_hq1026_uri(&"https://example.com/cobalt/v1/keyboxes-status".parse().unwrap()));
        assert!(is_hq1026_file_uri(
            &"https://hq1026.top/cobalt/files/kb_x/keybox.xml".parse().unwrap()
        ));
        assert!(!is_hq1026_file_uri(
            &"https://hq1026.top/cobalt/v1/keyboxes-status".parse().unwrap()
        ));
    }
}
