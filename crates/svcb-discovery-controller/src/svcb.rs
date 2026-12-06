//! RFC 9460 service bindings: the `SVCB` (type 64) and `HTTPS` (type 65)
//! records in general form.
//!
//! This module owns three things:
//!
//! * the zone-file presentation format (RFC 9460 §2.1 and Appendix A) that
//!   operators write in the `dns.k8s.io/https` and `dns.k8s.io/svcb`
//!   annotations, including character-string escapes and value lists;
//! * the validation rules the RFC places on a record and on an RRset — AliasMode
//!   versus ServiceMode (§2.4), `mandatory` (§8), `no-default-alpn` (§7.1.1) —
//!   plus `dohpath` (RFC 9461) and `ohttp` (RFC 9540);
//! * conversion to `hickory-proto`'s wire types for the DNS codec.
//!
//! The parser is written here rather than borrowed from `hickory-proto`'s zone
//! parser, because that one implements neither the Appendix A escapes (so
//! `alpn="f\\\\oo\\,bar,h2"` is misread) nor the rule that keys are unique, and
//! it accepts `key3=…` as a second spelling of `port`.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use hickory_proto::rr::Name;
use hickory_proto::rr::rdata::svcb::{
    Alpn, EchConfigList, IpHint, Mandatory, SVCB, SvcParamKey, SvcParamValue, Unknown,
};
use hickory_proto::rr::rdata::{A, AAAA};

use crate::alpn::MAX_ALPN_LEN;
use crate::error::ConfigError;
use crate::fqdn::Fqdn;

/// `mandatory` (RFC 9460 §8).
pub const KEY_MANDATORY: u16 = 0;
/// `alpn` (RFC 9460 §7.1).
pub const KEY_ALPN: u16 = 1;
/// `no-default-alpn` (RFC 9460 §7.1).
pub const KEY_NO_DEFAULT_ALPN: u16 = 2;
/// `port` (RFC 9460 §7.2).
pub const KEY_PORT: u16 = 3;
/// `ipv4hint` (RFC 9460 §7.3).
pub const KEY_IPV4HINT: u16 = 4;
/// `ech` (RFC 9460 §14.3.2, defined by the TLS ECH specification).
pub const KEY_ECH: u16 = 5;
/// `ipv6hint` (RFC 9460 §7.3).
pub const KEY_IPV6HINT: u16 = 6;
/// `dohpath` (RFC 9461 §5).
pub const KEY_DOHPATH: u16 = 7;
/// `ohttp` (RFC 9540 §4).
pub const KEY_OHTTP: u16 = 8;
/// The reserved "Invalid key" (RFC 9460 §14.3.2).
const KEY_INVALID: u16 = 65535;

/// Registered key names, in key order.
const NAMED_KEYS: [(&str, u16); 9] = [
    ("mandatory", KEY_MANDATORY),
    ("alpn", KEY_ALPN),
    ("no-default-alpn", KEY_NO_DEFAULT_ALPN),
    ("port", KEY_PORT),
    ("ipv4hint", KEY_IPV4HINT),
    ("ech", KEY_ECH),
    ("ipv6hint", KEY_IPV6HINT),
    ("dohpath", KEY_DOHPATH),
    ("ohttp", KEY_OHTTP),
];

/// Keys that are automatically mandatory for every scheme this controller
/// publishes and so SHOULD NOT be listed in `mandatory` (RFC 9460 §8).
const AUTOMATICALLY_MANDATORY: [u16; 2] = [KEY_NO_DEFAULT_ALPN, KEY_PORT];

/// Which of the two RFC 9460 record types a binding is published as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindingType {
    /// `HTTPS`, type 65: the `https` and `http` schemes (RFC 9460 §9).
    Https,
    /// `SVCB`, type 64: every other scheme, at an attrleaf owner name (§2.3).
    Svcb,
}

impl BindingType {
    /// Returns the record type mnemonic.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "HTTPS",
            Self::Svcb => "SVCB",
        }
    }
}

impl fmt::Display for BindingType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One SvcParam value, already validated for its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SvcParam {
    /// `mandatory`: keys a client must understand to use the record. Sorted.
    Mandatory(Vec<u16>),
    /// `alpn`: the supported protocol identifiers, in preference order.
    Alpn(Vec<String>),
    /// `no-default-alpn`: the scheme's default protocol is not supported.
    NoDefaultAlpn,
    /// `port`: the alternative endpoint's port.
    Port(u16),
    /// `ipv4hint`: addresses a client may use before resolving `A`.
    Ipv4Hint(Vec<Ipv4Addr>),
    /// `ech`: an `ECHConfigList`, in wire form.
    Ech(Vec<u8>),
    /// `ipv6hint`: addresses a client may use before resolving `AAAA`.
    Ipv6Hint(Vec<Ipv6Addr>),
    /// `dohpath`: a relative URI template for DNS over HTTPS (RFC 9461).
    DohPath(String),
    /// `ohttp`: the endpoint is an Oblivious HTTP gateway (RFC 9540).
    Ohttp,
    /// A key this controller has no specific knowledge of, as raw octets.
    Opaque(Vec<u8>),
}

impl SvcParam {
    /// Returns the value's wire form (RFC 9460 §2.2).
    fn to_wire(&self) -> SvcParamValue {
        match self {
            Self::Mandatory(keys) => SvcParamValue::Mandatory(Mandatory(
                keys.iter().copied().map(SvcParamKey::from).collect(),
            )),
            Self::Alpn(protocols) => SvcParamValue::Alpn(Alpn(protocols.clone())),
            Self::NoDefaultAlpn => SvcParamValue::NoDefaultAlpn,
            Self::Port(port) => SvcParamValue::Port(*port),
            Self::Ipv4Hint(hints) => {
                SvcParamValue::Ipv4Hint(IpHint(hints.iter().copied().map(A).collect()))
            }
            Self::Ech(config) => SvcParamValue::EchConfigList(EchConfigList(config.clone())),
            Self::Ipv6Hint(hints) => {
                SvcParamValue::Ipv6Hint(IpHint(hints.iter().copied().map(AAAA).collect()))
            }
            Self::DohPath(path) => SvcParamValue::Unknown(Unknown(path.as_bytes().to_vec())),
            Self::Ohttp => SvcParamValue::Unknown(Unknown(Vec::new())),
            Self::Opaque(octets) => SvcParamValue::Unknown(Unknown(octets.clone())),
        }
    }

    /// Writes the presentation-form value, or nothing for a flag key.
    fn fmt_value(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mandatory(keys) => {
                let names: Vec<String> = keys.iter().copied().map(key_name).collect();
                write!(f, "={}", names.join(","))
            }
            Self::Alpn(protocols) => {
                let items: Vec<Vec<u8>> = protocols
                    .iter()
                    .map(|protocol| escape_list_item(protocol.as_bytes()))
                    .collect();
                write!(f, "=\"{}\"", escape_char_string(&items.join(&b','))) // value list, then char-string
            }
            Self::NoDefaultAlpn | Self::Ohttp => Ok(()),
            Self::Port(port) => write!(f, "={port}"),
            Self::Ipv4Hint(hints) => write!(f, "={}", join(hints)),
            Self::Ech(config) => write!(f, "={}", data_encoding::BASE64.encode(config)),
            Self::Ipv6Hint(hints) => write!(f, "={}", join(hints)),
            Self::DohPath(path) => write!(f, "=\"{}\"", escape_char_string(path.as_bytes())),
            Self::Opaque(octets) => write!(f, "=\"{}\"", escape_char_string(octets)),
        }
    }
}

/// One `SVCB` or `HTTPS` record's RDATA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceBinding {
    /// `SvcPriority`: 0 is AliasMode, anything else ServiceMode (§2.4.1).
    pub priority: u16,
    /// `TargetName`, or `None` for `.` (§2.5).
    pub target: Option<Fqdn>,
    /// The SvcParams, keyed and therefore ordered by key number (§2.2).
    pub params: BTreeMap<u16, SvcParam>,
}

impl ServiceBinding {
    /// Builds a ServiceMode record targeting the owner name (`.`).
    #[must_use]
    pub fn service(priority: u16, params: BTreeMap<u16, SvcParam>) -> Self {
        Self {
            priority,
            target: None,
            params,
        }
    }

    /// Returns `true` for an AliasMode record (§2.4.2).
    #[must_use]
    pub fn is_alias(&self) -> bool {
        self.priority == 0
    }

    /// Returns the name a client connects to: `TargetName`, or `owner` for a
    /// ServiceMode record whose target is `.` (§2.5.2). An AliasMode record
    /// targeting `.` means "service unavailable" and has no effective target.
    #[must_use]
    pub fn effective_target<'a>(&'a self, owner: &'a Fqdn) -> Option<&'a Fqdn> {
        match (&self.target, self.is_alias()) {
            (Some(target), _) => Some(target),
            (None, false) => Some(owner),
            (None, true) => None,
        }
    }

    /// Converts to `hickory-proto`'s wire type.
    ///
    /// # Errors
    ///
    /// Returns an error if the target cannot be encoded as a DNS name. A
    /// validated [`Fqdn`] always can, so in practice this does not fail.
    pub fn to_wire(&self) -> Result<SVCB, hickory_proto::ProtoError> {
        let target = match &self.target {
            Some(name) => Name::from_ascii(name.as_str())?,
            None => Name::root(),
        };
        let params = self
            .params
            .iter()
            .map(|(key, value)| (SvcParamKey::from(*key), value.to_wire()))
            .collect();
        Ok(SVCB::new(self.priority, target, params))
    }
}

impl fmt::Display for ServiceBinding {
    /// Renders the presentation-format RDATA, which [`parse_rrsets`] accepts.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let target = self.target.as_ref().map_or(".", Fqdn::as_str);
        write!(f, "{} {target}", self.priority)?;
        for (key, value) in &self.params {
            write!(f, " {}", key_name(*key))?;
            value.fmt_value(f)?;
        }
        Ok(())
    }
}

/// Bindings grouped by owner name: one RRset per entry.
pub type RRsets = BTreeMap<Fqdn, Vec<ServiceBinding>>;

/// The most records one annotation may hold, across all its owner names.
///
/// Far above any real deployment (a few records per name), and low enough
/// that the quadratic duplicate check and the per-reconcile work stay trivial.
pub const MAX_RECORDS: usize = 64;

/// Parses an annotation holding one presentation-format record per line.
///
/// Each line is `[owner-prefix] SvcPriority TargetName SvcParams…`. Blank lines
/// and `;` comments are ignored. The owner prefix is the attrleaf part of the
/// owner name, prepended to `service`:
///
/// * `HTTPS` lines may start with `_<port>._https` (RFC 9460 §9.1) and
///   otherwise belong to `service` itself;
/// * `SVCB` lines must start with `_<scheme>` or `_<port>._<scheme>` (§2.3).
///
/// `TargetName` must be `.` or absolute (ending in `.`), since an annotation
/// has no `$ORIGIN` to resolve a relative name against.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidServiceBinding`] naming the line for a
/// malformed record, or [`ConfigError::InvalidServiceBindingSet`] naming the
/// owner when the records are individually valid but break an RRset rule.
pub fn parse_rrsets(
    text: &str,
    binding_type: BindingType,
    service: &Fqdn,
) -> Result<RRsets, ConfigError> {
    let mut rrsets = RRsets::new();
    let mut records = 0_usize;

    for (index, line) in text.lines().enumerate() {
        let error = |reason: String| ConfigError::InvalidServiceBinding {
            record_type: binding_type.as_str(),
            line: index + 1,
            reason,
        };

        let tokens = tokenize(line).map_err(error)?;
        if tokens.is_empty() {
            continue;
        }
        // Annotation text comes from anyone who can edit a Service, and every
        // Service is reconciled on the one watch loop: an unbounded record
        // count would let one namespace stall publishing for all of them.
        records += 1;
        if records > MAX_RECORDS {
            return Err(error(format!(
                "more than {MAX_RECORDS} records in one annotation"
            )));
        }
        let (owner, binding) = parse_line(&tokens, binding_type, service).map_err(error)?;
        rrsets.entry(owner).or_default().push(binding);
    }

    for (owner, rrset) in &rrsets {
        validate_rrset(owner, rrset).map_err(|reason| ConfigError::InvalidServiceBindingSet {
            record_type: binding_type.as_str(),
            owner: owner.to_string(),
            reason,
        })?;
    }

    Ok(rrsets)
}

/// Parses one tokenised, non-empty line into its owner and record.
fn parse_line(
    tokens: &[String],
    binding_type: BindingType,
    service: &Fqdn,
) -> Result<(Fqdn, ServiceBinding), String> {
    let (owner, rest) = match tokens.split_first() {
        Some((first, rest)) if first.starts_with('_') => {
            check_owner_prefix(first, binding_type)?;
            let owner = Fqdn::parse(&format!("{first}.{}", service.as_str()))
                .map_err(|error| error.to_string())?;
            (owner, rest)
        }
        _ if binding_type == BindingType::Svcb => {
            return Err(
                "an SVCB record needs an attrleaf owner prefix such as `_853._dns` (RFC 9460 §2.3)"
                    .to_owned(),
            );
        }
        _ => (service.clone(), tokens),
    };

    let [priority, target, params @ ..] = rest else {
        return Err("expected `SvcPriority TargetName [SvcParams…]`".to_owned());
    };

    let priority = parse_decimal(priority)
        .ok_or_else(|| format!("SvcPriority {priority:?} is not a number in 0..=65535"))?;

    let target = match target.as_str() {
        "." => None,
        name if name.ends_with('.') => {
            Some(Fqdn::parse(name).map_err(|error| format!("TargetName: {error}"))?)
        }
        name => {
            return Err(format!(
                "TargetName {name:?} must be `.` or an absolute name ending in `.`"
            ));
        }
    };

    let mut parsed = BTreeMap::new();
    for param in params {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        let key = parse_key(key)?;
        let value = parse_value(key, &decode_char_string(value)?)
            .map_err(|reason| format!("{}: {reason}", key_name(key)))?;
        if parsed.insert(key, value).is_some() {
            return Err(format!("{} appears more than once", key_name(key)));
        }
    }

    let binding = ServiceBinding {
        priority,
        target,
        params: parsed,
    };
    validate_record(&binding)?;
    Ok((owner, binding))
}

/// Checks an attrleaf owner prefix against the record type's naming rules.
fn check_owner_prefix(prefix: &str, binding_type: BindingType) -> Result<(), String> {
    let labels: Vec<&str> = prefix.split('.').collect();
    let (port, scheme) = match labels.as_slice() {
        [scheme] => (None, *scheme),
        [port, scheme] => (Some(*port), *scheme),
        _ => return Err(format!("owner prefix {prefix:?} has too many labels")),
    };

    if let Some(port) = port {
        port.strip_prefix('_')
            .and_then(parse_decimal)
            .ok_or_else(|| format!("owner prefix label {port:?} is not `_<port>`"))?;
    }

    let scheme_name = scheme.strip_prefix('_').unwrap_or_default();
    if scheme_name.is_empty()
        || !scheme_name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!("owner prefix label {scheme:?} is not `_<scheme>`"));
    }

    match (binding_type, scheme_name, port) {
        (BindingType::Https, "https", Some(_)) => Ok(()),
        (BindingType::Https, ..) => Err(format!(
            "an HTTPS owner prefix must be `_<port>._https` (RFC 9460 §9.1), found {prefix:?}"
        )),
        (BindingType::Svcb, "https" | "http", _) => {
            Err("the http and https schemes use HTTPS records, not SVCB (RFC 9460 §9)".to_owned())
        }
        (BindingType::Svcb, ..) => Ok(()),
    }
}

/// Splits a line into tokens, honouring quotes, escapes and `;` comments.
///
/// Quotes are removed and escapes are kept verbatim: they are decoded later by
/// [`decode_char_string`], once the `key=value` split has been made.
fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quoted = false;
    let mut chars = line.chars();

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let escaped = chars.next().ok_or("a line ends in a dangling `\\`")?;
                current.push('\\');
                current.push(escaped);
                in_token = true;
            }
            '"' => {
                quoted = !quoted;
                in_token = true;
            }
            ';' if !quoted => break,
            c if c.is_ascii_whitespace() && !quoted => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            c => {
                current.push(c);
                in_token = true;
            }
        }
    }

    if quoted {
        return Err("unterminated quoted string".to_owned());
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Decodes a character-string: `\DDD` is a decimal octet, `\X` is `X`
/// (RFC 9460 Appendix A, RFC 1035 §5.1).
fn decode_char_string(raw: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();

    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let first = bytes.next().ok_or("dangling `\\`")?;
        if !first.is_ascii_digit() {
            out.push(first);
            continue;
        }
        let digits = [Some(first), bytes.next(), bytes.next()];
        let mut value: u16 = 0;
        for digit in digits {
            let digit = digit
                .filter(u8::is_ascii_digit)
                .ok_or("a `\\DDD` escape needs exactly three digits")?;
            value = value * 10 + u16::from(digit - b'0');
        }
        out.push(u8::try_from(value).map_err(|_| format!("`\\{value}` is above 255"))?);
    }

    Ok(out)
}

/// Splits a decoded value into a comma-separated list, where `\,` and `\\`
/// are escapes (RFC 9460 Appendix A.1).
fn decode_value_list(value: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut items = vec![Vec::new()];
    let mut bytes = value.iter();

    while let Some(&b) = bytes.next() {
        match b {
            b'\\' => {
                let &escaped = bytes.next().ok_or("dangling `\\` in a value list")?;
                items.last_mut().ok_or("empty value list")?.push(escaped);
            }
            b',' => items.push(Vec::new()),
            _ => items.last_mut().ok_or("empty value list")?.push(b),
        }
    }

    if items.iter().any(Vec::is_empty) {
        return Err("a value list cannot contain an empty item".to_owned());
    }
    Ok(items)
}

/// Escapes one value-list item (the inverse of [`decode_value_list`]).
fn escape_list_item(item: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(item.len());
    for &b in item {
        if b == b',' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out
}

/// Escapes octets for the inside of a quoted character-string.
fn escape_char_string(octets: &[u8]) -> String {
    let mut out = String::with_capacity(octets.len());
    for &b in octets {
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(char::from(b));
            }
            0x20..=0x7e => out.push(char::from(b)),
            _ => {
                out.push('\\');
                for digit in [b / 100, b / 10 % 10, b % 10] {
                    out.push(char::from(b'0' + digit));
                }
            }
        }
    }
    out
}

/// Parses a key name: a registered name or the generic `keyNNNNN`.
fn parse_key(name: &str) -> Result<u16, String> {
    if let Some((_, key)) = NAMED_KEYS.iter().find(|(known, _)| *known == name) {
        return Ok(*key);
    }

    let key = name
        .strip_prefix("key")
        .filter(|digits| !(digits.len() > 1 && digits.starts_with('0')))
        .and_then(parse_decimal)
        .ok_or_else(|| format!("unknown SvcParamKey {name:?}"))?;

    match key {
        KEY_INVALID => Err("key65535 is the reserved Invalid key (RFC 9460 §14.3.2)".to_owned()),
        // shortcut: the generic form of a registered key is rejected rather than
        // decoded from wire octets; accept it if operators ever need it.
        _ if NAMED_KEYS.iter().any(|(_, known)| *known == key) => Err(format!(
            "write {name} by its registered name, {}",
            key_name(key)
        )),
        _ => Ok(key),
    }
}

/// Returns a key's presentation name.
fn key_name(key: u16) -> String {
    NAMED_KEYS
        .iter()
        .find(|(_, known)| *known == key)
        .map_or_else(|| format!("key{key}"), |(name, _)| (*name).to_owned())
}

/// Parses a key's decoded value. A key written without `=` has an empty value.
fn parse_value(key: u16, value: &[u8]) -> Result<SvcParam, String> {
    let text = || std::str::from_utf8(value).map_err(|_| "value is not valid UTF-8".to_owned());

    match key {
        KEY_NO_DEFAULT_ALPN | KEY_OHTTP if !value.is_empty() => Err("takes no value".to_owned()),
        KEY_NO_DEFAULT_ALPN => Ok(SvcParam::NoDefaultAlpn),
        KEY_OHTTP => Ok(SvcParam::Ohttp),
        KEY_OPAQUE_MIN.. => Ok(SvcParam::Opaque(value.to_vec())),
        _ if value.is_empty() => Err("needs a value".to_owned()),
        KEY_MANDATORY => {
            let mut keys = decode_value_list(value)?
                .iter()
                .map(|item| {
                    std::str::from_utf8(item)
                        .map_err(|_| "key name is not valid UTF-8".to_owned())
                        .and_then(parse_key)
                })
                .collect::<Result<Vec<u16>, String>>()?;
            let listed = keys.len();
            keys.sort_unstable();
            keys.dedup();
            if keys.len() != listed {
                return Err("lists a key more than once (RFC 9460 §8)".to_owned());
            }
            Ok(SvcParam::Mandatory(keys))
        }
        KEY_ALPN => decode_value_list(value)?
            .into_iter()
            .map(|item| {
                if item.len() > MAX_ALPN_LEN {
                    return Err(format!(
                        "a protocol identifier is {} bytes, above {MAX_ALPN_LEN}",
                        item.len()
                    ));
                }
                // shortcut: hickory-proto models ALPN ids as strings, so non-UTF-8
                // ids are rejected; lift this if one is ever registered.
                String::from_utf8(item).map_err(|_| "protocol id is not valid UTF-8".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()
            .map(SvcParam::Alpn),
        KEY_PORT => parse_decimal(text()?)
            .map(SvcParam::Port)
            .ok_or_else(|| "not a port number in 0..=65535".to_owned()),
        KEY_IPV4HINT => parse_addresses(value).map(SvcParam::Ipv4Hint),
        KEY_IPV6HINT => parse_addresses(value).map(SvcParam::Ipv6Hint),
        // `=` only as trailing padding: `BASE64` also accepts concatenated
        // padded blocks (`AA==AAAA`), which is not one base64 value.
        KEY_ECH => Some(value)
            .filter(|value| {
                let body = value
                    .strip_suffix(b"==")
                    .or_else(|| value.strip_suffix(b"="))
                    .unwrap_or(value);
                !body.contains(&b'=')
            })
            .and_then(|value| data_encoding::BASE64.decode(value).ok())
            .filter(|config| !config.is_empty())
            .map(SvcParam::Ech)
            .ok_or_else(|| "not a base64 ECHConfigList".to_owned()),
        KEY_DOHPATH => {
            let path = text()?;
            if !path.starts_with('/') || !has_dns_variable(path) {
                return Err(
                    "must be a relative URI template starting with `/` that uses the `dns` variable, e.g. /dns-query{?dns} (RFC 9461 §5)"
                        .to_owned(),
                );
            }
            Ok(SvcParam::DohPath(path.to_owned()))
        }
    }
}

/// The first key number with no specific handling here.
const KEY_OPAQUE_MIN: u16 = KEY_OHTTP + 1;

/// Parses a non-empty comma-separated address list.
fn parse_addresses<T: FromStr>(value: &[u8]) -> Result<Vec<T>, String> {
    decode_value_list(value)?
        .iter()
        .map(|item| {
            std::str::from_utf8(item)
                .ok()
                .and_then(|text| text.parse().ok())
                .ok_or_else(|| format!("{:?} is not an address", String::from_utf8_lossy(item)))
        })
        .collect()
}

/// Parses an unsigned decimal `u16` with no sign or whitespace.
fn parse_decimal(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Returns `true` if a URI template has an expression using the `dns` variable.
fn has_dns_variable(template: &str) -> bool {
    let mut rest = template;
    while let Some((_, after)) = rest.split_once('{') {
        let Some((expression, tail)) = after.split_once('}') else {
            return false;
        };
        let variables = expression.trim_start_matches(['+', '#', '.', '/', ';', '?', '&']);
        if variables
            .split(',')
            .any(|variable| variable.split([':', '*']).next() == Some("dns"))
        {
            return true;
        }
        rest = tail;
    }
    false
}

/// Applies the rules that concern one record on its own.
fn validate_record(binding: &ServiceBinding) -> Result<(), String> {
    if binding.is_alias() {
        if !binding.params.is_empty() {
            return Err(
                "an AliasMode record (SvcPriority 0) carries no SvcParams (RFC 9460 §2.4.2)"
                    .to_owned(),
            );
        }
        return Ok(());
    }

    if let Some(SvcParam::Mandatory(keys)) = binding.params.get(&KEY_MANDATORY) {
        for key in keys {
            if *key == KEY_MANDATORY {
                return Err("mandatory cannot list itself (RFC 9460 §8)".to_owned());
            }
            if AUTOMATICALLY_MANDATORY.contains(key) {
                return Err(format!(
                    "mandatory should not list {}, which is automatically mandatory (RFC 9460 §8)",
                    key_name(*key)
                ));
            }
            if !binding.params.contains_key(key) {
                return Err(format!(
                    "mandatory lists {}, which the record does not carry (RFC 9460 §8)",
                    key_name(*key)
                ));
            }
        }
    }

    if binding.params.contains_key(&KEY_NO_DEFAULT_ALPN) && !binding.params.contains_key(&KEY_ALPN)
    {
        return Err("no-default-alpn requires alpn (RFC 9460 §7.1.1)".to_owned());
    }

    Ok(())
}

/// Applies the rules that concern an RRset as a whole.
fn validate_rrset(owner: &Fqdn, rrset: &[ServiceBinding]) -> Result<(), String> {
    if rrset.len() > 1 && rrset.iter().any(ServiceBinding::is_alias) {
        return Err(
            "an AliasMode record must be the only record at its owner name (RFC 9460 §2.4.1)"
                .to_owned(),
        );
    }

    for (index, binding) in rrset.iter().enumerate() {
        if rrset.iter().skip(index + 1).any(|other| other == binding) {
            return Err(format!("the record `{binding}` appears twice"));
        }
        if binding.is_alias() && binding.target.as_ref() == Some(owner) {
            return Err("an AliasMode record cannot target its own owner name".to_owned());
        }
        let attrleaf = owner
            .labels()
            .next()
            .is_some_and(|label| label.starts_with('_'));
        if attrleaf && !binding.is_alias() && binding.target.is_none() {
            return Err(
                "TargetName `.` would point clients at the attrleaf name itself, which has no addresses; name the Service instead"
                    .to_owned(),
            );
        }
    }

    Ok(())
}

/// Joins displayable values with commas.
fn join<T: fmt::Display>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Adds `ipv4hint`/`ipv6hint` from `addresses` unless the record sets either.
///
/// An operator who writes a hint has made a choice, so an explicit value of one
/// family also suppresses the automatic value of the other: mixing their hints
/// with ours would publish a set nobody chose.
pub fn fill_hints(binding: &mut ServiceBinding, addresses: &[IpAddr]) {
    if binding.is_alias()
        || binding.params.contains_key(&KEY_IPV4HINT)
        || binding.params.contains_key(&KEY_IPV6HINT)
    {
        return;
    }

    let v4: Vec<Ipv4Addr> = addresses
        .iter()
        .filter_map(|address| match address {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    let v6: Vec<Ipv6Addr> = addresses
        .iter()
        .filter_map(|address| match address {
            IpAddr::V6(v6) => Some(*v6),
            IpAddr::V4(_) => None,
        })
        .collect();

    if !v4.is_empty() {
        binding.params.insert(KEY_IPV4HINT, SvcParam::Ipv4Hint(v4));
    }
    if !v6.is_empty() {
        binding.params.insert(KEY_IPV6HINT, SvcParam::Ipv6Hint(v6));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> Fqdn {
        Fqdn::parse("api.prod.svc.cluster.local.").unwrap()
    }

    fn https(text: &str) -> Result<RRsets, ConfigError> {
        parse_rrsets(text, BindingType::Https, &service())
    }

    fn svcb(text: &str) -> Result<RRsets, ConfigError> {
        parse_rrsets(text, BindingType::Svcb, &service())
    }

    fn only(rrsets: &RRsets) -> &ServiceBinding {
        assert_eq!(rrsets.len(), 1);
        let rrset = rrsets.values().next().unwrap();
        assert_eq!(rrset.len(), 1);
        &rrset[0]
    }

    fn reason(result: Result<RRsets, ConfigError>) -> String {
        match result.unwrap_err() {
            ConfigError::InvalidServiceBinding { reason, .. }
            | ConfigError::InvalidServiceBindingSet { reason, .. } => reason,
            other => panic!("unexpected error {other:?}"),
        }
    }

    /// Wire bytes of a binding's RDATA.
    fn wire(binding: &ServiceBinding) -> Vec<u8> {
        use hickory_proto::serialize::binary::BinEncodable;
        binding.to_wire().unwrap().to_bytes().unwrap()
    }

    // RFC 9460 Appendix D test vectors.

    #[test]
    fn d1_alias_form() {
        let rrsets = https("0 foo.example.com.").unwrap();
        let binding = only(&rrsets);
        assert!(binding.is_alias());
        assert_eq!(
            wire(binding),
            b"\x00\x00\x03foo\x07example\x03com\x00".to_vec()
        );
    }

    #[test]
    fn d2_use_the_ownername() {
        let binding = only(&https("1 .").unwrap()).clone();
        assert_eq!(wire(&binding), b"\x00\x01\x00".to_vec());
        assert_eq!(binding.effective_target(&service()), Some(&service()));
    }

    #[test]
    fn d2_port() {
        let rrsets = https("16 foo.example.com. port=53").unwrap();
        assert_eq!(
            wire(only(&rrsets)),
            b"\x00\x10\x03foo\x07example\x03com\x00\x00\x03\x00\x02\x00\x35".to_vec()
        );
    }

    #[test]
    fn d2_generic_key_and_unquoted_value() {
        let rrsets = https("1 foo.example.com. key667=hello").unwrap();
        assert_eq!(
            wire(only(&rrsets)),
            b"\x00\x01\x03foo\x07example\x03com\x00\x02\x9b\x00\x05hello".to_vec()
        );
    }

    #[test]
    fn d2_generic_key_quoted_with_decimal_escape() {
        let rrsets = https(r#"1 foo.example.com. key667="hello\210qoo""#).unwrap();
        assert_eq!(
            wire(only(&rrsets)),
            b"\x00\x01\x03foo\x07example\x03com\x00\x02\x9b\x00\x09hello\xd2qoo".to_vec()
        );
    }

    #[test]
    fn d2_ipv6_hints() {
        let rrsets = https(r#"1 foo.example.com. ipv6hint="2001:db8::1,2001:db8::53:1""#).unwrap();
        let mut expected = b"\x00\x01\x03foo\x07example\x03com\x00\x00\x06\x00\x20".to_vec();
        expected.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        expected.extend_from_slice(&"2001:db8::53:1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(wire(only(&rrsets)), expected);
    }

    #[test]
    fn d2_keys_are_sorted_and_mandatory_is_checked() {
        let rrsets = svcb(
            "_8443._foo 16 foo.example.org. alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1",
        )
        .unwrap();
        let binding = only(&rrsets);
        assert_eq!(
            wire(binding),
            b"\x00\x10\x03foo\x07example\x03org\x00\
              \x00\x00\x00\x04\x00\x01\x00\x04\
              \x00\x01\x00\x09\x02h2\x05h3-19\
              \x00\x04\x00\x04\xc0\x00\x02\x01"
                .to_vec()
        );
        assert_eq!(
            rrsets.keys().next().unwrap().as_str(),
            "_8443._foo.api.prod.svc.cluster.local."
        );
    }

    #[test]
    fn d2_escaped_alpn_value_list() {
        let rrsets = https(r#"16 foo.example.org. alpn="f\\\\oo\\,bar,h2""#).unwrap();
        let binding = only(&rrsets);
        assert_eq!(
            binding.params.get(&KEY_ALPN),
            Some(&SvcParam::Alpn(vec![
                r"f\oo,bar".to_owned(),
                "h2".to_owned()
            ]))
        );
        assert_eq!(
            wire(binding),
            b"\x00\x10\x03foo\x07example\x03org\x00\x00\x01\x00\x0c\x08f\\oo,bar\x02h2".to_vec()
        );
        // The rendered form parses back to the same record.
        let rendered = binding.to_string();
        assert_eq!(only(&https(&rendered).unwrap()), binding);
    }

    // Appendix D.3 failure cases.

    #[test]
    fn d3_rejects_repeated_keys() {
        assert!(
            reason(https("1 foo.example.com. key123=abc key123=def")).contains("more than once")
        );
    }

    #[test]
    fn d3_rejects_missing_values() {
        assert!(reason(https("1 foo.example.com. mandatory")).contains("needs a value"));
        assert!(reason(https("1 foo.example.com. alpn")).contains("needs a value"));
        assert!(reason(https("1 foo.example.com. port")).contains("needs a value"));
        assert!(reason(https("1 foo.example.com. ipv4hint")).contains("needs a value"));
        assert!(reason(https("1 foo.example.com. ipv6hint")).contains("needs a value"));
    }

    #[test]
    fn d3_rejects_a_value_on_no_default_alpn() {
        assert!(
            reason(https("1 foo.example.com. alpn=h2 no-default-alpn=abc"))
                .contains("takes no value")
        );
    }

    #[test]
    fn d3_rejects_mandatory_naming_a_missing_key() {
        assert!(reason(https("1 foo.example.com. mandatory=key123")).contains("does not carry"));
    }

    #[test]
    fn d3_rejects_mandatory_listing_itself() {
        assert!(
            reason(https("1 foo.example.com. mandatory=mandatory")).contains("cannot list itself")
        );
    }

    #[test]
    fn d3_rejects_duplicates_in_mandatory() {
        assert!(
            reason(https("1 foo.example.com. alpn=h2 mandatory=alpn,alpn"))
                .contains("more than once")
        );
    }

    // Further rules.

    #[test]
    fn rejects_no_default_alpn_without_alpn() {
        assert!(reason(https("1 . no-default-alpn")).contains("requires alpn"));
        assert!(https("1 . alpn=h3 no-default-alpn").is_ok());
    }

    #[test]
    fn rejects_automatically_mandatory_keys_in_mandatory() {
        assert!(reason(https("1 . port=8443 mandatory=port")).contains("automatically"));
    }

    #[test]
    fn alias_mode_rules() {
        assert!(reason(https("0 foo.example.com. alpn=h2")).contains("no SvcParams"));
        assert!(reason(https("0 a.example.com.\n0 b.example.com.")).contains("only record"));
        assert!(reason(https("0 a.example.com.\n1 .")).contains("only record"));
        assert!(reason(https("0 api.prod.svc.cluster.local.")).contains("own owner name"));
        // `.` in AliasMode means "service unavailable" (§2.5.1).
        let rrsets = https("0 .").unwrap();
        assert_eq!(only(&rrsets).effective_target(&service()), None);
    }

    #[test]
    fn service_mode_rrsets_hold_several_records() {
        let rrsets = https("1 . alpn=h3\n2 backup.example.com. alpn=h2 ; fallback\n\n").unwrap();
        assert_eq!(rrsets.get(&service()).unwrap().len(), 2);
        assert!(reason(https("1 . alpn=h3\n1 . alpn=h3")).contains("twice"));
    }

    #[test]
    fn owner_prefixes() {
        let rrsets = https("_8443._https 1 . alpn=h3").unwrap_err();
        // `.` at an attrleaf owner has no addresses behind it.
        assert!(matches!(
            rrsets,
            ConfigError::InvalidServiceBindingSet { .. }
        ));
        assert!(https("_8443._https 1 api.prod.svc.cluster.local. alpn=h3").is_ok());
        assert!(reason(https("_dns 1 a.example.com.")).contains("_<port>._https"));
        assert!(reason(svcb("1 a.example.com. alpn=dot")).contains("attrleaf"));
        assert!(reason(svcb("_443._https 1 a.example.com.")).contains("HTTPS records"));
        assert!(reason(svcb("_x._y._dns 1 a.example.com.")).contains("too many labels"));
        assert!(reason(svcb("_abc._dns 1 a.example.com.")).contains("`_<port>`"));
        assert!(reason(svcb("_DNS 1 a.example.com.")).contains("`_<scheme>`"));
        let rrsets = svcb("_dns 1 doh.example.net. alpn=h2 dohpath=/dns-query{?dns}").unwrap();
        assert_eq!(
            rrsets.keys().next().unwrap().as_str(),
            "_dns.api.prod.svc.cluster.local."
        );
    }

    #[test]
    fn target_names_must_be_absolute() {
        assert!(reason(https("1 relative alpn=h2")).contains("absolute"));
        assert!(reason(https("1 bad!name. alpn=h2")).contains("TargetName"));
        assert!(reason(https("x . alpn=h2")).contains("SvcPriority"));
        assert!(reason(https("1")).contains("expected"));
    }

    #[test]
    fn keys() {
        assert!(reason(https("1 . bogus=1")).contains("unknown SvcParamKey"));
        assert!(reason(https("1 . key65535=1")).contains("Invalid key"));
        assert!(reason(https("1 . key3=1")).contains("registered name"));
        assert!(reason(https("1 . key0667=1")).contains("unknown SvcParamKey"));
        assert!(reason(https("1 . port=70000")).contains("port number"));
        assert!(reason(https("1 . ipv4hint=::1")).contains("not an address"));
        assert!(reason(https("1 . alpn=h2,,h3")).contains("empty item"));
        let long = "a".repeat(256);
        assert!(reason(https(&format!("1 . alpn={long}"))).contains("above 255"));
        // Opaque keys may be empty, written with or without `=`.
        assert!(https("1 . key9999 key9998=").is_ok());
    }

    #[test]
    fn dohpath_and_ohttp() {
        let rrsets = svcb("_dns 1 doh.example.net. alpn=h2 dohpath=/q{?dns} ohttp").unwrap();
        let binding = only(&rrsets);
        assert_eq!(
            binding.to_string(),
            "1 doh.example.net. alpn=\"h2\" dohpath=\"/q{?dns}\" ohttp"
        );
        assert_eq!(only(&svcb(&format!("_dns {binding}")).unwrap()), binding);
        assert!(reason(svcb("_dns 1 a.example. dohpath=q{?dns}")).contains("RFC 9461"));
        assert!(reason(svcb("_dns 1 a.example. dohpath=/q{?name}")).contains("RFC 9461"));
        assert!(reason(svcb("_dns 1 a.example. dohpath=/q{?dns")).contains("RFC 9461"));
        assert!(svcb("_dns 1 a.example. dohpath=/q{&x,dns:3}").is_ok());
        assert!(reason(svcb("_dns 1 a.example. ohttp=1")).contains("takes no value"));
    }

    #[test]
    fn ech_round_trips_through_base64() {
        let rrsets = https("1 . alpn=h3 ech=AEn+DQBFKwAgACABWIHUGj4u+PIggYXcR5JF0gYk3dCRioBW8uJq9H4mKAAIAAEAAQABAANAEnB1YmxpYy50bHMtZWNoLmRldgAA").unwrap();
        let binding = only(&rrsets);
        let Some(SvcParam::Ech(config)) = binding.params.get(&KEY_ECH) else {
            panic!("expected ech");
        };
        assert_eq!(config.first(), Some(&0x00));
        assert_eq!(only(&https(&binding.to_string()).unwrap()), binding);
        assert!(reason(https("1 . ech=abc")).contains("base64"));
        assert!(reason(https("1 . ech=a===")).contains("base64"));
        assert!(reason(https("1 . ech=AA==AAAA")).contains("base64"));
    }

    #[test]
    fn tokenizer_and_escape_errors() {
        assert!(reason(https("1 . alpn=\"h2")).contains("unterminated"));
        assert!(reason(https("1 . alpn=h2\\")).contains("dangling"));
        assert!(reason(https("1 . key9999=\\25")).contains("three digits"));
        assert!(reason(https("1 . key9999=\\256")).contains("above 255"));
        assert!(reason(https("1 . port=\"\\255\"")).contains("UTF-8"));
        let rrsets = https("1 . key9999=\"a b\\\"c\"").unwrap();
        assert_eq!(
            only(&rrsets).params.get(&9999),
            Some(&SvcParam::Opaque(b"a b\"c".to_vec()))
        );
        assert_eq!(only(&rrsets).to_string(), r#"1 . key9999="a b\"c""#);
        assert_eq!(escape_char_string(b"\x01"), "\\001");
    }

    #[test]
    fn mandatory_renders_key_names_and_round_trips() {
        let rrsets = https("1 . key9999=x alpn=h3 mandatory=key9999,alpn").unwrap();
        let binding = only(&rrsets);
        assert_eq!(
            binding.to_string(),
            r#"1 . mandatory=alpn,key9999 alpn="h3" key9999="x""#
        );
    }

    #[test]
    fn hints_are_filled_only_when_absent() {
        let addresses: Vec<IpAddr> = vec!["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()];

        let mut binding = only(&https("1 . alpn=h3").unwrap()).clone();
        fill_hints(&mut binding, &addresses);
        assert_eq!(
            binding.to_string(),
            r#"1 . alpn="h3" ipv4hint=10.0.0.1 ipv6hint=fd00::1"#
        );

        let mut explicit = only(&https("1 . ipv6hint=fd00::9").unwrap()).clone();
        fill_hints(&mut explicit, &addresses);
        assert_eq!(explicit.to_string(), "1 . ipv6hint=fd00::9");

        let mut alias = only(&https("0 a.example.").unwrap()).clone();
        fill_hints(&mut alias, &addresses);
        assert!(alias.params.is_empty());

        let mut v4_only = ServiceBinding::service(1, BTreeMap::new());
        fill_hints(&mut v4_only, &addresses[..1]);
        assert_eq!(v4_only.to_string(), "1 . ipv4hint=10.0.0.1");
    }

    #[test]
    fn binding_types_have_mnemonics() {
        assert_eq!(BindingType::Https.to_string(), "HTTPS");
        assert_eq!(BindingType::Svcb.to_string(), "SVCB");
    }

    #[test]
    fn errors_name_the_line() {
        let error = https("1 . alpn=h3\n1 . port=x").unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid HTTPS record on line 2: port: not a port number in 0..=65535"
        );
    }

    #[test]
    fn an_annotation_is_capped_at_max_records() {
        let service = Fqdn::parse("api.prod.svc.cluster.local").unwrap();
        let at_cap = (1..=MAX_RECORDS)
            .map(|p| format!("{p} . alpn=h3"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            parse_rrsets(&at_cap, BindingType::Https, &service).unwrap()[&service].len(),
            MAX_RECORDS
        );

        let over = format!("{at_cap}\n{} . alpn=h3", MAX_RECORDS + 1);
        assert!(matches!(
            parse_rrsets(&over, BindingType::Https, &service),
            Err(ConfigError::InvalidServiceBinding { line, .. }) if line == MAX_RECORDS + 1
        ));
    }
}
