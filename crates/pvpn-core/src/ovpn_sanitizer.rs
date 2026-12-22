use std::net::IpAddr;

use thiserror::Error;

pub use crate::ipc::TransportProto;

const ALLOWED_INLINE_BLOCKS: [&str; 5] = ["ca", "cert", "key", "tls-auth", "tls-crypt"];

const ALLOWED_DIRECTIVES: [&str; 16] = [
    "client",
    "dev",
    "proto",
    "remote",
    "resolv-retry",
    "nobind",
    "persist-key",
    "persist-tun",
    "cipher",
    "data-ciphers",
    "data-ciphers-fallback",
    "auth",
    "verb",
    "remote-cert-tls",
    "key-direction",
    "auth-nocache",
];

/// Output of sanitizing an untrusted OpenVPN `.ovpn` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedOvpn {
    pub config_text: String,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub proto: TransportProto,
}

/// Errors returned when an untrusted `.ovpn` config fails security validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SanitizeError {
    #[error("missing or empty <ca> inline certificate block")]
    MissingCa,
    #[error("missing valid remote directive")]
    MissingRemote,
    #[error("invalid remote port: {0}")]
    InvalidPort(String),
    #[error("unsupported or invalid transport protocol: {0}")]
    InvalidProto(String),
    #[error("unclosed inline block: <{0}>")]
    UnclosedInlineBlock(String),
}

fn parse_proto_token(token: &str) -> Result<TransportProto, SanitizeError> {
    let lower = token.trim().to_ascii_lowercase();
    match lower.as_str() {
        "udp" | "udp4" | "udp6" => Ok(TransportProto::Udp),
        "tcp" | "tcp-client" | "tcp4" | "tcp4-client" | "tcp6" | "tcp6-client" => {
            Ok(TransportProto::Tcp)
        }
        _ => Err(SanitizeError::InvalidProto(token.to_string())),
    }
}

fn parse_opening_tag(trimmed: &str) -> Option<String> {
    if trimmed.starts_with('<')
        && trimmed.ends_with('>')
        && !trimmed.starts_with("</")
        && trimmed.len() >= 3
    {
        let inner = &trimmed[1..trimmed.len() - 1];
        if inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Some(inner.to_ascii_lowercase());
        }
    }
    None
}

fn is_closing_tag(trimmed: &str, tag: &str) -> bool {
    if trimmed.starts_with("</") && trimmed.ends_with('>') && trimmed.len() >= 4 {
        let inner = &trimmed[2..trimmed.len() - 1];
        inner.eq_ignore_ascii_case(tag)
    } else {
        false
    }
}

/// Sanitizes an untrusted volunteer `.ovpn` configuration using a strict directive allowlist.
///
/// - Strips all script, hook, plugin, environment, and untrusted file-path directives.
/// - Rewrites `remote <host> <port>` to `remote <expected_ip> <port>` to bypass DNS/SNI blocks.
/// - Preserves only allowed inline PEM blocks (`<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`).
/// - Rejects configs missing a valid `<ca>` block or a valid `remote` port.
/// - Appends `script-security 0` and, when `auth_file_path` is non-empty, `auth-user-pass <auth_file_path>`.
pub fn sanitize_ovpn(
    raw_ovpn: &str,
    expected_ip: IpAddr,
    auth_file_path: &str,
) -> Result<SanitizedOvpn, SanitizeError> {
    let mut output_directives: Vec<String> = Vec::new();
    let mut inline_blocks: Vec<String> = Vec::new();

    let mut active_block: Option<(String, bool, Vec<String>)> = None;
    let mut has_valid_ca = false;
    let mut remote_port: Option<u16> = None;
    let mut proto: Option<TransportProto> = None;

    for raw_line in raw_ovpn.lines() {
        let trimmed = raw_line.trim();

        if let Some((ref tag, allowed, ref mut lines)) = active_block {
            if is_closing_tag(trimmed, tag) {
                let (finished_tag, is_allowed, block_lines) = active_block.take().unwrap();
                if is_allowed {
                    let has_non_empty = block_lines.iter().any(|l| !l.trim().is_empty());
                    if finished_tag == "ca"
                        && has_non_empty
                        && block_lines.iter().any(|l| l.contains("-----BEGIN "))
                        && block_lines.iter().any(|l| l.contains("-----END "))
                    {
                        has_valid_ca = true;
                    }
                    if has_non_empty {
                        let mut rendered = String::new();
                        rendered.push('<');
                        rendered.push_str(&finished_tag);
                        rendered.push_str(">\n");
                        for line in block_lines {
                            rendered.push_str(&line);
                            rendered.push('\n');
                        }
                        rendered.push_str("</");
                        rendered.push_str(&finished_tag);
                        rendered.push('>');
                        inline_blocks.push(rendered);
                    }
                }
            } else if allowed {
                lines.push(raw_line.trim_end_matches('\r').to_string());
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        if let Some(tag) = parse_opening_tag(trimmed) {
            let allowed = ALLOWED_INLINE_BLOCKS.contains(&tag.as_str());
            active_block = Some((tag, allowed, Vec::new()));
            continue;
        }

        let without_comment = trimmed
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim();
        if without_comment.is_empty() {
            continue;
        }

        let mut parts = without_comment.split_whitespace();
        let Some(directive_raw) = parts.next() else {
            continue;
        };
        let directive = directive_raw.to_ascii_lowercase();

        if !ALLOWED_DIRECTIVES.contains(&directive.as_str()) {
            continue;
        }

        match directive.as_str() {
            "remote" => {
                // Only accept the first remote directive and rewrite host to expected_ip.
                if remote_port.is_some() {
                    continue;
                }
                let _host = match parts.next() {
                    Some(h) if !h.is_empty() => h,
                    _ => return Err(SanitizeError::MissingRemote),
                };
                let port_str = match parts.next() {
                    Some(p) => p,
                    None => return Err(SanitizeError::MissingRemote),
                };
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| SanitizeError::InvalidPort(port_str.to_string()))?;
                if port == 0 {
                    return Err(SanitizeError::InvalidPort(port_str.to_string()));
                }
                if let Some(inline_proto) = parts.next() {
                    proto = Some(parse_proto_token(inline_proto)?);
                }
                remote_port = Some(port);
                output_directives.push(format!("remote {} {}", expected_ip, port));
            }
            "proto" => {
                if let Some(proto_tok) = parts.next() {
                    let parsed = parse_proto_token(proto_tok)?;
                    proto = Some(parsed);
                    output_directives.push(format!("proto {}", parsed.as_str()));
                }
            }
            "dev" => {
                // Keep tun/utun only; ignore arbitrary device paths.
                if let Some(dev_arg) = parts.next() {
                    let dev_lower = dev_arg.to_ascii_lowercase();
                    if dev_lower == "tun" || dev_lower == "utun" {
                        output_directives.push(format!("dev {}", dev_lower));
                    }
                }
            }
            _ => {
                // Safe allowlisted directive: normalize whitespace and drop control chars.
                let rest: Vec<&str> = parts.collect();
                if rest.is_empty() {
                    output_directives.push(directive);
                } else {
                    output_directives.push(format!("{} {}", directive, rest.join(" ")));
                }
            }
        }
    }

    if let Some((unclosed_tag, _, _)) = active_block {
        return Err(SanitizeError::UnclosedInlineBlock(unclosed_tag));
    }

    let port = remote_port.ok_or(SanitizeError::MissingRemote)?;
    if !has_valid_ca {
        return Err(SanitizeError::MissingCa);
    }

    let resolved_proto = proto.unwrap_or(TransportProto::Udp);

    // Enforce script-security 0 and explicit daemon-owned auth file path.
    output_directives.push("script-security 0".to_string());
    let clean_auth_path = auth_file_path.trim();
    if !clean_auth_path.is_empty() && !clean_auth_path.contains(['\n', '\r']) {
        output_directives.push(format!("auth-user-pass {}", clean_auth_path));
    }

    let mut config_text = output_directives.join("\n");
    config_text.push('\n');
    for block in inline_blocks {
        config_text.push_str(&block);
        config_text.push('\n');
    }

    Ok(SanitizedOvpn {
        config_text,
        remote_ip: expected_ip,
        remote_port: port,
        proto: resolved_proto,
    })
}
