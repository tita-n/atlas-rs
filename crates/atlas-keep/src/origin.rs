use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

/// Normalized HTTP(S) origin bound to Keep approvals and secret items.
///
/// Matching is exact for scheme, host and port. The only host equivalence is
/// an explicit root/`www.` pair under a known public suffix; lookalike domains,
/// mixed schemes, subdomains and non-default ports never match.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Origin {
    scheme: String,
    host: String,
    port: u16,
    canonical: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OriginError {
    #[error("origin must be a valid http or https URL")]
    InvalidUrl,
    #[error("origin must not contain user information, a query or a fragment")]
    NotAnOrigin,
    #[error("origin host is missing or unsupported")]
    InvalidHost,
}

impl Origin {
    fn canonical_from_url(url: &Url) -> Result<Self, OriginError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(OriginError::InvalidUrl);
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(OriginError::NotAnOrigin);
        }
        if url.path() != "/" && !url.path().is_empty() {
            return Err(OriginError::NotAnOrigin);
        }
        let host = match url.host() {
            Some(Host::Domain(domain)) => {
                let domain = domain.trim_end_matches('.').to_ascii_lowercase();
                if domain.is_empty()
                    || domain.len() > 253
                    || domain
                        .bytes()
                        .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.'))
                    || domain.split('.').any(|label| {
                        label.is_empty()
                            || label.starts_with('-')
                            || label.ends_with('-')
                            || label.len() > 63
                    })
                {
                    return Err(OriginError::InvalidHost);
                }
                domain
            }
            Some(Host::Ipv4(address)) => address.to_string(),
            Some(Host::Ipv6(address)) => format!("[{address}]"),
            None => return Err(OriginError::InvalidHost),
        };
        let port = url.port_or_known_default().ok_or(OriginError::InvalidUrl)?;
        let scheme = url.scheme().to_owned();
        let canonical = format!("{scheme}://{}", host_with_port(&host, port, &scheme));
        Ok(Self {
            scheme,
            host,
            port,
            canonical,
        })
    }

    /// Builds an origin from a URL parsed from a trusted browser origin
    /// string. The URL must be exactly an origin; paths other than `/`,
    /// queries, fragments and credentials are rejected.
    pub fn parse(input: &str) -> Result<Self, OriginError> {
        if input.is_empty() || input.len() > 2048 || input.bytes().any(|byte| byte == 0) {
            return Err(OriginError::InvalidUrl);
        }
        let url = Url::parse(input).map_err(|_| OriginError::InvalidUrl)?;
        Self::canonical_from_url(&url)
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    pub fn is_ip_host(&self) -> bool {
        self.host.starts_with('[') || self.host.parse::<std::net::Ipv4Addr>().is_ok()
    }

    /// Exact origin equality with the single documented root/`www.`
    /// equivalence on known public suffixes.
    pub fn matches(&self, other: &Origin) -> bool {
        if self.scheme != other.scheme || self.port != other.port {
            return false;
        }
        if self.host == other.host {
            return true;
        }
        if self.is_ip_host() || other.is_ip_host() {
            return false;
        }
        root_www_pair(&self.host, &other.host)
    }

    /// Parses a navigation URL and checks its origin against `self` using
    /// exact origin matching. Paths, queries and safe fragments on the
    /// navigation URL are allowed; the origin itself is exact.
    pub fn validate_url(&self, candidate: &str) -> Result<Url, OriginError> {
        let url = Url::parse(candidate).map_err(|_| OriginError::InvalidUrl)?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(OriginError::InvalidUrl);
        }
        let host = match url.host() {
            Some(Host::Domain(domain)) => domain.trim_end_matches('.').to_ascii_lowercase(),
            Some(Host::Ipv4(address)) => address.to_string(),
            Some(Host::Ipv6(address)) => format!("[{address}]"),
            None => return Err(OriginError::InvalidHost),
        };
        let port = url.port_or_known_default().ok_or(OriginError::InvalidUrl)?;
        let candidate_origin = Self {
            scheme: url.scheme().to_owned(),
            canonical: String::new(),
            host,
            port,
        };
        if self.matches(&candidate_origin) {
            Ok(url)
        } else {
            Err(OriginError::InvalidHost)
        }
    }
}

impl fmt::Debug for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Origin")
            .field(&self.canonical)
            .finish()
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.canonical)
    }
}

impl FromStr for Origin {
    type Err = OriginError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<String> for Origin {
    type Error = OriginError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Origin> for String {
    fn from(value: Origin) -> Self {
        value.canonical
    }
}

fn host_with_port(host: &str, port: u16, scheme: &str) -> String {
    if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    }
}

fn root_www_pair(left: &str, right: &str) -> bool {
    let (root, prefixed) = if let Some(root) = left.strip_prefix("www.") {
        (root, right)
    } else if let Some(root) = right.strip_prefix("www.") {
        (root, left)
    } else {
        return false;
    };
    root == prefixed && has_public_suffix(root)
}

fn has_public_suffix(host: &str) -> bool {
    const PUBLIC_SUFFIXES: &[&str] = &[
        "com", "org", "net", "edu", "gov", "mil", "int", "io", "dev", "app", "co", "ai", "me",
        "info", "biz", "xyz", "uk", "de", "fr", "jp", "cn", "au", "ca", "us", "eu", "in", "br",
        "nl", "se", "no", "fi", "dk", "ch", "at", "be", "es", "it", "pl", "ru", "kr", "sg", "hk",
        "tw", "nz", "za", "mx", "ar", "cl", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au",
        "net.au", "org.au", "co.jp", "co.nz", "com.br", "com.cn", "com.hk", "com.sg", "com.tw",
        "com.mx", "com.ar", "com.tr", "co.kr", "co.in", "co.za", "co.il", "com.ua", "com.pl",
        "com.vn", "com.my", "com.ph", "co.id", "co.th", "com.pk", "com.eg", "com.ng", "co.ke",
        "com.co", "com.pe",
    ];
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for suffix in PUBLIC_SUFFIXES {
        let suffix_labels: Vec<&str> = suffix.split('.').collect();
        if labels.len() > suffix_labels.len()
            && labels[labels.len() - suffix_labels.len()..] == suffix_labels[..]
            && labels[..labels.len() - suffix_labels.len()]
                .iter()
                .all(|label| !label.is_empty())
        {
            return true;
        }
    }
    false
}
