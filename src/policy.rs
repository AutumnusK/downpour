//! Syntactic URL and origin policy.
//!
//! This module validates URL structure and compares origins against an exact
//! allowlist. It performs no DNS resolution and no network I/O. In
//! particular, syntax checks cannot defend against a hostname that resolves to
//! a non-public address, including through DNS rebinding. Callers must enforce
//! resolved-address restrictions at connection time.

use std::fmt;
use std::str::FromStr;

use url::{Host, ParseError, Url};

const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;
const MAX_HOST_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

const LOCAL_DOMAIN_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "lan",
    "home",
    "home.arpa",
    "corp",
    "intranet",
    "private",
];

/// A stable error returned by URL policy validation and configuration.
///
/// Errors never include the rejected URL, hostname, path, query, or credential
/// values.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum PolicyError {
    /// The input could not be parsed as an absolute URL.
    InvalidUrl,
    /// The URL contains a username or password.
    CredentialsNotAllowed,
    /// The URL contains a fragment.
    FragmentNotAllowed,
    /// The URL scheme is not permitted by the policy.
    UnsupportedScheme,
    /// The URL port is zero or otherwise invalid.
    InvalidPort,
    /// The host is an IPv4 or IPv6 literal.
    IpLiteralNotAllowed,
    /// The host is `localhost` or uses a local-only domain suffix.
    LocalHostNotAllowed,
    /// The host is not a valid multi-label domain name.
    InvalidHost,
    /// Only a loopback origin may be configured through the test-only helper.
    LoopbackRequired,
    /// The URL origin is not on the exact allowlist.
    OriginNotAllowed,
    /// The URL path does not satisfy the configured path prefix.
    PathNotAllowed,
    /// The URL contains a query string while queries are disabled.
    QueryNotAllowed,
    /// A policy requires at least one allowed origin.
    EmptyOriginAllowlist,
    /// The same normalized origin was added more than once.
    DuplicateOrigin,
    /// A configured path prefix is empty, relative, or not canonical.
    InvalidPathPrefix,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidUrl => "invalid URL",
            Self::CredentialsNotAllowed => "credentials are not allowed",
            Self::FragmentNotAllowed => "fragments are not allowed",
            Self::UnsupportedScheme => "scheme is not allowed",
            Self::InvalidPort => "invalid port",
            Self::IpLiteralNotAllowed => "IP literals are not allowed",
            Self::LocalHostNotAllowed => "local host names are not allowed",
            Self::InvalidHost => "invalid host name",
            Self::LoopbackRequired => "a loopback origin is required",
            Self::OriginNotAllowed => "origin is not allowed",
            Self::PathNotAllowed => "path is not allowed",
            Self::QueryNotAllowed => "query strings are not allowed",
            Self::EmptyOriginAllowlist => "origin allowlist is empty",
            Self::DuplicateOrigin => "duplicate origin in allowlist",
            Self::InvalidPathPrefix => "invalid path prefix",
        })
    }
}

impl std::error::Error for PolicyError {}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Scheme {
    Https,
    Http,
}

impl Scheme {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }

    const fn default_port(self) -> u16 {
        match self {
            Self::Https => HTTPS_PORT,
            Self::Http => HTTP_PORT,
        }
    }

    fn from_url(url: &Url, allow_loopback: bool) -> Result<Self, PolicyError> {
        match url.scheme() {
            "https" => Ok(Self::Https),
            "http" if allow_loopback => Ok(Self::Http),
            _ => Err(PolicyError::UnsupportedScheme),
        }
    }
}

/// A normalized URL origin consisting of scheme, host, and effective port.
///
/// Production origins use HTTPS and default to port 443. Host names are
/// lowercased, default ports are materialized, and explicit default ports are
/// removed. IP literals, local host names, credentials, fragments, and
/// non-HTTPS schemes are rejected by the production constructors.
///
/// Path and query components are ignored because they are not part of an
/// origin. Use [`UrlPolicy`] to constrain them during validation.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Origin {
    scheme: Scheme,
    host: String,
    port: u16,
    loopback_for_tests: bool,
}

impl Origin {
    /// Parses and normalizes a production HTTPS origin.
    ///
    /// The input must be an absolute URL. Credentials, fragments, non-HTTPS
    /// schemes, IP literals, local host names, invalid host labels, and invalid
    /// ports are rejected.
    pub fn parse(input: &str) -> Result<Self, PolicyError> {
        let url = parse_url(input)?;
        Self::from_url(&url)
    }

    /// Extracts and normalizes a production HTTPS origin from a parsed URL.
    pub fn from_url(url: &Url) -> Result<Self, PolicyError> {
        Self::from_url_with_mode(url, false)
    }

    /// Parses and normalizes a test-only loopback origin.
    ///
    /// This constructor is intended for local integration tests only. It
    /// accepts `localhost`, `127.0.0.0/8`, and `::1`, with either HTTP or HTTPS.
    /// It still rejects credentials, fragments, non-loopback hosts, and other
    /// IP literals. Production code should use [`Origin::parse`].
    pub fn parse_loopback_for_tests(input: &str) -> Result<Self, PolicyError> {
        let url = parse_url(input)?;
        Self::from_url_loopback_for_tests(&url)
    }

    /// Extracts a test-only loopback origin from a parsed URL.
    ///
    /// See [`Origin::parse_loopback_for_tests`] for the accepted subset.
    pub fn from_url_loopback_for_tests(url: &Url) -> Result<Self, PolicyError> {
        let origin = Self::from_url_with_mode(url, true)?;
        if origin.loopback_for_tests {
            Ok(origin)
        } else {
            Err(PolicyError::LoopbackRequired)
        }
    }

    /// Returns the normalized lowercase scheme.
    #[must_use]
    pub fn scheme(&self) -> &str {
        self.scheme.as_str()
    }

    /// Returns the normalized lowercase host.
    ///
    /// IPv6 hosts are returned without enclosing brackets.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the effective port.
    ///
    /// HTTPS origins default to 443. Test-only HTTP loopback origins default
    /// to 80.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns whether this origin was created for test-only loopback use.
    #[must_use]
    pub fn is_loopback_for_tests(&self) -> bool {
        self.loopback_for_tests
    }

    fn from_url_with_mode(url: &Url, allow_loopback: bool) -> Result<Self, PolicyError> {
        reject_credentials_and_fragment(url)?;

        let scheme = Scheme::from_url(url, allow_loopback)?;
        let host = url.host().ok_or(PolicyError::InvalidHost)?;
        let (host, loopback_for_tests) = normalize_host(host, allow_loopback)?;

        if scheme == Scheme::Http && !loopback_for_tests {
            return Err(PolicyError::UnsupportedScheme);
        }

        let port = match url.port() {
            Some(0) => return Err(PolicyError::InvalidPort),
            Some(port) => port,
            None => scheme.default_port(),
        };

        Ok(Self {
            scheme,
            host,
            port,
            loopback_for_tests,
        })
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}://", self.scheme.as_str())?;
        if self.host.contains(':') {
            write!(formatter, "[{}]", self.host)?;
        } else {
            formatter.write_str(&self.host)?;
        }
        if self.port != self.scheme.default_port() {
            write!(formatter, ":{}", self.port)?;
        }
        Ok(())
    }
}

impl FromStr for Origin {
    type Err = PolicyError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}
/// A syntactic URL policy backed by an exact origin allowlist.
///
/// Each allowed origin may carry an optional path prefix. Query strings are
/// rejected by default. Loopback origins are accepted only when they were
/// explicitly created through [`Origin::parse_loopback_for_tests`] or
/// [`UrlPolicyBuilder::allow_loopback_for_tests`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UrlPolicy {
    origins: Vec<OriginRule>,
    allow_query: bool,
    allows_loopback_for_tests: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OriginRule {
    origin: Origin,
    path_prefix: Option<String>,
}

impl UrlPolicy {
    /// Builds a policy from an explicit list of production origins.
    ///
    /// Query strings are rejected. Paths are unrestricted. The list must be
    /// non-empty and must not contain duplicate normalized origins.
    pub fn new<I>(origins: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = Origin>,
    {
        let mut builder = Self::builder();
        for origin in origins {
            builder = builder.allow_origin(origin);
        }
        builder.build()
    }

    /// Returns a builder for a validated URL policy.
    pub fn builder() -> UrlPolicyBuilder {
        UrlPolicyBuilder::new()
    }

    /// Returns whether query strings are allowed.
    #[must_use]
    pub fn allows_query(&self) -> bool {
        self.allow_query
    }

    /// Returns whether a test-only loopback origin is enabled.
    #[must_use]
    pub fn allows_loopback_for_tests(&self) -> bool {
        self.allows_loopback_for_tests
    }

    /// Iterates over the allowed origins in configuration order.
    pub fn origins(&self) -> impl Iterator<Item = &Origin> {
        self.origins.iter().map(|rule| &rule.origin)
    }

    /// Validates a parsed URL against this policy.
    ///
    /// Validation rejects credentials and fragments, normalizes the URL
    /// origin, checks exact allowlist membership, then applies the query and
    /// path-prefix constraints for the matched origin.
    pub fn validate(&self, url: &Url) -> Result<(), PolicyError> {
        let origin = Origin::from_url_with_mode(url, self.allows_loopback_for_tests)?;
        let rule = self
            .origins
            .iter()
            .find(|rule| rule.origin == origin)
            .ok_or(PolicyError::OriginNotAllowed)?;

        if url.query().is_some() && !self.allow_query {
            return Err(PolicyError::QueryNotAllowed);
        }

        if let Some(prefix) = &rule.path_prefix {
            if !path_matches_prefix(url.path(), prefix) {
                return Err(PolicyError::PathNotAllowed);
            }
        }

        Ok(())
    }
}

/// Builder for [`UrlPolicy`].
///
/// Configuration errors are checked as methods are called or when [`build`]
/// is invoked. Origins are matched exactly; no wildcard syntax exists.
///
/// [`build`]: UrlPolicyBuilder::build
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[must_use]
pub struct UrlPolicyBuilder {
    origins: Vec<OriginRule>,
    allow_query: bool,
}

impl UrlPolicyBuilder {
    /// Creates an empty builder with queries disabled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an origin with no path-prefix restriction.
    pub fn allow_origin(mut self, origin: Origin) -> Self {
        self.origins.push(OriginRule {
            origin,
            path_prefix: None,
        });
        self
    }

    /// Parses a production HTTPS origin and adds it to the allowlist.
    pub fn allow_origin_str(self, input: &str) -> Result<Self, PolicyError> {
        let origin = Origin::parse(input)?;
        Ok(self.allow_origin(origin))
    }

    /// Adds an origin restricted to a canonical absolute path prefix.
    ///
    /// Prefix matching is segment-aware. For example, `/releases` matches
    /// `/releases` and `/releases/file`, but not `/releases-archive`. A prefix
    /// ending in `/` matches only paths beginning with that exact slash.
    /// Queries and fragments are not permitted in the prefix.
    pub fn allow_origin_with_path_prefix(
        mut self,
        origin: Origin,
        prefix: &str,
    ) -> Result<Self, PolicyError> {
        let path_prefix = normalize_path_prefix(prefix)?;
        self.origins.push(OriginRule {
            origin,
            path_prefix: Some(path_prefix),
        });
        Ok(self)
    }

    /// Explicitly allows one exact test-only loopback origin.
    ///
    /// The URL must be an HTTP or HTTPS loopback URL using `localhost`,
    /// `127.0.0.0/8`, or `::1`. Other loopback ports and host names remain
    /// rejected unless added separately.
    pub fn allow_loopback_for_tests(self, input: &str) -> Result<Self, PolicyError> {
        let origin = Origin::parse_loopback_for_tests(input)?;
        Ok(self.allow_origin(origin))
    }

    /// Enables or disables query strings for every allowed origin.
    ///
    /// Queries are disabled by default.
    pub fn allow_query(mut self, allow: bool) -> Self {
        self.allow_query = allow;
        self
    }

    /// Validates and constructs the policy.
    ///
    /// Returns [`PolicyError::EmptyOriginAllowlist`] when no origins were
    /// configured and [`PolicyError::DuplicateOrigin`] when two entries
    /// normalize to the same origin.
    pub fn build(self) -> Result<UrlPolicy, PolicyError> {
        if self.origins.is_empty() {
            return Err(PolicyError::EmptyOriginAllowlist);
        }

        for (index, rule) in self.origins.iter().enumerate() {
            if self.origins[..index]
                .iter()
                .any(|previous| previous.origin == rule.origin)
            {
                return Err(PolicyError::DuplicateOrigin);
            }
        }

        let allows_loopback_for_tests = self
            .origins
            .iter()
            .any(|rule| rule.origin.loopback_for_tests);

        Ok(UrlPolicy {
            origins: self.origins,
            allow_query: self.allow_query,
            allows_loopback_for_tests,
        })
    }
}

fn parse_url(input: &str) -> Result<Url, PolicyError> {
    Url::parse(input).map_err(|error| match error {
        ParseError::InvalidPort => PolicyError::InvalidPort,
        ParseError::EmptyHost
        | ParseError::IdnaError
        | ParseError::InvalidIpv4Address
        | ParseError::InvalidIpv6Address
        | ParseError::InvalidDomainCharacter => PolicyError::InvalidHost,
        _ => PolicyError::InvalidUrl,
    })
}

fn reject_credentials_and_fragment(url: &Url) -> Result<(), PolicyError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(PolicyError::CredentialsNotAllowed);
    }
    if url.fragment().is_some() {
        return Err(PolicyError::FragmentNotAllowed);
    }
    Ok(())
}

fn normalize_host(host: Host<&str>, allow_loopback: bool) -> Result<(String, bool), PolicyError> {
    match host {
        Host::Ipv4(address) => {
            if allow_loopback && address.is_loopback() {
                Ok((address.to_string(), true))
            } else {
                Err(PolicyError::IpLiteralNotAllowed)
            }
        }
        Host::Ipv6(address) => {
            if allow_loopback && address.is_loopback() {
                Ok((address.to_string(), true))
            } else {
                Err(PolicyError::IpLiteralNotAllowed)
            }
        }
        Host::Domain(domain) => {
            let domain = domain.to_ascii_lowercase();
            if is_local_host(&domain) {
                if allow_loopback && domain == "localhost" {
                    Ok((domain, true))
                } else {
                    Err(PolicyError::LocalHostNotAllowed)
                }
            } else {
                validate_domain(&domain)?;
                Ok((domain, false))
            }
        }
    }
}

fn is_local_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    LOCAL_DOMAIN_SUFFIXES.iter().any(|suffix| {
        host == *suffix
            || host
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn validate_domain(host: &str) -> Result<(), PolicyError> {
    if host.is_empty()
        || host.len() > MAX_HOST_LEN
        || !host.is_ascii()
        || host.starts_with('.')
        || host.ends_with('.')
    {
        return Err(PolicyError::InvalidHost);
    }

    let mut label_count = 0;
    for label in host.split('.') {
        label_count += 1;
        if label.is_empty()
            || label.len() > MAX_LABEL_LEN
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(PolicyError::InvalidHost);
        }
    }

    if label_count < 2 {
        return Err(PolicyError::InvalidHost);
    }

    Ok(())
}

fn normalize_path_prefix(prefix: &str) -> Result<String, PolicyError> {
    if prefix.is_empty() || !prefix.starts_with('/') {
        return Err(PolicyError::InvalidPathPrefix);
    }
    if !has_valid_percent_escapes(prefix) {
        return Err(PolicyError::InvalidPathPrefix);
    }

    let candidate = format!("https://policy.invalid{prefix}");
    let parsed = Url::parse(&candidate).map_err(|_| PolicyError::InvalidPathPrefix)?;
    if parsed.host_str() != Some("policy.invalid")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.path() != prefix
    {
        return Err(PolicyError::InvalidPathPrefix);
    }

    Ok(prefix.to_owned())
}

fn has_valid_percent_escapes(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    match path.strip_prefix(prefix) {
        Some(_) if prefix.ends_with('/') => true,
        Some(remainder) => remainder.starts_with('/'),
        None => false,
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Url {
        Url::parse(input).expect("test URL must parse")
    }

    fn policy_with(origin: &str) -> UrlPolicy {
        UrlPolicy::new([Origin::parse(origin).expect("test origin must parse")])
            .expect("test policy must build")
    }

    #[test]
    fn parses_and_normalizes_production_origin() {
        let origin = Origin::parse("HTTPS://CDN.Example.COM:443/download?token=ignored").unwrap();

        assert_eq!(origin.scheme(), "https");
        assert_eq!(origin.host(), "cdn.example.com");
        assert_eq!(origin.port(), 443);
        assert_eq!(origin.to_string(), "https://cdn.example.com");
        assert!(!origin.is_loopback_for_tests());
    }

    #[test]
    fn preserves_non_default_port_and_normalizes_default_port() {
        let custom = Origin::parse("https://example.com:8443").unwrap();
        assert_eq!(custom.port(), 8443);
        assert_eq!(custom.to_string(), "https://example.com:8443");

        let default = Origin::parse("https://example.com:443").unwrap();
        assert_eq!(default.port(), 443);
        assert_eq!(default, Origin::parse("https://example.com").unwrap());
    }

    #[test]
    fn origin_implements_from_str() {
        let origin: Origin = "https://example.com".parse().unwrap();
        assert_eq!(origin.host(), "example.com");
    }

    #[test]
    fn rejects_production_ipv4_and_ipv6_literals() {
        let cases = [
            "https://127.0.0.1",
            "https://192.0.2.1",
            "https://2130706433",
            "https://[::1]",
            "https://[2001:db8::1]",
            "https://[::ffff:127.0.0.1]",
        ];

        for input in cases {
            assert_eq!(
                Origin::parse(input),
                Err(PolicyError::IpLiteralNotAllowed),
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_localhost_and_local_only_suffixes() {
        let cases = [
            "https://localhost",
            "https://app.localhost",
            "https://printer.local",
            "https://api.internal",
            "https://router.lan",
            "https://nas.home",
            "https://device.home.arpa",
            "https://service.corp",
            "https://ci.intranet",
            "https://store.private",
        ];

        for input in cases {
            assert_eq!(
                Origin::parse(input),
                Err(PolicyError::LocalHostNotAllowed),
                "{input}"
            );
        }
    }

    #[test]
    fn allows_public_names_that_merely_contain_local_words() {
        for input in [
            "https://localhost.example.com",
            "https://notlocal.example.com",
            "https://corp.example.com",
        ] {
            assert!(Origin::parse(input).is_ok(), "{input}");
        }
    }

    #[test]
    fn rejects_credentials() {
        for input in [
            "https://user@example.com",
            "https://user:password@example.com",
            "https://:password@example.com",
        ] {
            assert_eq!(
                Origin::parse(input),
                Err(PolicyError::CredentialsNotAllowed),
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_fragments() {
        for input in ["https://example.com/file#part", "https://example.com/#"] {
            assert_eq!(
                Origin::parse(input),
                Err(PolicyError::FragmentNotAllowed),
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_invalid_ports() {
        for input in [
            "https://example.com:0",
            "https://example.com:65536",
            "https://example.com:not-a-port",
        ] {
            assert_eq!(
                Origin::parse(input),
                Err(PolicyError::InvalidPort),
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_non_https_schemes() {
        for input in [
            "http://example.com",
            "ftp://example.com",
            "file:///tmp/file",
            "javascript:alert(1)",
        ] {
            assert_eq!(
                Origin::parse(input),
                Err(PolicyError::UnsupportedScheme),
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_malformed_host_labels() {
        let long_label = "a".repeat(64);
        let cases = [
            "https://example.com.".to_owned(),
            "https://-example.com".to_owned(),
            "https://example-.com".to_owned(),
            "https://exa_mple.com".to_owned(),
            "https://a..example.com".to_owned(),
            "https://example".to_owned(),
            "https://example.123".to_owned(),
            format!("https://{long_label}.com"),
        ];

        for input in cases {
            assert_eq!(
                Origin::parse(&input),
                Err(PolicyError::InvalidHost),
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_invalid_urls() {
        assert_eq!(Origin::parse("not a url"), Err(PolicyError::InvalidUrl));
        assert_eq!(Origin::parse("/relative"), Err(PolicyError::InvalidUrl));
    }

    #[test]
    fn allows_only_exact_origin_members() {
        let policy = policy_with("https://cdn.example.com");

        assert_eq!(
            policy.validate(&parse("https://cdn.example.com/file")),
            Ok(())
        );
        assert_eq!(
            policy.validate(&parse("https://sub.cdn.example.com/file")),
            Err(PolicyError::OriginNotAllowed)
        );
        assert_eq!(
            policy.validate(&parse("https://cdn.example.com:8443/file")),
            Err(PolicyError::OriginNotAllowed)
        );
        assert_eq!(
            policy.validate(&parse("https://cdn.example.org/file")),
            Err(PolicyError::OriginNotAllowed)
        );
    }

    #[test]
    fn origin_comparison_is_case_and_default_port_normalized() {
        let policy = policy_with("https://cdn.example.com:443");
        assert_eq!(
            policy.validate(&parse("https://CDN.EXAMPLE.COM:443/file")),
            Ok(())
        );
    }

    #[test]
    fn denied_origin_is_reported_before_path_or_query_constraints() {
        let policy = UrlPolicy::builder()
            .allow_origin_with_path_prefix(
                Origin::parse("https://cdn.example.com").unwrap(),
                "/files",
            )
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(
            policy.validate(&parse("https://other.example.com/files?q=1")),
            Err(PolicyError::OriginNotAllowed)
        );
    }

    #[test]
    fn validates_path_prefixes_with_segment_boundaries() {
        let policy = UrlPolicy::builder()
            .allow_origin_with_path_prefix(
                Origin::parse("https://cdn.example.com").unwrap(),
                "/releases",
            )
            .unwrap()
            .build()
            .unwrap();

        for allowed in [
            "https://cdn.example.com/releases",
            "https://cdn.example.com/releases/",
            "https://cdn.example.com/releases/2026/asset.bin",
        ] {
            assert_eq!(policy.validate(&parse(allowed)), Ok(()), "{allowed}");
        }

        for denied in [
            "https://cdn.example.com/",
            "https://cdn.example.com/release",
            "https://cdn.example.com/releases-archive",
            "https://cdn.example.com/releases2/file",
        ] {
            assert_eq!(
                policy.validate(&parse(denied)),
                Err(PolicyError::PathNotAllowed),
                "{denied}"
            );
        }
    }

    #[test]
    fn trailing_slash_prefix_requires_the_slash() {
        let policy = UrlPolicy::builder()
            .allow_origin_with_path_prefix(
                Origin::parse("https://cdn.example.com").unwrap(),
                "/releases/",
            )
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(
            policy.validate(&parse("https://cdn.example.com/releases/")),
            Ok(())
        );
        assert_eq!(
            policy.validate(&parse("https://cdn.example.com/releases/a")),
            Ok(())
        );
        assert_eq!(
            policy.validate(&parse("https://cdn.example.com/releases")),
            Err(PolicyError::PathNotAllowed)
        );
    }

    #[test]
    fn rejects_noncanonical_path_prefixes() {
        let origin = Origin::parse("https://cdn.example.com").unwrap();

        for prefix in [
            "",
            "releases",
            "/releases?download=1",
            "/releases#part",
            "/releases/../other",
            "/with space",
            "/back\\slash",
            "/percent%zz",
        ] {
            assert_eq!(
                UrlPolicy::builder().allow_origin_with_path_prefix(origin.clone(), prefix),
                Err(PolicyError::InvalidPathPrefix),
                "{prefix:?}"
            );
        }
    }

    #[test]
    fn query_strings_are_disabled_by_default() {
        let policy = policy_with("https://cdn.example.com");

        assert_eq!(
            policy.validate(&parse("https://cdn.example.com/file")),
            Ok(())
        );
        assert_eq!(
            policy.validate(&parse("https://cdn.example.com/file?download=1")),
            Err(PolicyError::QueryNotAllowed)
        );
        assert_eq!(
            policy.validate(&parse("https://cdn.example.com/file?")),
            Err(PolicyError::QueryNotAllowed)
        );
        assert!(!policy.allows_query());
    }

    #[test]
    fn queries_can_be_enabled_explicitly() {
        let policy = UrlPolicy::builder()
            .allow_origin(Origin::parse("https://cdn.example.com").unwrap())
            .allow_query(true)
            .build()
            .unwrap();

        assert_eq!(
            policy.validate(&parse("https://cdn.example.com/file?download=1")),
            Ok(())
        );
        assert!(policy.allows_query());
    }

    #[test]
    fn validates_credentials_and_fragments_before_origin_matching() {
        let policy = policy_with("https://cdn.example.com");

        assert_eq!(
            policy.validate(&parse("https://user:secret@cdn.example.com/file")),
            Err(PolicyError::CredentialsNotAllowed)
        );
        assert_eq!(
            policy.validate(&parse("https://other.example.com/file#fragment")),
            Err(PolicyError::FragmentNotAllowed)
        );
    }

    #[test]
    fn rejects_empty_and_duplicate_allowlists() {
        assert_eq!(
            UrlPolicy::builder().build(),
            Err(PolicyError::EmptyOriginAllowlist)
        );
        assert_eq!(UrlPolicy::new([]), Err(PolicyError::EmptyOriginAllowlist));

        let first = Origin::parse("https://cdn.example.com").unwrap();
        let duplicate = Origin::parse("HTTPS://CDN.EXAMPLE.COM:443").unwrap();

        assert_eq!(
            UrlPolicy::new([first, duplicate]),
            Err(PolicyError::DuplicateOrigin)
        );
    }
    #[test]
    fn allow_origin_str_parses_production_origins() {
        let policy = UrlPolicy::builder()
            .allow_origin_str("https://cdn.example.com")
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(
            policy.validate(&parse("https://cdn.example.com/file")),
            Ok(())
        );
        assert_eq!(
            policy.validate(&parse("https://localhost/file")),
            Err(PolicyError::LocalHostNotAllowed)
        );
    }

    #[test]
    fn production_policy_rejects_loopback_urls() {
        let policy = policy_with("https://cdn.example.com");

        assert_eq!(
            policy.validate(&parse("http://127.0.0.1:8080/file")),
            Err(PolicyError::UnsupportedScheme)
        );
        assert_eq!(
            policy.validate(&parse("https://127.0.0.1/file")),
            Err(PolicyError::IpLiteralNotAllowed)
        );
        assert_eq!(
            policy.validate(&parse("https://localhost/file")),
            Err(PolicyError::LocalHostNotAllowed)
        );
        assert_eq!(
            policy.validate(&parse("http://localhost:8080/file")),
            Err(PolicyError::UnsupportedScheme)
        );
    }

    #[test]
    fn loopback_test_origins_support_http_and_https() {
        let ipv4 = Origin::parse_loopback_for_tests("HTTP://127.0.0.1:8080/path").unwrap();
        assert_eq!(ipv4.scheme(), "http");
        assert_eq!(ipv4.host(), "127.0.0.1");
        assert_eq!(ipv4.port(), 8080);
        assert!(ipv4.is_loopback_for_tests());
        assert_eq!(ipv4.to_string(), "http://127.0.0.1:8080");

        let ipv6 = Origin::parse_loopback_for_tests("https://[::1]:9443").unwrap();
        assert_eq!(ipv6.scheme(), "https");
        assert_eq!(ipv6.host(), "::1");
        assert_eq!(ipv6.port(), 9443);
        assert_eq!(ipv6.to_string(), "https://[::1]:9443");

        let localhost = Origin::parse_loopback_for_tests("http://localhost").unwrap();
        assert_eq!(localhost.port(), 80);
        assert_eq!(localhost.to_string(), "http://localhost");
    }

    #[test]
    fn loopback_helper_rejects_non_loopback_and_local_suffix_hosts() {
        assert_eq!(
            Origin::parse_loopback_for_tests("https://example.com"),
            Err(PolicyError::LoopbackRequired)
        );
        assert_eq!(
            Origin::parse_loopback_for_tests("https://192.0.2.1"),
            Err(PolicyError::IpLiteralNotAllowed)
        );
        assert_eq!(
            Origin::parse_loopback_for_tests("http://printer.local"),
            Err(PolicyError::LocalHostNotAllowed)
        );
        assert_eq!(
            Origin::parse_loopback_for_tests("ftp://localhost"),
            Err(PolicyError::UnsupportedScheme)
        );
        assert_eq!(
            Origin::parse_loopback_for_tests("http://user@localhost:8080"),
            Err(PolicyError::CredentialsNotAllowed)
        );
        assert_eq!(
            Origin::parse_loopback_for_tests("http://localhost:8080/#"),
            Err(PolicyError::FragmentNotAllowed)
        );
    }

    #[test]
    fn test_policy_allows_only_explicit_loopback_origin() {
        let policy = UrlPolicy::builder()
            .allow_loopback_for_tests("http://127.0.0.1:8080")
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(
            policy.validate(&parse("http://127.0.0.1:8080/file")),
            Ok(())
        );
        assert_eq!(
            policy.validate(&parse("http://127.0.0.1:8081/file")),
            Err(PolicyError::OriginNotAllowed)
        );
        assert_eq!(
            policy.validate(&parse("http://localhost:8080/file")),
            Err(PolicyError::OriginNotAllowed)
        );
        assert_eq!(
            policy.validate(&parse("http://example.com:8080/file")),
            Err(PolicyError::UnsupportedScheme)
        );
        assert!(policy.allows_loopback_for_tests());
    }

    #[test]
    fn test_policy_supports_localhost_and_ipv6_exact_origins() {
        let policy = UrlPolicy::builder()
            .allow_loopback_for_tests("http://localhost:3000")
            .unwrap()
            .allow_loopback_for_tests("http://[::1]:9000")
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(policy.validate(&parse("http://localhost:3000/api")), Ok(()));
        assert_eq!(policy.validate(&parse("http://[::1]:9000/api")), Ok(()));
        assert_eq!(
            policy.validate(&parse("http://[::1]:9001/api")),
            Err(PolicyError::OriginNotAllowed)
        );
    }

    #[test]
    fn test_loopback_origins_support_path_prefixes() {
        let policy = UrlPolicy::builder()
            .allow_origin_with_path_prefix(
                Origin::parse_loopback_for_tests("http://127.0.0.1:8080").unwrap(),
                "/api",
            )
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(
            policy.validate(&parse("http://127.0.0.1:8080/api/file")),
            Ok(())
        );
        assert_eq!(
            policy.validate(&parse("http://127.0.0.1:8080/other")),
            Err(PolicyError::PathNotAllowed)
        );
    }

    #[test]
    fn policy_errors_do_not_expose_input_details() {
        let error = Origin::parse("https://user:topsecret@example.com").unwrap_err();
        let rendered = error.to_string();

        assert!(!rendered.contains("example.com"));
        assert!(!rendered.contains("topsecret"));
        assert_eq!(rendered, "credentials are not allowed");
    }

    #[test]
    fn allow_origin_with_path_prefix_reports_invalid_prefix() {
        let origin = Origin::parse("https://cdn.example.com").unwrap();
        assert_eq!(
            UrlPolicy::builder().allow_origin_with_path_prefix(origin, "relative"),
            Err(PolicyError::InvalidPathPrefix)
        );
    }
}
