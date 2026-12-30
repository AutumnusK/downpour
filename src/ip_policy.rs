//! IP address classification for resolved-address network policy.
//!
//! This module classifies addresses and validates complete resolver results
//! before a connector opens a socket. It is pure, deterministic, and performs
//! no DNS lookup or network I/O.
//!
//! Validating an address list here does not by itself prevent DNS rebinding.
//! The transport must connect to the exact socket addresses whose IP fields
//! passed this policy and must not resolve the host name again afterward.
//!
//! # Classification rules
//!
//! IPv4 addresses are globally routable unicast unless they belong to a
//! non-global range: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
//! `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`,
//! `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
//! `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, or `240.0.0.0/4`.
//! The last two cover multicast, reserved space, and limited broadcast.
//!
//! IPv6 addresses are globally routable unicast only within `2000::/3` and
//! outside `2001::/23`, `2001:db8::/32`, `2002::/16`, and `3fff::/20`.
//! The `2001::/23` exclusion includes IETF protocol assignments, Teredo,
//! benchmarking, ORCHID, and their related subranges.
//!
//! IPv4-embedded and transition forms are always disallowed, regardless of
//! the embedded IPv4 value. This includes IPv4-mapped (`::ffff:0:0/96`),
//! IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`), NAT64
//! (`64:ff9b::/96` and `64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo
//! (`2001::/32`). This policy does not unwrap embedded addresses.
//!
//! Exact loopback addresses are IPv4 `127.0.0.0/8` and IPv6 `::1`. They are
//! classified separately and rejected by the production policy. The explicit
//! test-only mode permits them in addition to globally routable addresses, but
//! never permits any other non-global address or an embedded loopback form.

#![allow(dead_code)]

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The network-policy classification of an IP address.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum IpAddressClass {
    /// A globally routable unicast address suitable for production use.
    GlobalUnicast,
    /// An exact loopback address: IPv4 `127.0.0.0/8` or IPv6 `::1`.
    Loopback,
    /// Any non-global, special-purpose, or embedded transition address.
    Disallowed,
}

/// Classifies an IP address without performing network I/O.
#[must_use]
pub(crate) fn classify_ip_address(address: IpAddr) -> IpAddressClass {
    match address {
        IpAddr::V4(address) => {
            if address.is_loopback() {
                IpAddressClass::Loopback
            } else if is_globally_routable_ipv4(address) {
                IpAddressClass::GlobalUnicast
            } else {
                IpAddressClass::Disallowed
            }
        }
        IpAddr::V6(address) => {
            if address.is_loopback() {
                IpAddressClass::Loopback
            } else if is_globally_routable_ipv6(address) {
                IpAddressClass::GlobalUnicast
            } else {
                IpAddressClass::Disallowed
            }
        }
    }
}

/// Returns `true` only for globally routable unicast addresses.
#[must_use]
pub(crate) fn is_globally_routable_unicast(address: IpAddr) -> bool {
    classify_ip_address(address) == IpAddressClass::GlobalUnicast
}

fn is_globally_routable_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    let first = octets[0];
    let second = octets[1];
    let third = octets[2];

    if first == 0 {
        // 0.0.0.0/8: this network.
        return false;
    }
    if first == 10 {
        // 10.0.0.0/8: private use.
        return false;
    }
    if first == 100 && (second & 0xc0) == 64 {
        // 100.64.0.0/10: shared address space.
        return false;
    }
    if first == 127 {
        // 127.0.0.0/8: loopback.
        return false;
    }
    if first == 169 && second == 254 {
        // 169.254.0.0/16: link-local.
        return false;
    }
    if first == 172 && (second & 0xf0) == 16 {
        // 172.16.0.0/12: private use.
        return false;
    }
    if first == 192 && second == 0 && third == 0 {
        // 192.0.0.0/24: IETF protocol assignments.
        return false;
    }
    if first == 192 && second == 0 && third == 2 {
        // 192.0.2.0/24: documentation.
        return false;
    }
    if first == 192 && second == 88 && third == 99 {
        // 192.88.99.0/24: deprecated 6to4 relay anycast.
        return false;
    }
    if first == 192 && second == 168 {
        // 192.168.0.0/16: private use.
        return false;
    }
    if first == 198 && (second & 0xfe) == 18 {
        // 198.18.0.0/15: benchmarking.
        return false;
    }
    if first == 198 && second == 51 && third == 100 {
        // 198.51.100.0/24: documentation.
        return false;
    }
    if first == 203 && second == 0 && third == 113 {
        // 203.0.113.0/24: documentation.
        return false;
    }
    if first >= 224 {
        // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, and limited broadcast.
        return false;
    }

    true
}

fn is_globally_routable_ipv6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    let first = segments[0];
    let second = segments[1];

    if (first & 0xe000) != 0x2000 {
        // Only 2000::/3 is allocated as global unicast. This excludes
        // unspecified, compatible, mapped, translated, NAT64, discard-only,
        // unique-local, link-local, site-local, and multicast prefixes.
        return false;
    }
    if first == 0x2001 && (second & 0xfe00) == 0 {
        // 2001::/23: IETF protocol assignments, including Teredo and
        // benchmarking subranges.
        return false;
    }
    if first == 0x2001 && second == 0x0db8 {
        // 2001:db8::/32: documentation.
        return false;
    }
    if first == 0x2002 {
        // 2002::/16: 6to4 transition addresses.
        return false;
    }
    if first == 0x3fff && (second & 0xf000) == 0 {
        // 3fff::/20: documentation.
        return false;
    }

    true
}

/// Policy for validating addresses returned by a resolver.
///
/// The default policy is [`IpAddressPolicy::production`]. It accepts only
/// globally routable unicast addresses. [`IpAddressPolicy::loopback_for_tests`]
/// additionally accepts exact loopback addresses for local integration tests.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(crate) struct IpAddressPolicy {
    allow_loopback_for_tests: bool,
}

impl IpAddressPolicy {
    /// Creates the production policy, which rejects all loopback addresses.
    #[must_use]
    pub(crate) const fn production() -> Self {
        Self {
            allow_loopback_for_tests: false,
        }
    }

    /// Creates a test-only policy that also permits exact loopback addresses.
    ///
    /// The permitted loopback forms are IPv4 `127.0.0.0/8` and IPv6 `::1`.
    /// Other non-global addresses remain rejected, including IPv4-mapped and
    /// IPv4-compatible forms of loopback addresses.
    #[must_use]
    pub(crate) const fn loopback_for_tests() -> Self {
        Self {
            allow_loopback_for_tests: true,
        }
    }

    /// Classifies one address using the same rules as this policy.
    #[must_use]
    pub(crate) fn classify(self, address: IpAddr) -> IpAddressClass {
        classify_ip_address(address)
    }

    /// Returns whether the policy permits an individual address.
    #[must_use]
    pub(crate) fn allows(self, address: IpAddr) -> bool {
        match self.classify(address) {
            IpAddressClass::GlobalUnicast => true,
            IpAddressClass::Loopback => self.allow_loopback_for_tests,
            IpAddressClass::Disallowed => false,
        }
    }

    /// Validates a complete resolved-address list.
    ///
    /// An empty list is rejected. Every address must be permitted by
    /// [`Self::allows`]; one disallowed address rejects the whole list.
    ///
    /// This method performs no DNS lookup. It does not prevent DNS rebinding
    /// on its own: the transport must connect to the validated addresses and
    /// must not resolve the host name again.
    ///
    /// # Errors
    ///
    /// Returns [`ResolvedAddressError::Empty`] when `addresses` is empty, or
    /// [`ResolvedAddressError::Disallowed`] when any address fails the policy.
    pub(crate) fn validate_resolved(
        self,
        addresses: &[IpAddr],
    ) -> Result<(), ResolvedAddressError> {
        if addresses.is_empty() {
            return Err(ResolvedAddressError::Empty);
        }
        if addresses
            .iter()
            .copied()
            .all(|address| self.allows(address))
        {
            Ok(())
        } else {
            Err(ResolvedAddressError::Disallowed)
        }
    }
}

/// A stable validation error for resolved IP address lists.
///
/// Errors carry no addresses, host names, or resolver details.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub(crate) enum ResolvedAddressError {
    /// The resolver returned no addresses.
    Empty,
    /// At least one resolved address is disallowed by the policy.
    Disallowed,
}

impl fmt::Display for ResolvedAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "resolved address list is empty",
            Self::Disallowed => "resolved address list contains a disallowed address",
        })
    }
}

impl std::error::Error for ResolvedAddressError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ip(input: &str) -> IpAddr {
        input
            .parse()
            .unwrap_or_else(|_| panic!("invalid test IP address: {input}"))
    }

    fn assert_classes(inputs: &[&str], expected: IpAddressClass) {
        for input in inputs {
            assert_eq!(classify_ip_address(parse_ip(input)), expected, "{input}");
        }
    }

    #[test]
    fn ipv4_public_and_neighboring_boundaries_are_global() {
        assert_classes(
            &[
                "1.0.0.0",
                "1.1.1.1",
                "8.8.8.8",
                "9.255.255.255",
                "11.0.0.0",
                "93.184.216.34",
                "100.63.255.255",
                "100.128.0.0",
                "126.255.255.255",
                "128.0.0.0",
                "169.253.255.255",
                "169.255.0.0",
                "172.15.255.255",
                "172.32.0.0",
                "191.255.255.255",
                "192.0.1.0",
                "192.0.1.255",
                "192.0.3.0",
                "192.88.98.255",
                "192.88.100.0",
                "192.167.255.255",
                "192.169.0.0",
                "198.17.255.255",
                "198.20.0.0",
                "198.51.99.255",
                "198.51.101.0",
                "203.0.112.255",
                "203.0.114.0",
                "223.255.255.255",
            ],
            IpAddressClass::GlobalUnicast,
        );
    }

    #[test]
    fn ipv4_non_global_ranges_are_disallowed() {
        assert_classes(
            &[
                "0.0.0.0",
                "0.255.255.255",
                "10.0.0.0",
                "10.255.255.255",
                "100.64.0.0",
                "100.127.255.255",
                "169.254.0.0",
                "169.254.255.255",
                "172.16.0.0",
                "172.31.255.255",
                "192.0.0.0",
                "192.0.0.255",
                "192.0.2.0",
                "192.0.2.255",
                "192.88.99.0",
                "192.88.99.255",
                "192.168.0.0",
                "192.168.255.255",
                "198.18.0.0",
                "198.19.255.255",
                "198.51.100.0",
                "198.51.100.255",
                "203.0.113.0",
                "203.0.113.255",
                "224.0.0.0",
                "239.255.255.255",
                "240.0.0.0",
                "255.255.255.255",
            ],
            IpAddressClass::Disallowed,
        );
    }

    #[test]
    fn ipv4_loopback_is_classified_separately() {
        assert_classes(
            &["127.0.0.0", "127.0.0.1", "127.255.255.255"],
            IpAddressClass::Loopback,
        );
    }

    #[test]
    fn ipv6_public_and_neighboring_boundaries_are_global() {
        assert_classes(
            &[
                "2000::1",
                "2001:0200::1",
                "2001:4860:4860::8888",
                "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
                "2001:db9::1",
                "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "2003::1",
                "2400:cb00:2048:1::c629:d7a2",
                "2606:4700:4700::1111",
                "2a00:1450:4001:081b::200e",
                "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "3fff:1000::1",
                "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ],
            IpAddressClass::GlobalUnicast,
        );
    }

    #[test]
    fn ipv6_outside_global_unicast_block_is_disallowed() {
        assert_classes(
            &[
                "::",
                "::2",
                "100::1",
                "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "4000::1",
                "5f00::1",
                "fc00::1",
                "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "fe80::1",
                "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "fec0::1",
                "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "ff00::1",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ],
            IpAddressClass::Disallowed,
        );
    }

    #[test]
    fn ipv6_ietf_documentation_and_6to4_ranges_are_disallowed() {
        assert_classes(
            &[
                "2001::",
                "2001:1::1",
                "2001:1::2",
                "2001:2::1",
                "2001:3::1",
                "2001:4:112::1",
                "2001:10::1",
                "2001:20::1",
                "2001:30::1",
                "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
                "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
                "2001:db8::",
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                "2002::1",
                "2002:0808:0808::1",
                "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "3fff::1",
                "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
            ],
            IpAddressClass::Disallowed,
        );
    }

    #[test]
    fn transition_and_embedded_ipv4_forms_are_disallowed() {
        assert_classes(
            &[
                "::8.8.8.8",
                "::127.0.0.1",
                "::10.0.0.1",
                "::ffff:8.8.8.8",
                "::ffff:127.0.0.1",
                "::ffff:10.0.0.1",
                "::ffff:169.254.1.1",
                "::ffff:0:8.8.8.8",
                "::ffff:0:127.0.0.1",
                "::ffff:0:10.0.0.1",
                "64:ff9b::8.8.8.8",
                "64:ff9b::10.0.0.1",
                "64:ff9b:1::8.8.8.8",
                "2002:0808:0808::1",
                "2002:0a00:0001::1",
                "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            ],
            IpAddressClass::Disallowed,
        );
    }

    #[test]
    fn ipv6_loopback_is_classified_separately() {
        assert_classes(&["::1"], IpAddressClass::Loopback);
    }

    #[test]
    fn global_predicate_matches_classification() {
        for input in [
            "1.1.1.1",
            "8.8.8.8",
            "127.0.0.1",
            "10.0.0.1",
            "2606:4700:4700::1111",
            "::1",
            "fe80::1",
            "2002:0808:0808::1",
        ] {
            let address = parse_ip(input);
            let expected = classify_ip_address(address) == IpAddressClass::GlobalUnicast;
            assert_eq!(is_globally_routable_unicast(address), expected, "{input}");
        }
    }

    #[test]
    fn production_policy_validates_public_lists() {
        let policy = IpAddressPolicy::production();
        let addresses = [parse_ip("8.8.8.8"), parse_ip("2606:4700:4700::1111")];

        assert_eq!(policy.classify(addresses[0]), IpAddressClass::GlobalUnicast);
        assert!(policy.allows(addresses[0]));
        assert!(policy.allows(addresses[1]));
        assert_eq!(policy.validate_resolved(&addresses), Ok(()));
    }

    #[test]
    fn production_policy_rejects_empty_and_non_global_addresses() {
        let policy = IpAddressPolicy::production();
        assert_eq!(
            policy.validate_resolved(&[]),
            Err(ResolvedAddressError::Empty)
        );

        for input in [
            "127.0.0.1",
            "127.255.255.255",
            "10.0.0.1",
            "169.254.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
        ] {
            let address = parse_ip(input);
            assert!(!policy.allows(address), "{input}");
            assert_eq!(
                policy.validate_resolved(&[address]),
                Err(ResolvedAddressError::Disallowed),
                "{input}"
            );
        }
    }

    #[test]
    fn mixed_resolved_lists_fail_if_any_address_fails() {
        let policy = IpAddressPolicy::production();
        let public_v4 = parse_ip("8.8.8.8");
        let public_v6 = parse_ip("2606:4700:4700::1111");

        for blocked in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fe80::1",
            "::ffff:8.8.8.8",
        ] {
            let blocked = parse_ip(blocked);
            assert_eq!(
                policy.validate_resolved(&[public_v4, blocked, public_v6]),
                Err(ResolvedAddressError::Disallowed)
            );
            assert_eq!(
                policy.validate_resolved(&[blocked, public_v6, public_v4]),
                Err(ResolvedAddressError::Disallowed)
            );
        }
    }

    #[test]
    fn test_loopback_mode_allows_exact_loopback_in_addition_to_global() {
        let policy = IpAddressPolicy::loopback_for_tests();
        let public_v4 = parse_ip("8.8.8.8");
        let public_v6 = parse_ip("2606:4700:4700::1111");

        for input in ["127.0.0.0", "127.0.0.1", "127.255.255.255", "::1"] {
            let loopback = parse_ip(input);
            assert!(policy.allows(loopback), "{input}");
            assert_eq!(policy.validate_resolved(&[loopback]), Ok(()), "{input}");
            assert_eq!(
                policy.validate_resolved(&[public_v4, loopback, public_v6]),
                Ok(()),
                "{input}"
            );
        }
    }

    #[test]
    fn test_loopback_mode_still_rejects_other_non_global_addresses() {
        let policy = IpAddressPolicy::loopback_for_tests();
        let public_v4 = parse_ip("8.8.8.8");
        let public_v6 = parse_ip("2606:4700:4700::1111");

        for input in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.0.1",
            "172.16.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "64:ff9b::127.0.0.1",
            "2001:db8::1",
            "2002:7f00:0001::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "ff00::1",
        ] {
            let address = parse_ip(input);
            assert!(!policy.allows(address), "{input}");
            assert_eq!(
                policy.validate_resolved(&[public_v4, address, public_v6]),
                Err(ResolvedAddressError::Disallowed),
                "{input}"
            );
        }
    }

    #[test]
    fn default_policy_matches_production_policy() {
        assert_eq!(IpAddressPolicy::default(), IpAddressPolicy::production());
        assert!(!IpAddressPolicy::default().allows(parse_ip("127.0.0.1")));
        assert!(IpAddressPolicy::default().allows(parse_ip("1.1.1.1")));
    }

    #[test]
    fn resolved_address_errors_are_stable_and_input_independent() {
        let empty = IpAddressPolicy::production()
            .validate_resolved(&[])
            .unwrap_err();
        assert_eq!(empty, ResolvedAddressError::Empty);
        assert_eq!(empty.to_string(), "resolved address list is empty");

        let disallowed = IpAddressPolicy::production()
            .validate_resolved(&[parse_ip("10.1.2.3")])
            .unwrap_err();
        assert_eq!(disallowed, ResolvedAddressError::Disallowed);
        assert_eq!(
            disallowed.to_string(),
            "resolved address list contains a disallowed address"
        );
        assert!(!disallowed.to_string().contains("10.1.2.3"));

        let _: &dyn std::error::Error = &disallowed;
    }
}
