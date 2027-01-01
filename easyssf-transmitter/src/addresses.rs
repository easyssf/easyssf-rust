//! Whether a host is, or leads to, an address that is no public one: what keeps a transmitter
//! from calling into its own network when a receiver names the URL it is pushed to
//! (`SsfPushEndpointPolicy.publicAddressesOnly` of the Java library).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use url::{Host, Url};

/// The addresses of a host, none if it has none: what a transmitter that pushes to
/// [public addresses only](crate::SsfTransmitterSettings::public_push_endpoints_only) looks a
/// host up with, see [`SsfTransmitterBuilder::push_host_resolver`](crate::SsfTransmitterBuilder::push_host_resolver).
pub type SsfHostResolver = Arc<dyn Fn(&str) -> Vec<IpAddr> + Send + Sync>;

/// Whether an address is a public one. Not public are the loopback addresses, the private ones
/// (RFC 1918, and the unique local addresses of IPv6, RFC 4193), the link-local ones (RFC 3927
/// and RFC 4291, where the metadata services of cloud providers are), the site-local ones of
/// IPv6 (RFC 3879), the shared address space of RFC 6598, "this network" (RFC 1122, section
/// 3.2.1.3), the unspecified address and multicast addresses. An IPv4 address that is written as
/// an IPv6 address (`::ffff:10.0.0.1`, RFC 4291, section 2.5.5.2) is the IPv4 address.
pub fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => is_public_v4(mapped),
            None => is_public_v6(address),
        },
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_private()
        || address.is_multicast()
        // 0.0.0.0/8 is "this network", 100.64.0.0/10 the shared address space
        || first == 0
        || (first == 100 && second & 0xc0 == 64))
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let first = address.segments()[0];
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        // fe80::/10 link-local, fec0::/10 site-local
        || first & 0xffc0 == 0xfe80
        || first & 0xffc0 == 0xfec0
        // fc00::/7, the unique local addresses
        || first & 0xfe00 == 0xfc00)
}

/// Whether the host of the URL is, or leads to, an address that is not public. A host with
/// several addresses does if one of them does; a host that cannot be looked up does not: there
/// is nothing to call.
pub(crate) async fn leads_into_a_private_network(endpoint: &Url, resolver: Option<&SsfHostResolver>) -> bool {
    let addresses = match endpoint.host() {
        Some(Host::Ipv4(address)) => vec![IpAddr::V4(address)],
        Some(Host::Ipv6(address)) => vec![IpAddr::V6(address)],
        Some(Host::Domain(host)) => match resolver {
            Some(resolver) => resolver(host),
            // the port says nothing about the addresses
            None => match tokio::net::lookup_host((host, 0)).await {
                Ok(found) => found.map(|address| address.ip()).collect(),
                Err(_) => Vec::new(),
            },
        },
        None => Vec::new(),
    };
    addresses.into_iter().any(|address| !is_public_address(address))
}
