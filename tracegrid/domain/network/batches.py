"""Scope-preserving execution units. Larger tasks never widen or silently shrink a CIDR."""
import ipaddress

HOST_BATCH_SIZE = 64
DISCOVERY_PREFIX = 25


def discovery_scopes(scope):
    network = ipaddress.ip_network(scope)
    return [str(part) for part in network.subnets(new_prefix=DISCOVERY_PREFIX)] if network.prefixlen < DISCOVERY_PREFIX else [str(network)]


def scanner_units(scope, ports=None):
    scopes = discovery_scopes(scope)
    batches = [ports[index:index + 32] for index in range(0, len(ports), 32)] if ports else [[]]
    return [{'target': None, 'ports': batch, 'scopes': scopes[index:index + 4]}
            for batch in batches for index in range(0, len(scopes), 4)]


def host_units(scope, ports):
    addresses = [str(ip) for ip in ipaddress.ip_network(scope).hosts()]
    # Preserve the old per-host unit format for existing small tasks and recovery.
    if len(addresses) <= HOST_BATCH_SIZE:
        return [{'target': address, 'ports': ports} for address in addresses]
    return [{'target': None, 'ports': ports, 'targets': addresses[index:index + HOST_BATCH_SIZE]}
            for index in range(0, len(addresses), HOST_BATCH_SIZE)]
