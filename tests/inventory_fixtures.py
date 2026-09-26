"""Synthetic documentation-range Windows table fixtures."""
ROWS = {
    'discovery': [{'interface': 7, 'ip': '192.0.2.10', 'prefix': 24, 'name': 'fixture NIC', 'mac': '02:11:22:33:44:10', 'state': 'Preferred'}],
    'services': [{'interface': 7, 'destination': '0.0.0.0/0', 'nextHop': '192.0.2.1', 'metric': 25}],
    'connections': [{'interface': 7, 'ip': '192.0.2.1', 'mac': '02:11:22:33:44:01', 'state': 'Stale'}],
}
