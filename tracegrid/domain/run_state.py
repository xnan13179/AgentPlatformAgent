"""Execution state rules shared by commands and the HTTP snapshot."""


def retryable(run):
    return (run.get('status') == 'failed'
            and run.get('request', {}).get('mode') == 'network'
            and bool(run.get('plan', {}).get('steps')))
