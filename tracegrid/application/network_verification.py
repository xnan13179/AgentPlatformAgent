"""Close each clue with evidence-backed review status, separate from observed liveness."""
from .network_projection import inventory
from .operations import operation
from ..domain.evidence_view import evidence_view

LABELS = {'no_response': '复核未获响应', 'limited': '复核受限', 'not_checked': '缺少补充复核记录', 'responded': '已收到实际响应'}
DETAILS = {'no_response': '已执行补充协议探测，本次未收到响应；不能据此判定设备离线或不存在。',
           'limited': '补充探测存在工具不可用或执行错误，未能完整复核；不能据此判断在线状态。',
           'not_checked': '本任务未留下此地址的补充复核结果，不能标为已复核。',
           'responded': '补充探测收到了实际协议响应；仅表示本次可达。'}


def record_verification(run, result, ref, targets):
    assets = inventory(run)
    records = result.get('records', []) if result.get('profile') == 'response_verify-batch' else [result]
    by_address = {record['target']: record for record in records if record.get('target')}
    requested = set(targets)
    for asset in assets.values():
        if asset['ip'] not in requested:
            continue
        record = by_address.get(asset['ip'])
        state = (record or {}).get('verificationState', 'limited')
        if state not in LABELS or state == 'responded' and asset.get('observationState') != 'responded':
            state = 'limited'
        patch = {'id': asset['id'], 'verification': {'state': state, 'summary': DETAILS[state], 'evidence': ref}}
        if asset.get('observationState') == 'candidate':
            patch['groupKey'] = LABELS[state]
        item = operation(run, '资源线索复核 · ' + asset['ip'], DETAILS[state], change={'patch': patch}, evidence=ref)
        item['result'] = evidence_view('response_verify', result, focus=asset['ip'])


def candidate_targets(assets):
    """Recheck discovered candidate clues only; do not rescan every silent scope address."""
    return sorted({asset['ip'] for asset in assets
                   if asset.get('observationState') == 'candidate'
                   and asset.get('verification', {}).get('state') not in ('no_response', 'limited', 'responded')})


def close_unreviewed(run):
    missing = 0
    for asset in inventory(run).values():
        if asset.get('observationState') == 'candidate' and not asset.get('verification'):
            missing += 1
            operation(run, '资源线索复核缺口 · ' + asset['ip'], DETAILS['not_checked'],
                      change={'patch': {'id': asset['id'], 'groupKey': LABELS['not_checked'],
                              'verification': {'state': 'not_checked', 'summary': DETAILS['not_checked']}}})
        elif asset.get('observationState') == 'candidate' and asset.get('verification', {}).get('state') == 'not_checked':
            missing += 1
    return missing
