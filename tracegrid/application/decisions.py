"""A tool requires an explicit model action, locally or via the center."""
from ..domain.network.actions import eligible_steps
from ..domain.network.plan import SPECS
from .operations import operation


def select_step(store, assistant, ident, capabilities):
    if hasattr(assistant, 'choose_step'):
        return assistant.choose_step(ident)
    run = store.get(ident)
    try:
        ready = eligible_steps(run['plan'], run.get('stepResults', {}))
        value = assistant.decide(run, ready, capabilities, [], [])
        if not isinstance(value, dict) or set(value) != {'stepId', 'reason'} or not isinstance(value['reason'], str) or not value['reason'].strip():
            raise ValueError('无效 AI 决策')
        step = next(step for step in ready if step['id'] == value['stepId'])
    except Exception:
        store.update(ident, lambda value: value.update(status='paused', error='AI 决策未完成；下一项工具未执行，请恢复模型后继续。') if value['status'] == 'running' else None)
        return None
    if store.get(ident)['status'] != 'running':
        return None
    reason = value['reason'][:600]
    def record(value):
        value.setdefault('decisions', []).append({'stepId': step['id'], 'source': 'model', 'reason': reason})
        names = {item['id']: item.get('name', item['id']) for item in capabilities}
        operation(value, 'AI 决策 · ' + SPECS.get(step['tool'], ('', names.get(step['tool'], step['tool'])))[1], reason)
    store.update(ident, record)
    return step['id']
