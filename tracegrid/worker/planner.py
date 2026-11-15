"""Collector-side plan injection; never contacts an AI provider."""


class CenterPlan:
    def __init__(self, choose_step=None):
        self.chooser = choose_step

    def plan(self, *_):
        raise ValueError('采集计划必须由控制中心派发')

    def choose_step(self, run_id):
        if not self.chooser:
            raise ValueError('未配置中心智能体决策通道')
        return self.chooser(run_id)


def executor_runtime(store, choose_step=None, **collectors):
    # Import here keeps the package import graph inspectable without executing any tools.
    from ..application.runtime import Runtime
    return Runtime(store, CenterPlan(choose_step), **collectors)
