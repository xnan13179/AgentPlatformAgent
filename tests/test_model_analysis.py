import json
import httpx
import pytest
from honeyagent.model_analysis import analyze_model

BODY = {'assets':[{'id':'a','ip':'192.0.2.1'}], 'links':[]}


def transport(parts, finish='stop', done=True):
    chunks = [{'choices':[{'delta':{'content':p},'finish_reason':None}]} for p in parts]
    chunks.append({'choices':[{'delta':{},'finish_reason':finish}]})
    text = ''.join('data: '+json.dumps(chunk)+'\n\n' for chunk in chunks) + ('data: [DONE]\n\n' if done else '')
    return httpx.MockTransport(lambda request: httpx.Response(200, text=text, headers={'content-type':'text/event-stream'}))


@pytest.fixture(autouse=True)
def config(monkeypatch):
    monkeypatch.setenv('SILICONFLOW_API_KEY', 'synthetic-placeholder')
    monkeypatch.setenv('SILICONFLOW_MODEL', 'fixture/model')


def test_streaming_model_validates_refs_and_publishes_incrementally():
    saved=[]
    parts=['观测 [A:a]：'+('仅说明提供的数据。'*40), '需要补充连接证据。']
    result=analyze_model(BODY,saved.append,transport=transport(parts))
    assert result==''.join(parts)
    assert len(saved)>=2
    assert saved[-1]==result


@pytest.mark.parametrize('parts,finish,done', [(['没有引用'],'stop',True),(['[A:invented]'],'stop',True),(['[A:a]'],'length',True),(['[A:a]'],'stop',False)])
def test_bad_or_incomplete_output_is_not_success(parts,finish,done):
    with pytest.raises(ValueError):
        analyze_model(BODY,lambda text:None,transport=transport(parts,finish,done))


def test_deadline_and_http_failures_propagate_to_retry_boundary():
    now=iter([0,0,21])
    with pytest.raises(ValueError):
        analyze_model(BODY,lambda text:None,transport=transport(['[A:a]']),clock=lambda:next(now))
    with pytest.raises(httpx.HTTPStatusError):
        analyze_model(BODY,lambda text:None,transport=httpx.MockTransport(lambda r:httpx.Response(429)))


def test_missing_newlines_cannot_create_unbounded_stream_buffer():
    with pytest.raises(ValueError):
        analyze_model(BODY,lambda text:None,transport=httpx.MockTransport(lambda r:httpx.Response(200,content=b'x'*(256*1024+1))))


def test_model_can_cite_address_and_forwarding_records_without_assets():
    body = {'assets': [], 'links': [], 'arp': [{'id': 'arp-1'}], 'fdb': [{'id': 'fdb-1'}]}
    text = '[L:arp-1] 记录地址映射，[L:fdb-1] 是转发表证据，需核对来源。'
    assert analyze_model(body, lambda _: None, transport=transport([text])) == text
