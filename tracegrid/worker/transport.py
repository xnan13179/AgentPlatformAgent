import json
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class CenterTransport:
    def __init__(self, settings):
        settings.validate()
        self.settings = settings
        self.opener = urllib.request.build_opener(NoRedirect)

    def request(self, path, body, timeout=30):
        request = urllib.request.Request(self.settings.server_url + '/v1/agent/' + path,
            data=json.dumps(body, ensure_ascii=False).encode('utf-8'),
            headers={'Authorization': 'Bearer ' + self.settings.token, 'Content-Type': 'application/json'})
        with self.opener.open(request, timeout=timeout) as response:
            raw = response.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError('中心回复超过大小限制')
        return json.loads(raw)
