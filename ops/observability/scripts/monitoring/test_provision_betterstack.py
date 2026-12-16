from unittest.mock import patch

import provision_betterstack


def test_provision_stores_provider_urls_without_printing_them(capsys):
    def fake_api(_token, method, path, body=None):
        if method == "POST" and "/heartbeats" in path:
            return {"data": {"attributes": {"url": f"https://example.com/{body['name'].replace(' ', '-')}/secret"}}}
        if method == "POST" and "prometheus-integrations" in path:
            return {"data": {"attributes": {"webhook_url": "https://incidents.betterstack.com/api/v1/prometheus/webhook/secret"}}}
        return {"data": {}}

    with patch.object(provision_betterstack, "list_all", return_value=[]), patch.object(provision_betterstack, "api", side_effect=fake_api):
        values = provision_betterstack.provision({"BETTERSTACK_API_TOKEN": "private-token"})

    assert all(values[key].startswith("https://") for key in provision_betterstack.HEARTBEATS)
    assert "private-token" not in capsys.readouterr().out


def test_provision_requires_api_token_without_contacting_provider():
    with patch.object(provision_betterstack, "api") as api:
        try:
            provision_betterstack.provision({})
        except RuntimeError:
            pass
        else:
            assert False, "Missing token was accepted"
        api.assert_not_called()


def test_plan_restriction_preserves_created_heartbeats():
    def fake_api(_token, method, path, body=None):
        if method == "POST" and "/heartbeats" in path:
            return {"data": {"attributes": {"url": f"https://uptime.betterstack.com/api/v1/heartbeat/{body['name']}"}}}
        if method == "POST" and "prometheus-integrations" in path:
            raise RuntimeError("Better Stack POST /api/v2/prometheus-integrations returned HTTP 403")
        return {"data": {}}

    with patch.object(provision_betterstack, "list_all", return_value=[]), patch.object(provision_betterstack, "api", side_effect=fake_api):
        values = provision_betterstack.provision({"BETTERSTACK_API_TOKEN": "private-token"})

    assert all(values.get(key) for key in provision_betterstack.HEARTBEATS)
