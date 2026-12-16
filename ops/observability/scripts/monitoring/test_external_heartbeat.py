from unittest.mock import patch

import external_heartbeat


def test_dead_man_ping_requires_all_alerting_targets():
    metrics = {
        "status": "success",
        "data": {"result": [
            {"metric": {"job": "prometheus"}, "value": [0, "1"]},
            {"metric": {"job": "alertmanager"}, "value": [0, "1"]},
        ]},
    }
    with patch.object(external_heartbeat, "_read_json", return_value=metrics):
        assert external_heartbeat.pipeline_healthy() is False


def test_dead_man_ping_withheld_after_notification_failure():
    targets = {
        "status": "success",
        "data": {"result": [
            {"metric": {"job": job}, "value": [0, "1"]}
            for job in external_heartbeat.JOBS
        ]},
    }
    failures = {"status": "success", "data": {"result": [{"value": [0, "1"]}]}}
    with patch.object(external_heartbeat, "_read_json", side_effect=[targets, failures]):
        assert external_heartbeat.pipeline_healthy() is False


def test_dead_man_ping_requires_https():
    with patch.object(external_heartbeat, "urlopen") as opener:
        try:
            external_heartbeat.ping("http://example.com/secret")
        except ValueError:
            pass
        else:
            assert False, "HTTP URL was accepted"
        opener.assert_not_called()
