import hashlib
import hmac
import json
import os
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError

from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.core.exceptions import (
    PermanentCommunicationError, TransientCommunicationError,
)
from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
from pesaguard_backend_pipeline.communications.providers.reawap import (
    ReawapWhatsAppProvider, parse_reawap_webhook,
)

NUMBER = "fixture_number"
NOW = 1_796_109_903
SECRET = "fixture-only-webhook-secret"
KEY = "rw_live_fixtureOnly"
RECIPIENT = "+254712345678"


def make_request(**kwargs):
    return NotificationRequest(**{
        "tenant_id": "fixture-tenant",
        "channel": CommunicationChannel.WHATSAPP,
        "recipient": RECIPIENT,
        "message": "A payment record needs review. Open PesaGuard.",
        "idempotency_key": "message:fixture.1",
        **kwargs,
    })


def sign(raw, now=NOW):
    raw_ts = str(now).encode("ascii")
    signature = hmac.new(SECRET.encode(), raw_ts + b"." + raw, hashlib.sha256).hexdigest()
    return f"t={now},v1={signature}"


def webhook_event(kind="delivered"):
    return {
        "id": "evt_fixture",
        "type": f"message.{kind}",
        "numberId": NUMBER,
        "data": {
            "id": "msg_fixture", "status": kind, "direction": "outbound",
            "to": RECIPIENT[1:], "type": "text", "text": "not retained",
        },
    }


class ReawapSendTest(unittest.TestCase):
    def setUp(self):
        self.http = Mock()
        self.provider = ReawapWhatsAppProvider(KEY, expected_number_id=NUMBER, http=self.http)

    def test_send_uses_fixed_origin_and_stable_key_and_redacts_response(self):
        self.http.return_value = (202, json.dumps({
            "id": "msg_fixture", "numberId": NUMBER, "status": "queued", "to": RECIPIENT, "text": "private",
        }).encode())
        with patch.dict(os.environ, {"PESAGUARD_EMAIL_RECIPIENT_OVERRIDE": "fixture@example.test"}):
            sent = self.provider.send(make_request())
        request, timeout = self.http.call_args.args
        self.assertEqual((request.full_url, request.get_method(), timeout), ("https://reawap.com/api/v1/messages", "POST", 8.0))
        self.assertEqual(request.get_header("Authorization"), "Bearer " + KEY)
        self.assertEqual(request.get_header("Idempotency-key"), "message:fixture.1")
        self.assertEqual(json.loads(request.data), {"to": RECIPIENT, "text": make_request().message})
        self.assertEqual((sent.provider_message_id, sent.status, sent.raw_response), ("msg_fixture", "accepted", {}))

    def test_invalid_requests_never_send(self):
        for bad in [
            {"idempotency_key": None}, {"idempotency_key": "a" * 101}, {"idempotency_key": "space here"},
            {"recipient": "0712345678"}, {"recipient": "000"}, {"message": "\t"},
            {"channel": CommunicationChannel.EMAIL},
        ]:
            with self.subTest(bad=bad), self.assertRaises(PermanentCommunicationError):
                self.provider.send(make_request(**bad))
        self.http.assert_not_called()

    def test_transport_and_ambiguous_statuses_can_retry_only_with_same_key(self):
        for status, data in [
            (202, {"id": "", "status": "queued"}),
            (202, {"id": "msg_fixture", "status": "queued", "numberId": "wrong"}),
            (429, {}), (503, {}), (409, {"code": "request_in_progress"}),
        ]:
            with self.subTest(status=status):
                self.http.return_value = (status, json.dumps(data).encode())
                with self.assertRaises(TransientCommunicationError):
                    self.provider.send(make_request())
        self.http.side_effect = URLError("private transport detail")
        with self.assertRaises(TransientCommunicationError) as raised:
            self.provider.send(make_request())
        self.assertNotIn("private", str(raised.exception))

    def test_provider_rejections_are_not_success_and_dont_echo_body(self):
        for status in (302, 401, 403, 409, 422):
            self.http.return_value = (status, b'{"description":"private phone and message"}')
            with self.subTest(status=status), self.assertRaises(PermanentCommunicationError) as raised:
                self.provider.send(make_request())
            self.assertNotIn("private", str(raised.exception))


class ReawapWebhookTest(unittest.TestCase):
    def parse(self, payload, signature=None):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return parse_reawap_webhook(raw, sign(raw) if signature is None else signature,
                                    secret=SECRET, expected_number_id=NUMBER, now=NOW)

    def test_receipts_only_return_normalized_safe_fields(self):
        for status in ("sent", "delivered", "read", "failed"):
            event = self.parse(webhook_event(status))
            self.assertEqual((event.status, event.message_id, event.recipient), (status, "msg_fixture", RECIPIENT))
            self.assertFalse(event.opt_out)
            self.assertFalse(hasattr(event, "text"))

    def test_signed_non_action_events_and_unrelated_inbound_ignored(self):
        self.assertIsNone(self.parse({"id": "evt_other", "numberId": NUMBER, "type": "instance.connected"}))
        payload = webhook_event("received")
        payload["data"].update(direction="inbound", **{"from": RECIPIENT[1:]}, text="A normal reply")
        self.assertIsNone(self.parse(payload))
        payload["data"]["text"] = " STOP "
        opt_out = self.parse(payload)
        self.assertTrue(opt_out.opt_out)
        self.assertEqual(opt_out.recipient, RECIPIENT)

    def test_requires_exact_body_fresh_time_and_valid_signature(self):
        raw = json.dumps(webhook_event()).encode()
        for body, header in [
            (raw + b" ", sign(raw)), (raw, sign(raw, NOW - 301)), (raw, sign(raw, NOW + 301)),
            (raw, sign(raw) + ",v1=deadbeef"), (raw, "t=0,v1=00"), (raw, ""),
            (b"x" * 65537, sign(b"x" * 65537)),
        ]:
            with self.subTest(header=header), self.assertRaises(ValueError):
                self.parse(body, header)

    def test_rejects_other_sender_mismatched_status_and_invalid_json(self):
        other_sender = webhook_event()
        other_sender["numberId"] = "other_number"
        wrong_status = webhook_event()
        wrong_status["data"]["status"] = "failed"
        for payload in [
            other_sender, wrong_status, b'{"id":"one","id":"two"}', b'{"invalid":NaN}', b"[]", b"\xff",
        ]:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.parse(payload)


if __name__ == "__main__":
    unittest.main()
