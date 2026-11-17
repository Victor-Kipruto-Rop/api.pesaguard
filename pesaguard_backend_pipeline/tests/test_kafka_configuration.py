import sys
import types

import pytest

from kafka_config import KafkaConfigurationError, kafka_client_config


def test_missing_broker_configuration_has_no_localhost_fallback(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.delenv("KAFKA_BOOTSTRAP_SERVERS", raising=False)

    with pytest.raises(KafkaConfigurationError) as error:
        kafka_client_config()

    assert error.value.diagnostic == "bootstrap_servers_missing"


def test_production_rejects_plaintext_brokers(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "broker.example.invalid:9093")
    monkeypatch.setenv("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT")

    with pytest.raises(KafkaConfigurationError) as error:
        kafka_client_config()

    assert error.value.diagnostic == "production_transport_must_use_tls"


def test_tls_configuration_validates_bootstrap_servers_and_client_certs(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "[2001:db8::1]:9093,broker.example.invalid:9093")
    monkeypatch.setenv("KAFKA_SECURITY_PROTOCOL", "SSL")
    monkeypatch.setenv("KAFKA_SSL_CA_LOCATION", "/run/secrets/kafka-ca.pem")

    config = kafka_client_config()

    assert config["bootstrap_servers"] == [
        "[2001:db8::1]:9093",
        "broker.example.invalid:9093",
    ]
    assert config["security_protocol"] == "SSL"
    assert config["ssl_cafile"] == "/run/secrets/kafka-ca.pem"
    assert config["ssl_check_hostname"] is True


def test_explicit_bootstrap_override_uses_shared_tls_settings(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("KAFKA_SECURITY_PROTOCOL", "SSL")
    monkeypatch.delenv("KAFKA_BOOTSTRAP_SERVERS", raising=False)

    config = kafka_client_config("broker.example.invalid:9093")

    assert config["bootstrap_servers"] == ["broker.example.invalid:9093"]
    assert config["security_protocol"] == "SSL"


def test_lazy_producer_uses_validated_common_kafka_configuration(monkeypatch):
    captured = {}

    class FakeProducer:
        def __init__(self, **options):
            captured.update(options)

    kafka_module = types.ModuleType("kafka")
    kafka_module.KafkaProducer = FakeProducer
    monkeypatch.setitem(sys.modules, "kafka", kafka_module)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "broker.example.invalid:9093")
    monkeypatch.setenv("KAFKA_SECURITY_PROTOCOL", "SSL")

    from producer import _ProducerManager

    _ProducerManager().get_producer()

    assert captured["bootstrap_servers"] == ["broker.example.invalid:9093"]
    assert captured["security_protocol"] == "SSL"
    assert captured["enable_idempotence"] is True


def test_topic_provisioning_succeeds_when_topics_already_exist(monkeypatch):
    class FakeAdminClient:
        def __init__(self, **options):
            pass

        def list_topics(self):
            import topics

            return set(topics.TOPIC_SPECIFICATIONS)

        def describe_cluster(self):
            return {"brokers": [{"node_id": 1}]}

        def close(self):
            pass

    kafka_admin = types.ModuleType("kafka.admin")
    kafka_admin.KafkaAdminClient = FakeAdminClient
    kafka_admin.NewTopic = object
    monkeypatch.setitem(sys.modules, "kafka.admin", kafka_admin)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "broker.example.invalid:9092")

    import topics

    assert topics.provision_topics() is True


def test_sasl_ssl_requires_credentials_without_echoing_values(monkeypatch):
    secret = "do-not-return-this-password"
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "broker.example.invalid:9093")
    monkeypatch.setenv("KAFKA_SECURITY_PROTOCOL", "SASL_SSL")
    monkeypatch.setenv("KAFKA_SASL_MECHANISM", "SCRAM-SHA-512")
    monkeypatch.setenv("KAFKA_SASL_USERNAME", "pesaguard")
    monkeypatch.setenv("KAFKA_SASL_PASSWORD", secret)

    config = kafka_client_config()

    assert config["sasl_mechanism"] == "SCRAM-SHA-512"
    assert config["sasl_plain_password"] == secret
    with pytest.raises(KafkaConfigurationError) as error:
        monkeypatch.delenv("KAFKA_SASL_PASSWORD")
        kafka_client_config()
    assert secret not in str(error.value)


@pytest.mark.parametrize(
    "bootstrap",
    ["broker.example.invalid", "broker.example.invalid:0", "broker.example.invalid:9093/path", "a..b:9093"],
)
def test_invalid_bootstrap_address_is_rejected(monkeypatch, bootstrap):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", bootstrap)
    monkeypatch.setenv("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT")

    with pytest.raises(KafkaConfigurationError) as error:
        kafka_client_config()

    assert error.value.diagnostic == "invalid_bootstrap_servers"
