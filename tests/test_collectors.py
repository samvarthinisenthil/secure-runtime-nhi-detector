from modules.nhi_discovery import aws_collector, kubernetes_collector, cicd_collector, demo_generator


class DummyConfig:
    AWS_ENABLED = False
    KUBERNETES_ENABLED = False
    CICD_ENABLED = False
    AWS_PROFILE = ""
    AWS_REGION = "us-east-1"
    GITHUB_TOKEN = ""
    GITHUB_ORG = ""


def test_aws_collector_disabled_returns_empty():
    entries, message = aws_collector.collect(DummyConfig)
    assert entries == []
    assert "disabled" in message.lower()


def test_kubernetes_collector_disabled_returns_empty():
    entries, message = kubernetes_collector.collect(DummyConfig)
    assert entries == []
    assert "disabled" in message.lower()


def test_cicd_collector_disabled_returns_empty():
    entries, message = cicd_collector.collect(DummyConfig)
    assert entries == []
    assert "disabled" in message.lower()


def test_demo_generator_produces_valid_nhi_structure():
    entries = demo_generator.generate_demo_nhis()
    assert len(entries) > 0
    for e in entries:
        assert "name" in e and "nhi_type" in e and "source" in e
        assert e["permissions_count"] == len(e["permissions"])


def test_demo_runtime_events_reference_known_names():
    names = ["bot-a", "bot-b"]
    events = demo_generator.generate_demo_runtime_events(names, count=5)
    assert len(events) == 5
    for ev in events:
        assert ev["nhi_name"] in names
