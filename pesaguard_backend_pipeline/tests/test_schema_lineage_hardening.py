import pytest

from data_lineage import LineageEntry, build_lineage
from schema_evolution import assess_schema_compatibility


def test_schema_registry_accepts_only_explicit_versions():
    assert assess_schema_compatibility("1.0,1.2", "1.0")[0] == "compatible"
    assert assess_schema_compatibility("1.0,1.2", "1.1")[0] == "incompatible"
    assert assess_schema_compatibility("1.0", "2.0")[0] == "incompatible"


def test_lineage_entries_are_deeply_immutable():
    metadata = {"nested": {"labels": ["raw", "verified"]}}
    entry = LineageEntry(
        stage="raw_event",
        service="ingestion",
        action="accepted",
        metadata=metadata,
    )
    lineage = build_lineage("event-1", "tx-1", "tenant-1", "mpesa").add(entry)

    metadata["nested"]["labels"].append("mutated")
    assert lineage.to_dict()["stages"][0]["metadata"]["nested"]["labels"] == [
        "raw",
        "verified",
    ]

    with pytest.raises(TypeError):
        entry.metadata["new"] = "value"

    with pytest.raises(AttributeError):
        lineage.entries.append(entry)
