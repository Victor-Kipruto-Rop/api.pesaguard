import os
import subprocess
import sys
from pathlib import Path

import pytest


BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_ROOT = BACKEND_ROOT.parent


@pytest.mark.parametrize(
    "import_order",
    ["bare-first", "qualified-first", "unrelated-preloaded"],
)
def test_communications_models_use_one_local_module_identity(import_order):
    script = """
import importlib
import os
import sys
import types

order = os.environ["COMMUNICATIONS_IMPORT_ORDER"]
if order == "bare-first":
    importlib.import_module("communications.models")
elif order == "unrelated-preloaded":
    package = types.ModuleType("communications")
    package.__file__ = "/unrelated/communications/__init__.py"
    package.__path__ = []
    model = types.ModuleType("communications.models")
    model.__file__ = "/unrelated/communications/models.py"
    sys.modules["communications"] = package
    sys.modules["communications.models"] = model

importlib.import_module("pesaguard_backend_pipeline")
bare_package = sys.modules["communications"]
qualified_package = sys.modules["pesaguard_backend_pipeline.communications"]
bare_model = importlib.import_module("communications.models")
qualified_model = importlib.import_module("pesaguard_backend_pipeline.communications.models")
canonical_model = importlib.import_module("pesaguard.modules.notifications.models")
assert bare_package is qualified_package
assert os.path.realpath(bare_package.__file__) == os.path.realpath(
    os.path.join(os.environ["COMMUNICATIONS_BACKEND_ROOT"], "communications", "__init__.py")
)
assert bare_model is qualified_model
assert bare_model.CommunicationNotification is canonical_model.CommunicationNotification
assert bare_model.CommunicationOtpChallenge is canonical_model.CommunicationOtpChallenge
assert bare_model.Base is canonical_model.Base
assert os.path.realpath(bare_model.__file__) == os.path.realpath(
    os.path.join(os.environ["COMMUNICATIONS_BACKEND_ROOT"], "communications", "models.py")
)

from collections import Counter
from models import Base

duplicates = {
    table.name: [
        name
        for name, count in Counter(index.name for index in table.indexes).items()
        if count > 1
    ]
    for table in Base.metadata.tables.values()
    if table.name.startswith("communication_")
}
assert not any(duplicates.values()), duplicates
"""
    environment = {
        **os.environ,
        "COMMUNICATIONS_IMPORT_ORDER": import_order,
        "COMMUNICATIONS_BACKEND_ROOT": str(BACKEND_ROOT),
        "DATABASE_URL": "sqlite://",
        "JWT_SECRET_KEY": "test-only-jwt-secret-with-sufficient-length",
        "PYTHON_DOTENV_DISABLED": "1",
        "PYTHONPATH": os.pathsep.join(
            (str(REPOSITORY_ROOT), str(BACKEND_ROOT))
        ),
    }
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=REPOSITORY_ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
