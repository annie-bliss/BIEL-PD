import logging
import sys
import warnings
from pathlib import Path

import joblib

ARTIFACT_DIR = Path(__file__).resolve().parents[1] / "artifacts"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
log = logging.getLogger("biel_pd")


def load_artifacts():
    """Load the trained research models, or return None if they are missing or unreadable.

    The model file was pickled from ``backend.app.detector``, so the project root must be importable;
    it is added here so that no PYTHONPATH setup is needed.
    """
    path = ARTIFACT_DIR / "biel_pd.joblib"
    if not path.exists():
        return None
    for extra in (str(PROJECT_ROOT), str(PROJECT_ROOT / "backend")):
        if extra not in sys.path:
            sys.path.insert(0, extra)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return joblib.load(path)
    except Exception as exc:  # pragma: no cover - depends on the local environment
        log.error("Could not load %s: %s", path, exc)
        return None
