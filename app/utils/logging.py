"""
logging.py
Audit logger — appends one JSON line per request to audit_log.jsonl.
"""

import json
import os
import time
from typing import Any, Dict


def write_audit_log(record: Dict[str, Any], log_path: str = "results/audit_log.jsonl") -> None:
    """Append a single JSON record to the audit log file."""
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    record["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
