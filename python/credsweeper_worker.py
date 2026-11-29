#!/usr/bin/env python3
"""
Long-running CredSweeper worker for the pi-secret-redact extension.

Protocol (JSON lines):
  stdout, first line:  {"ready": true, "version": "..."}  or  {"ready": false, "error": "..."}
  stdin,  request:     {"id": 1, "text": "...", "name": "input.json"}
  stdout, response:    {"id": 1, "ok": true, "findings": [{"rule": "...", "value": "...", "probability": 0.97}]}
                       {"id": 1, "ok": false, "error": "..."}

Text is scanned in memory (io.BytesIO); nothing is written to disk.
Error messages never echo the scanned text.
"""

import io
import json
import logging
import sys

# Keep the protocol channel clean: anything the library prints goes to stderr.
PROTO = sys.stdout
sys.stdout = sys.stderr
logging.disable(logging.CRITICAL)


def emit(obj):
    PROTO.write(json.dumps(obj) + "\n")
    PROTO.flush()


def parse_threshold(raw, ThresholdPreset):
    try:
        return float(raw)
    except (TypeError, ValueError):
        pass
    try:
        return ThresholdPreset[str(raw)]
    except KeyError:
        return ThresholdPreset.medium


def main():
    threshold_arg = sys.argv[1] if len(sys.argv) > 1 else "medium"
    try:
        import credsweeper
        from credsweeper import CredSweeper, FilesProvider, ThresholdPreset
    except Exception as exc:  # noqa: BLE001
        emit({"ready": False, "error": f"cannot import credsweeper: {type(exc).__name__}: {exc}"})
        return 1

    try:
        sweeper = CredSweeper(ml_threshold=parse_threshold(threshold_arg, ThresholdPreset))
    except Exception as exc:  # noqa: BLE001
        emit({"ready": False, "error": f"cannot initialise CredSweeper: {type(exc).__name__}: {exc}"})
        return 1

    emit({"ready": True, "version": getattr(credsweeper, "__version__", "unknown")})

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req_id = None
        try:
            req = json.loads(line)
            req_id = req.get("id")
            text = req.get("text") or ""
            name = req.get("name") or "input.txt"

            sweeper.credential_manager.clear_credentials()
            provider = FilesProvider([(name, io.BytesIO(text.encode("utf-8")))])
            sweeper.run(content_provider=provider)

            findings = []
            for cand in sweeper.credential_manager.get_credentials():
                rule = getattr(cand, "rule_name", None) or "credential"
                prob = getattr(cand, "ml_probability", None)
                for ld in getattr(cand, "line_data_list", None) or []:
                    value = getattr(ld, "value", None)
                    if value:
                        findings.append({"rule": str(rule), "value": str(value), "probability": prob})
            sweeper.credential_manager.clear_credentials()
            emit({"id": req_id, "ok": True, "findings": findings})
        except Exception as exc:  # noqa: BLE001
            # Do not include the exception message: it could contain scanned content.
            emit({"id": req_id, "ok": False, "error": type(exc).__name__})

    return 0


if __name__ == "__main__":
    sys.exit(main())
