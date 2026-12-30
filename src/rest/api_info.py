"""REST API info — identity of this UniTao-KVM host instance.

Live/computed facts (hostname, keyFingerprint) are read straight from the OS
and the loaded host key pair, never duplicated to disk. Everything else about
"who is this host" is declarative data in infoDataDir: schema_info.json
documents the fields, info.json holds the values. Both are plain operator-
editable JSON files — extend by adding fields to both.
"""

import json
import os
import socket
import uuid

from extlib.flask import Blueprint, jsonify, current_app

from shared.logger import Log
from shared.utilities import Util

info_bp = Blueprint("info", __name__)

SERVICE_NAME = "UniTao KVM Host"
SERVICE_VERSION = "1.0"

SCHEMA_FILE_NAME = "schema_info.json"
DATA_FILE_NAME = "info.json"

# The default content seeded as a fresh host's schema_info.json. Checked into
# the repo as data (not inlined here) so kvm_sim can read the same field list
# instead of hand-duplicating it — see test/kvm_sim/kvm_host_sim.py.
_DEFAULT_SCHEMA_PATH = os.path.normpath(os.path.join(
    os.path.dirname(__file__), "..", "data", "schema", "info", "schema_info.default.json"))


def _load_default_schema() -> dict:
    with open(_DEFAULT_SCHEMA_PATH, "r") as f:
        return json.load(f)


_DEFAULT_SCHEMA = _load_default_schema()

_PY_TYPES = {
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "array": list,
    "object": dict,
    "null": type(None),
}


def _default_data() -> dict:
    return {
        "hostId": str(uuid.uuid4()),
        "displayName": None,
        "description": None,
        "location": None,
        "environment": None,
        "owner": None,
        "tags": [],
    }


def _schema_path(config: dict) -> str:
    return os.path.join(config["infoDataDir"], SCHEMA_FILE_NAME)


def _data_path(config: dict) -> str:
    return os.path.join(config["infoDataDir"], DATA_FILE_NAME)


def ensure_info_files(config: dict):
    """Seed schema_info.json/info.json on first run. Idempotent."""
    logger = Log.get_logger("ApiInfo")

    schema_path = _schema_path(config)
    if not os.path.isfile(schema_path):
        Util.write_json_atomic(schema_path, _DEFAULT_SCHEMA)
        logger.info("Seeded %s", schema_path)

    data_path = _data_path(config)
    if not os.path.isfile(data_path):
        Util.write_json_atomic(data_path, _default_data())
        logger.info("Seeded %s", data_path)


def _check_type(value, type_spec) -> bool:
    types = type_spec if isinstance(type_spec, list) else [type_spec]
    return any(isinstance(value, _PY_TYPES[t]) for t in types if t in _PY_TYPES)


def validate_identity(data: dict, schema: dict) -> list:
    """Minimal structural check (required fields + top-level types). Returns warnings."""
    warnings = []
    for field in schema.get("required", []):
        if field not in data:
            warnings.append(f"missing required field [{field}]")

    for field, type_spec in schema.get("properties", {}).items():
        if field not in data:
            continue
        if "type" in type_spec and not _check_type(data[field], type_spec["type"]):
            warnings.append(f"field [{field}] expected type {type_spec['type']}, got {type(data[field]).__name__}")

    return warnings


@info_bp.route("/schema", methods=["GET"])
def info_schema():
    """This host's live schema_info.json — the authoritative, per-host field list for
    `identity` (operators may have extended it beyond the seeded default). External
    tools that turn GET /api/v1/info into an Inventory record should read field
    names/types from here, not guess them from a single sample of GET /api/v1/info.
    """
    config = current_app.config["CONFIG"]
    ensure_info_files(config)
    return jsonify({"success": True, "data": Util.read_json_file(_schema_path(config))})


@info_bp.route("", methods=["GET"])
@info_bp.route("/", methods=["GET"])
def info():
    logger = Log.get_logger("ApiInfo")
    config = current_app.config["CONFIG"]
    key_manager = current_app.config["KEY_MANAGER"]

    ensure_info_files(config)

    identity = Util.read_json_file(_data_path(config))
    schema = Util.read_json_file(_schema_path(config))
    for warning in validate_identity(identity, schema):
        logger.warning("%s: %s", _data_path(config), warning)

    key_fingerprint = key_manager.get_public_key_fingerprint() if key_manager.is_loaded() else None

    return jsonify({
        "success": True,
        "data": {
            "service": SERVICE_NAME,
            "version": SERVICE_VERSION,
            "hostname": socket.gethostname(),
            "hostApiUrl": config.get("hostApiUrl", None),
            "keyFingerprint": key_fingerprint,
            "identity": identity,
        }
    })


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Bootstrap infoDataDir (schema_info.json/info.json). Idempotent.")
    parser.add_argument("--config", type=str, required=True, help="Path to config.json (needs infoDataDir)")
    args = parser.parse_args()

    logger = Log.get_logger("ApiInfo")
    cfg = Util.read_json_file(args.config)
    os.makedirs(cfg["infoDataDir"], exist_ok=True)
    ensure_info_files(cfg)
    logger.info("infoDataDir ready: %s", cfg["infoDataDir"])
