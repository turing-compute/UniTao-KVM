"""REST API info — identity of this UniTao-KVM host instance.

Live/computed facts (hostname, keyFingerprint) are read straight from the OS
and the loaded host key pair, never duplicated to disk. Everything else about
"who is this host" is declarative data in infoDataDir: schema_info.json
documents the fields, info.json holds the values. Both are plain operator-
editable JSON files — extend by adding fields to both.
"""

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

_DEFAULT_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "urn:unitao:kvm-host:schema-info",
    "title": "KVM host identity data",
    "description": "Validates info.json in infoDataDir. Operator-declared identity "
                   "metadata for this host — add a field here and to info.json to "
                   "extend it; no code change needed.",
    "type": "object",
    "additionalProperties": True,
    "properties": {
        "hostId": {"type": "string", "description": "Stable unique id for this host, generated once at bootstrap"},
        "displayName": {"type": ["string", "null"], "description": "Human-assigned label, distinct from the OS hostname"},
        "description": {"type": ["string", "null"]},
        "location": {"type": ["string", "null"], "description": "Datacenter/rack/site label"},
        "environment": {"type": ["string", "null"], "description": "e.g. production, staging"},
        "owner": {"type": ["string", "null"]},
        "tags": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["hostId"],
}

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
