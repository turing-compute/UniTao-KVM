"""REST API schema — self-documenting endpoint metadata."""

from extlib.flask import Blueprint, jsonify

from rest.schema_loader import load_rest_schemas, load_data_schemas

schema_bp = Blueprint("schema", __name__)

_API_SCHEMA = {
    "service": "UniTao KVM Host",
    "version": "1.0",
    "basePath": "/api/v1",
    "schemaUrl": "/api/v1/schema",
    "schemaNote": "Each resource's endpoints (with per-endpoint version) live in src/data/schema/<resource>/rest.json, aggregated at GET /api/v1/schema; request/response data shapes live in data.schema.json, aggregated at GET /api/v1/schema/data. This index only lists endpoint paths.",
    "resources": {
        "vms": {
            "description": "Virtual machine lifecycle management",
            "endpoints": [
                "GET /api/v1/vms",
                "POST /api/v1/vms",
                "GET /api/v1/vms/<name>",
                "PATCH /api/v1/vms/<name>",
                "DELETE /api/v1/vms/<name>",
                "POST /api/v1/vms/<name>/start",
                "POST /api/v1/vms/<name>/stop",
                "POST /api/v1/vms/<name>/eject-iso",
                "POST /api/v1/vms/<name>/commit",
                "GET /api/v1/vms/<name>/console",
                "POST /api/v1/vms/<name>/console",
                "GET /api/v1/vms/<name>/usb",
                "POST /api/v1/vms/<name>/usb",
                "DELETE /api/v1/vms/<name>/usb/<vendorId>:<productId>",
                "GET /api/v1/vms/<name>/block",
                "POST /api/v1/vms/<name>/block",
                "DELETE /api/v1/vms/<name>/block/<by-id name>",
                "GET /api/v1/vms/<name>/inventory",
                "GET /api/v1/vms/<name>/inventory/<file>",
                "POST /api/v1/vms/<name>/inventory",
                "PATCH /api/v1/vms/<name>/inventory/<file>",
            ],
        },
        "images": {
            "description": "Disk image management",
            "endpoints": [
                "GET /api/v1/images",
                "POST /api/v1/images/<name>",
                "GET /api/v1/images/<name>",
                "DELETE /api/v1/images/<name>",
            ],
        },
        "kvm_iso": {
            "description": "ISO installation media (read-only, mounted as cdrom; never used as a disk)",
            "endpoints": [
                "GET /api/v1/kvm_iso",
                "GET /api/v1/kvm_iso/<name>",
                "POST /api/v1/kvm_iso/<name>",
                "PUT /api/v1/kvm_iso/<name>",
                "DELETE /api/v1/kvm_iso/<name>",
            ],
        },
        "devices": {
            "description": "Host devices that can be passed through to a VM (read-only discovery)",
            "endpoints": [
                "GET /api/v1/devices",
                "GET /api/v1/devices/<id>",
            ],
        },
        "bridges": {
            "description": "Network bridge management",
            "endpoints": [
                "GET /api/v1/bridges",
                "POST /api/v1/bridges/<name>",
                "GET /api/v1/bridges/<name>",
                "DELETE /api/v1/bridges/<name>",
            ],
        },
        "utils": {
            "endpoints": [
                "GET /api/v1/utils/health",
                "GET /api/v1/utils/mac",
            ],
        },
        "info": {
            "description": "Identity of this UniTao-KVM host instance",
            "endpoints": [
                "GET /api/v1/info",
            ],
        },
        "schema": {
            "endpoints": [
                "GET /api/v1/schema",
                "GET /api/v1/schema/data",
            ],
        },
    },
    "common": {
        "success": {"success": True, "data": "{...}"},
        "error": {"success": False, "error": {"code": "ERROR_CODE", "message": "..."}},
        "errorCodes": {
            "BAD_REQUEST": "400 — invalid input",
            "VALIDATION_ERROR": "400 — field validation failed",
            "EMPTY_PATCH": "400 — PATCH body has no fields",
            "INVALID_PATCH_FIELD": "400 — PATCH field is not in the allowed list",
            "NOT_FOUND": "404 — resource not found",
            "CONFLICT": "409 — resource exists or is busy (e.g. ISO already ready or still transferring)",
            "VM_RUNNING": "409 — VM must be stopped (PATCH, passthrough device changes)",
            "INVALID_VM_DATA": "409 — VM JSON field has the wrong type (e.g. usbDevices is not a list); fix the VM JSON",
            "DEVICE_NOT_FOUND": "404 — host device not found",
            "DEVICE_UNAVAILABLE": "409 — device cannot be attached (in use by host, attached to or configured on another VM, or state unknown)",
            "AMBIGUOUS_DEVICE": "409 — several host USB devices share vendor:product; passthrough cannot tell them apart",
            "NO_STABLE_PATH": "409 — disk has no usable /dev/disk/by-id link to record",
            "VM_NOT_EXISTS": "409 — VM is marked notExists",
            "VM_NOT_RUNNING": "409 — VM is not running (e.g. console needs a running VM)",
            "CONSOLE_UNAVAILABLE": "503 — websockify/noVNC not installed or no free console port",
            "SYSTEM_COMMAND_FAILED": "500 — host command failed",
            "INTERNAL_ERROR": "500 — unexpected error",
            "NOT_IMPLEMENTED": "501 — operation not implemented (e.g. multi-network PATCH)",
        },
    },
}


@schema_bp.route("")
@schema_bp.route("/")
def schema_index():
    return jsonify({"success": True, "data": _API_SCHEMA})


@schema_bp.route("/schema")
def schema_all():
    """Return every resource schema (src/data/schema/*/rest.json)."""
    return jsonify({"success": True, "data": load_rest_schemas()})


@schema_bp.route("/schema/data")
def schema_data_all():
    """Return every resource's data schema (src/data/schema/*/data.schema.json).

    Each value is a standard JSON Schema (draft 2020-12) document: load it, pick
    the relevant top-level key (e.g. data.vms.get, data.vms.create) and feed that
    sub-schema to any JSON Schema validator/generator.
    """
    return jsonify({"success": True, "data": load_data_schemas()})
