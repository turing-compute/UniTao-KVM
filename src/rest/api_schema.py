"""REST API schema — self-documenting endpoint metadata."""

from extlib.flask import Blueprint, jsonify

from rest.schema_loader import load_rest_schema, load_data_schema, resource_names

schema_bp = Blueprint("schema", __name__)

_API_SCHEMA = {
    "service": "UniTao KVM Host",
    "version": "1.0",
    "basePath": "/api/v1",
    "schemaUrl": "/api/v1/schema",
    "schemaNote": "Each resource's endpoints (with per-endpoint version) live in src/data/schema/<resource>/rest.json, fetched one resource at a time via GET /api/v1/schema/<resource> (GET /api/v1/schema lists the resource names); request/response data shapes live in data.schema.json, fetched the same way via GET /api/v1/schema/data/<resource> (GET /api/v1/schema/data lists which resources have one). This index only lists endpoint paths.",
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
                "GET /api/v1/info/schema",
            ],
        },
        "schema": {
            "endpoints": [
                "GET /api/v1/schema",
                "GET /api/v1/schema/<resource>",
                "GET /api/v1/schema/data",
                "GET /api/v1/schema/data/<resource>",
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


def _not_found(resource: str, file_name: str):
    return jsonify({
        "success": False,
        "error": {"code": "NOT_FOUND", "message": f"No {file_name} for resource [{resource}]"}
    }), 404


@schema_bp.route("/schema")
def schema_rest_index():
    """Lightweight index — resource names only. GET /api/v1/schema/<resource> for one in full."""
    names = resource_names()
    return jsonify({
        "success": True,
        "data": {
            "note": "GET /api/v1/schema/<resource> for that resource's rest.json; "
                    "GET /api/v1/schema/data/<resource> for its data.schema.json (not every resource has one).",
            "resources": {
                name: f"/api/v1/schema/{name}" for name in names
            },
        }
    })


@schema_bp.route("/schema/data")
def schema_data_index():
    """Lightweight index of resources that have a data.schema.json."""
    names = [name for name in resource_names() if load_data_schema(name) is not None]
    return jsonify({
        "success": True,
        "data": {
            "note": "GET /api/v1/schema/data/<resource> for that resource's data.schema.json.",
            "resources": {
                name: f"/api/v1/schema/data/{name}" for name in names
            },
        }
    })


@schema_bp.route("/schema/data/<resource>")
def schema_data_one(resource):
    """One resource's data.schema.json (src/data/schema/<resource>/data.schema.json).

    A standard JSON Schema (draft 2020-12) document: load it, pick the relevant
    top-level key (e.g. get, create, patch) and feed that sub-schema to any
    JSON Schema validator/generator.
    """
    data = load_data_schema(resource)
    if data is None:
        return _not_found(resource, "data.schema.json")
    return jsonify({"success": True, "data": data})


@schema_bp.route("/schema/<resource>")
def schema_one(resource):
    """One resource's rest.json (src/data/schema/<resource>/rest.json)."""
    data = load_rest_schema(resource)
    if data is None:
        return _not_found(resource, "rest.json")
    return jsonify({"success": True, "data": data})
