#!/usr/bin/env python3
"""模拟的 kvm_host(UniTao-KVM src/rest)与 VM 中的 wg_agent(src/domain/wireguard/wg_agent.py)。

wireguard_network 场景 W118:执行程序(UniTao-Modeling 部署模板中的 executors/kvm-host)按 kvm_host 真实的 REST 接口调用它,
换成真实的 kvm_host 只需改资源条目中的 kvm_endpoint。一个进程模拟多台主机:
  {base} = http://<本服务>:5000/<主机名>,接口为 {base}/api/v1/...(真实主机为 http://<主机>:5000/api/v1/...)

已实现的接口(响应 {"success": true, "data": ...} / {"success": false, "error": {code, message}}):
  GET    /api/v1/info                         主机身份,格式同 UniTao-KVM 的 GET /api/v1/info:
                                               {service, version, hostname, hostApiUrl, keyFingerprint, identity}。
                                               sim 没有真实密钥对/配置文件,hostname 用 <主机名> 本身,keyFingerprint 按
                                               <主机名> 固定生成;identity 字段列表读 SCHEMA_DIR 下
                                               info/schema_info.default.json(拿不到时退回内置缺省值),持久化在
                                               {data}/{主机}/info.json,首次访问时按 <主机名> 生成缺省值,之后可直接编辑
                                               该文件扩展字段。
  GET    /api/v1/info/schema                  同真实 kvm_host:返回 identity 的逐字段 schema(IDENTITY_SCHEMA),
                                               给外部程序按字段名匹配、转成 Inventory 用;sim 的这份不分主机,
                                               所有模拟主机共用同一份,不支持真实主机那样按主机各自扩展字段。
  GET    /api/v1/vms                          {vms: [{name, virshState, managed}]}
  POST   /api/v1/vms                          创建(id 已存在时按更新,200;新建 201);创建后 vmState=stopped,不开机
  GET    /api/v1/vms/<name>                   {name, virshState, <data 目录中的 json 文件>..., inventory: {文件: {data, timestamp}}}
  PATCH  /api/v1/vms/<name>                   可改字段读 SCHEMA_DIR 下 vms/rest.json 的 patch.allowedFields(拿不到时
                                               退回 cpu/ramInGB/bridge),VM 须已停止;返回 {name, updated, networkFile,
                                               removedGeneratedFiles, vmState, warnings}(removedGeneratedFiles/warnings
                                               固定为空 —— sim 不生成/清理 cloud-init ISO 之类的产物)
  DELETE /api/v1/vms/<name>                   删除 VM 与数据目录
  POST   /api/v1/vms/<name>/start | stop
  GET    /api/v1/vms/<name>/inventory         {name, files}
  GET    /api/v1/vms/<name>/inventory/<file>  {name, file, content, timestamp}(timestamp 为文件修改时间)
  POST   /api/v1/vms/<name>/inventory         整文件覆盖,按请求体的 name 存为 <name>.json
  PATCH  /api/v1/vms/<name>/inventory/<file>  深度合并(dict 递归,list 与标量整体替换),文件不存在时 404
  POST   /api/v1/vms/<name>/eject-iso         清掉 installIso/installIsoPath(VM 须已停止),纯数据操作
  GET    /api/v1/images                       {images: [{name, managed, file}]}
  POST   /api/v1/images/<name>                sim 不真的下载/用 qemu-img 建磁盘,写定义 JSON 后立即标 ready;
                                               响应仍按契约报 downloadState="in-progress"(轮询 GET 才看到 ready)
  GET    /api/v1/images/<name>, DELETE 同上    {..., id, managed}
  GET    /api/v1/kvm_iso                      {kvm_iso: [{name, managed, file, isoSource, downloadState}]}
  POST   /api/v1/kvm_iso/<name>               远程下载,跟 images 一样是假的、立即 ready
  PUT    /api/v1/kvm_iso/<name>                上传是真的:原样把请求体字节写成 <name>.iso(?sha256= 校验),纯文件 I/O
  GET    /api/v1/kvm_iso/<name>, DELETE 同上   DELETE 前检查没有 VM 的 installIso 还指着它
  GET    /api/v1/bridges                      {bridges: [name, ...]};POST {id, ...} 创建,GET/<name>、DELETE/<name>
                                               sim 没有真实网络,只记录定义 JSON,不发现/叠加宿主机真实网桥状态
  GET    /api/v1/schema[/<resource>]          读 SCHEMA_DIR 下 <resource>/rest.json;不带 <resource> 时是资源名索引
  GET    /api/v1/schema/data[/<resource>]     同上,读 data.schema.json;索引只列出真的有这个文件的 resource
  GET    /api/v1/utils/health                 {status: "ok"}
  GET    /api/v1/utils/mac                     {macAddress: "0E:xx:xx:xx:xx:xx"}

没有模拟、访问会 404 的:GET /api/v1/devices(主机 USB/整块磁盘发现)、console(noVNC/websockify)、
usb/block 直通的 CRUD(/vms/<name>/usb、/vms/<name>/block)、POST /vms/<name>/commit —— 这些要么需要真实硬件
(设备发现、直通校验),要么需要真实 QEMU 进程(console 代理、qcow2 commit),sim 里编造假数据没有意义,不如老实 404。

数据目录(KVM_SIM_DATA,缺省 /data)与 kvm_host 的布局大体一致:{data}/{主机}/vm/{name}/data/{vm-<name>.json, net-<bridge>.json,
disk-<镜像名去扩展名>.json(格式同 kvm_host 的 _gen_disk_json), request.json, inventory/*.json};被模拟的物理状态(domain、VM 中 wg_agent 的本地文件)在 {name}/sim/ 下。
images/kvm_iso/bridges 这几个资源则是 {data}/{主机}/{image,iso,bridge}/<name>.json(kvm_iso 另有 <name>.iso 实际文件)。

SCHEMA_DIR(KVM_SIM_SCHEMA_DIR,缺省 /opt/kvm-sim/schema,docker-compose.yaml 里只读挂载 UniTao-KVM 的
src/data/schema/):校验用的纯数据(PATCH 允许的字段、identity 的字段列表)读这里而不是各自硬编码一份,减少和真实
kvm_host 手动同步的缺口;挂载缺失/文件读不到时退回代码里内置的缺省值,sim 独立运行时仍然可用。

wg_agent(shareInventoryData=true 的 VM 运行时):开机 KVM_SIM_BOOT_SECONDS 秒后生成密钥、POST 初始 wireguard_network.json;
之后每 KVM_SIM_AGENT_POLL 秒(真实为 30)读一次,timestamp 变化时把 data.network 中的字段合并到本地并应用,
再 POST wireguard_network_status.json(key/value 列表:state、wg-quick@wg0、recv_bytes、sent_bytes、last-handshake、config-update)。
握手:两台 VM 互为 peer(按公钥)、都已应用、至少一方有对方的 endpoint 时视为已握手,last-handshake 按 peer 的 id(没有时 ip、publicKey)汇报。
"""

import base64
import hashlib
import json
import os
import re
import random
import shutil
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

DATA = os.environ.get("KVM_SIM_DATA", "/data")
PORT = int(os.environ.get("KVM_SIM_PORT", "5000"))
BOOT_SECONDS = float(os.environ.get("KVM_SIM_BOOT_SECONDS", "5"))
AGENT_POLL = float(os.environ.get("KVM_SIM_AGENT_POLL", "5"))
# GET /api/v1/info 的 hostApiUrl 字段:容器在 mongo_net 上的可达名字(docker-compose.yaml 的 container_name)
PUBLIC_HOST = os.environ.get("KVM_SIM_PUBLIC_HOST", "wg-kvm-sim")
# UniTao-KVM src/data/schema/ 的只读挂载(docker-compose.yaml);没挂载/文件不存在时退回内置的缺省值,
# sim 仍可独立运行,只是拿不到真实 schema 的最新字段列表。
SCHEMA_DIR = os.environ.get("KVM_SIM_SCHEMA_DIR", "/opt/kvm-sim/schema")
LOCK = threading.RLock()
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def now_z():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)
    os.replace(tmp, path)


def deep_merge(base, patch):
    for k, v in patch.items():
        if k in base and isinstance(base[k], dict) and isinstance(v, dict):
            deep_merge(base[k], v)
        else:
            base[k] = v


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def load_schema_json(*parts, fallback):
    """读 UniTao-KVM 的 src/data/schema/ 下的文件(SCHEMA_DIR 挂载);缺失/解析失败则用 fallback,
    不因为拿不到真实 schema 而让 sim 起不来。"""
    try:
        with open(os.path.join(SCHEMA_DIR, *parts)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return fallback


# vms PATCH 允许改哪些字段,来自 src/data/schema/vms/rest.json 的 patch.allowedFields(真实
# kvm_host 的 PATCH /api/v1/vms/<name> 也是读这同一份文件),拿不到时退回这三个字段。
VMS_PATCH_FIELDS = tuple(
    load_schema_json("vms", "rest.json", fallback={}).get("patch", {}).get("allowedFields", {})
) or ("cpu", "ramInGB", "bridge")

# identity(info.json)的字段列表,来自 src/data/schema/info/schema_info.default.json(真实
# kvm_host 用同一份文件生成 schema_info.json),拿不到时退回这份内置缺省值。
IDENTITY_SCHEMA = load_schema_json("info", "schema_info.default.json", fallback={
    "properties": {
        "hostId": {"type": "string"}, "displayName": {"type": ["string", "null"]},
        "description": {"type": ["string", "null"]}, "location": {"type": ["string", "null"]},
        "environment": {"type": ["string", "null"]}, "owner": {"type": ["string", "null"]},
        "tags": {"type": "array"},
    },
})


# ---------------------------------------------------------------- 主机身份(info)

def default_identity(host):
    """按 IDENTITY_SCHEMA 的字段生成缺省 identity;hostId 用主机名(sim 没有真实的持久化身份,
    固定按主机名生成,方便测试时可预期;真实 kvm_host 是随机 UUID)。"""
    identity = {"hostId": host}
    for field, spec in IDENTITY_SCHEMA.get("properties", {}).items():
        if field == "hostId":
            continue
        identity[field] = [] if spec.get("type") == "array" else None
    return identity


def fake_key_fingerprint(host):
    """格式同真实 kvm_host 的 ssh-keygen -lf 输出;sim 没有真实密钥对,按主机名固定生成"""
    digest = hashlib.sha256(("kvm-sim-host-key:%s" % host).encode()).digest()
    return "SHA256:%s" % base64.b64encode(digest).decode().rstrip("=")


def get_info(host):
    path = os.path.join(DATA, host, "info.json")
    if not os.path.isfile(path):
        identity = default_identity(host)
        write_json(path, identity)
    else:
        # 文件存在但解析失败(手改 JSON 语法错误):同真实 kvm_host 一样报错,不要把它当成"文件不存在"
        # 用默认值覆盖掉——那样会悄悄抹掉运维手改的内容。
        try:
            with open(path) as f:
                identity = json.load(f)
        except (OSError, ValueError) as e:
            raise ApiError(500, "INTERNAL_ERROR", "%s is not valid JSON: %s" % (path, e))
    return 200, {
        "service": "UniTao KVM Host", "version": "1.0", "hostname": host,
        "hostApiUrl": "http://%s:%d/%s" % (PUBLIC_HOST, PORT, host),
        "keyFingerprint": fake_key_fingerprint(host), "identity": identity,
    }


def get_info_schema(host):
    """同真实 kvm_host 的 GET /api/v1/info/schema;sim 的 identity 字段不分主机,所有模拟主机
    共用同一份 IDENTITY_SCHEMA,不像真实主机那样可以按主机各自扩展。"""
    return 200, IDENTITY_SCHEMA


# ---------------------------------------------------------------- 主机上的 VM

class Vm:
    def __init__(self, host, name):
        if not NAME_RE.match(name or ""):
            raise ApiError(400, "VALIDATION_ERROR", "invalid vm name '%s'" % name)
        self.host, self.name = host, name
        self.root = os.path.join(DATA, host, "vm", name)
        self.data_dir = os.path.join(self.root, "data")
        self.inv_dir = os.path.join(self.data_dir, "inventory")
        self.sim_dir = os.path.join(self.root, "sim")

    @property
    def json_path(self):
        return os.path.join(self.data_dir, "vm-%s.json" % self.name)

    def definition(self):
        return read_json(self.json_path)

    def must(self):
        d = self.definition()
        if d is None:
            raise ApiError(404, "NOT_FOUND", "VM '%s' not found" % self.name)
        return d

    def domain(self):
        return read_json(os.path.join(self.sim_dir, "domain.json"), {})

    def set_domain(self, dom):
        write_json(os.path.join(self.sim_dir, "domain.json"), dom)

    def virsh_state(self):
        # 受管 VM 是 transient domain:停止后没有 domain,virsh 查不到
        return "running" if self.domain().get("state") == "running" else "notExists"


def list_vms(host):
    parent = os.path.join(DATA, host, "vm")
    out = []
    if os.path.isdir(parent):
        for n in sorted(os.listdir(parent)):
            vm = Vm(host, n)
            if vm.definition() is not None:
                out.append(vm)
    return out


def create_vm(host, body):
    required = ["id", "cpu", "ramInGB", "osVariant", "osImage", "vmHostName"]
    for f in required:
        if body.get(f) in (None, ""):
            raise ApiError(400, "VALIDATION_ERROR", "Missing required field '%s'" % f)
    if not isinstance(body["cpu"], int) or not isinstance(body["ramInGB"], int):
        raise ApiError(400, "VALIDATION_ERROR", "'cpu' and 'ramInGB' must be integers")
    ipv4 = body.get("ipv4")
    if ipv4 is not None and not re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", str(ipv4)):
        raise ApiError(400, "VALIDATION_ERROR", "'ipv4' must be CIDR notation, got '%s'" % ipv4)
    bridge = body.get("bridge")
    if not bridge:
        raise ApiError(400, "VALIDATION_ERROR", "'bridge' is required (no defaultBridge configured)")
    vm = Vm(host, body["id"])
    exists = vm.definition() is not None
    os.makedirs(vm.data_dir, exist_ok=True)
    for f in os.listdir(vm.data_dir):
        if f.startswith(("net-", "disk-")) and f.endswith(".json"):
            os.remove(os.path.join(vm.data_dir, f))
    image = body["osImage"]
    # 磁盘描述与 kvm_host 的 _gen_disk_json 同格式;模拟器没有真实镜像/磁盘文件,sizeInGB 用真实代码查不到
    # 虚拟大小时的缺省值 20,imagePath / baseImagePath 按 kvm_host 的约定写相对 data 目录的路径。
    # osImage 是镜像 id(如 ubuntu-24.04-wireguard,含点但不是扩展名);kvm_host 切的是镜像文件名的扩展名,
    # 这里也只去掉已知的镜像扩展名。
    disk_base = os.path.basename(str(image))
    if disk_base.lower().endswith((".qcow2", ".qcow", ".img", ".iso")):
        disk_base = disk_base.rsplit(".", 1)[0]
    write_json(os.path.join(vm.data_dir, "disk-%s.json" % disk_base), {
        "imagePath": "../%s.qcow2" % vm.name,
        "imageSource": "local",
        "imageFormat": "qcow2",
        "sizeInGB": 20,
        "baseImagePath": "../../../../images/%s.qcow2" % disk_base,
        "baseImageFormat": "qcow2",
    })
    net = {"ifaceType": "bridge", "bridgeName": bridge, "bridgeType": "linuxBridge",
           "macAddress": "52:54:00:%02x:%02x:%02x" % tuple(random.randrange(256) for _ in range(3)), "useDHCP4": ipv4 is None}
    if ipv4 is not None:
        net["ip4"] = ipv4
        if body.get("gateway4"):
            net["gateway4"] = body["gateway4"]
    write_json(os.path.join(vm.data_dir, "net-%s.json" % bridge), net)
    write_json(vm.json_path, {
        "id": vm.name, "description": [], "vmPath": vm.root, "smp": body["cpu"], "ramInGB": body["ramInGB"],
        "disks": ["{vmPath}/data/disk-%s.json" % disk_base], "networks": ["{vmPath}/data/net-%s.json" % bridge],
        "vmState": "stopped", "useCloudInit": True, "osType": "linux", "osVariant": body["osVariant"],
        "ciIsoPath": "{vmPath}/cloud_init.iso", "vmHostName": body["vmHostName"], "authType": body.get("authType"),
        "shareInventoryData": bool(body.get("shareInventoryData"))})
    write_json(os.path.join(vm.data_dir, "request.json"), body)
    # 与真实一致:POST 生成 vmState=stopped,处理后 VM 不在运行
    vm.set_domain({"state": "stopped"})
    log("%s: %s vm %s cpu=%s ram=%sGB ipv4=%s" % (host, "update" if exists else "create", vm.name, body["cpu"], body["ramInGB"], ipv4))
    return (200 if exists else 201), {"name": vm.name, "vmPath": vm.root}


def get_vm(host, name):
    vm = Vm(host, name)
    vm.must()
    out = {"name": name, "virshState": vm.virsh_state()}
    for f in sorted(os.listdir(vm.data_dir)):
        if f.endswith(".json"):
            out[f] = read_json(os.path.join(vm.data_dir, f))
    inv = {}
    if os.path.isdir(vm.inv_dir):
        for f in sorted(os.listdir(vm.inv_dir)):
            if f.endswith(".json"):
                p = os.path.join(vm.inv_dir, f)
                inv[f] = {"data": read_json(p), "timestamp": iso(os.path.getmtime(p))}
    if inv:
        out["inventory"] = inv
    return 200, out


def patch_vm(host, name, body):
    vm = Vm(host, name)
    d = vm.must()
    unknown = [k for k in body if k not in VMS_PATCH_FIELDS]
    if unknown:
        raise ApiError(400, "VALIDATION_ERROR", "fields %s can not be patched (only %s)" % (unknown, ", ".join(VMS_PATCH_FIELDS)))
    if d.get("vmState") != "stopped" or vm.virsh_state() == "running":
        raise ApiError(409, "VM_RUNNING", "VM '%s' must be stopped before patching" % name)
    net_file_name = next(f for f in os.listdir(vm.data_dir) if f.startswith("net-"))
    updated = []
    if "cpu" in body and d.get("smp") != body["cpu"]:
        d["smp"] = body["cpu"]
        updated.append("cpu")
    if "ramInGB" in body and d.get("ramInGB") != body["ramInGB"]:
        d["ramInGB"] = body["ramInGB"]
        updated.append("ramInGB")
    if "bridge" in body:
        net = read_json(os.path.join(vm.data_dir, net_file_name))
        if net.get("bridgeName") != body["bridge"]:
            os.remove(os.path.join(vm.data_dir, net_file_name))
            net["bridgeName"] = body["bridge"]
            net_file_name = "net-%s.json" % body["bridge"]
            write_json(os.path.join(vm.data_dir, net_file_name), net)
            d["networks"] = ["{vmPath}/data/net-%s.json" % body["bridge"]]
            updated.append("bridge")
    write_json(vm.json_path, d)
    log("%s: patch vm %s %s" % (host, name, body))
    # 字段名同真实 kvm_host 的 PATCH 响应;sim 没有生成产物(cloud-init ISO 等)要清理,
    # removedGeneratedFiles/warnings 固定为空。
    return 200, {"name": name, "updated": sorted(updated), "networkFile": net_file_name,
                 "removedGeneratedFiles": [], "vmState": d.get("vmState"), "warnings": []}


def set_state(host, name, state):
    vm = Vm(host, name)
    d = vm.must()
    d["vmState"] = state
    write_json(vm.json_path, d)
    dom = vm.domain()
    if state == "running" and dom.get("state") != "running":
        dom = {"state": "running", "booted_at": time.time(), "share_inventory": bool(d.get("shareInventoryData"))}
        log("%s: start vm %s" % (host, name))
    elif state == "stopped" and dom.get("state") == "running":
        dom = {"state": "stopped"}
        log("%s: stop vm %s" % (host, name))
    vm.set_domain(dom)
    return 200, ({"name": name, "vmState": state, "warnings": []} if state == "running" else {"name": name, "vmState": state})


def delete_vm(host, name):
    vm = Vm(host, name)
    vm.must()
    shutil.rmtree(vm.root, ignore_errors=True)
    log("%s: delete vm %s" % (host, name))
    return 200, {"name": name, "deleted": True, "managed": True}


def eject_iso(host, name):
    vm = Vm(host, name)
    d = vm.must()
    install_iso = d.get("installIso")
    if install_iso is None and "installIsoPath" not in d:
        return 200, {"name": name, "ejected": False, "installIso": None}
    if d.get("vmState") != "stopped" or vm.virsh_state() == "running":
        raise ApiError(409, "VM_RUNNING", "VM '%s' must be stopped before ejecting the ISO" % name)
    d.pop("installIso", None)
    d.pop("installIsoPath", None)
    write_json(vm.json_path, d)
    log("%s: eject iso from vm %s" % (host, name))
    return 200, {"name": name, "ejected": True, "installIso": install_iso, "warnings": []}


def inv_file(vm, filename):
    if "/" in filename or not filename.endswith(".json"):
        raise ApiError(400, "VALIDATION_ERROR", "invalid inventory file '%s'" % filename)
    return os.path.join(vm.inv_dir, filename)


def list_inventory(host, name):
    vm = Vm(host, name)
    vm.must()
    files = sorted(f for f in os.listdir(vm.inv_dir) if f.endswith(".json")) if os.path.isdir(vm.inv_dir) else []
    return 200, {"name": name, "files": files}


def get_inventory(host, name, filename):
    vm = Vm(host, name)
    vm.must()
    p = inv_file(vm, filename)
    if not os.path.isfile(p):
        raise ApiError(404, "NOT_FOUND", "File '%s' not found" % filename)
    return 200, {"name": name, "file": filename, "content": read_json(p), "timestamp": iso(os.path.getmtime(p))}


def post_inventory(host, name, body):
    vm = Vm(host, name)
    vm.must()
    fname = body.get("name")
    if isinstance(fname, str) and fname.strip():
        if "/" in fname:
            raise ApiError(400, "VALIDATION_ERROR", "Invalid 'name' field: '%s' contains path separators" % fname)
        stored = "%s.json" % fname.strip()
    else:
        stored = "%s.json" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    write_json(os.path.join(vm.inv_dir, stored), body)
    return 201, {"name": name, "file": stored}


def patch_inventory(host, name, filename, body):
    vm = Vm(host, name)
    vm.must()
    p = inv_file(vm, filename)
    if not os.path.isfile(p):
        raise ApiError(404, "NOT_FOUND", "Inventory file '%s' not found" % filename)
    data = read_json(p, {})
    deep_merge(data, body)
    write_json(p, data)
    log("%s: patch vm %s inventory %s: %s" % (host, name, filename, json.dumps(body, ensure_ascii=False)[:300]))
    return 200, {"name": name, "file": filename}


# ---------------------------------------------------------------- VM 中的 wg_agent

NET_KEYS = ("assigned_ip", "listen_port", "dns_servers", "peers", "post_up", "post_down", "switch")


def fake_key(host, name):
    return base64.b64encode(hashlib.sha256(("kvm-sim:%s/%s" % (host, name)).encode()).digest()).decode()


class Agent:
    def __init__(self, vm):
        self.vm = vm
        self.dir = os.path.join(vm.sim_dir, "agent")
        self.state = read_json(os.path.join(self.dir, "state.json"), {})
        self.local = read_json(os.path.join(self.dir, "wireguard_network.json"))

    def save(self):
        write_json(os.path.join(self.dir, "state.json"), self.state)
        if self.local is not None:
            write_json(os.path.join(self.dir, "wireguard_network.json"), self.local)

    @property
    def network(self):
        return ((self.local or {}).get("data") or {}).get("network") or {}

    @property
    def public_key(self):
        return (((self.local or {}).get("data") or {}).get("public_keys") or {}).get("primary")

    @property
    def up(self):
        net = self.network
        return bool(self.state.get("applied") and net.get("assigned_ip") and net.get("switch", "on") != "off")

    def tick(self, now, dom, peers_index):
        """开机后:生成密钥并上传(每次开机上传一次);按轮询间隔读 inventory、合并、应用、上报状态"""
        if self.state.get("boot") != dom.get("booted_at"):
            if now < dom["booted_at"] + BOOT_SECONDS:
                return
            if self.local is None:
                self.local = {"data": {"public_keys": {"primary": fake_key(self.vm.host, self.vm.name)}, "network": {"peers": []}}}
            self.state = {"boot": dom["booted_at"], "last_modified": None, "applied": False, "next_poll": 0}
            body = dict(self.local, name="wireguard_network")
            write_json(os.path.join(self.vm.inv_dir, "wireguard_network.json"), body)
            log("%s: vm %s wg_agent uploaded wireguard_network.json (public key %s...)" % (self.vm.host, self.vm.name, self.public_key[:8]))
        if now < self.state.get("next_poll", 0):
            return
        self.state["next_poll"] = now + AGENT_POLL
        p = os.path.join(self.vm.inv_dir, "wireguard_network.json")
        if os.path.isfile(p):
            ts = iso(os.path.getmtime(p))
            if ts != self.state.get("last_modified"):
                self.state["last_modified"] = ts
                inv_net = ((read_json(p, {}).get("data") or {}).get("network")) or {}
                local_net = self.local["data"].setdefault("network", {})
                before = json.dumps(local_net, sort_keys=True)
                for k in NET_KEYS:
                    if k in inv_net:
                        local_net[k] = inv_net[k]
                if json.dumps(local_net, sort_keys=True) != before:
                    self.state["applied"] = False
        net = self.network
        if net.get("switch", "on") == "off":
            if self.state.get("applied"):
                self.state["config_ts"] = now
            self.state["applied"] = False
        elif net.get("assigned_ip") and not self.state.get("applied"):
            self.state["applied"] = True
            self.state["config_ts"] = now
            log("%s: vm %s wg_agent applied wg.conf: ip=%s port=%s peers=%s" % (
                self.vm.host, self.vm.name, net.get("assigned_ip"), net.get("listen_port"),
                [p.get("id") or p.get("description") for p in net.get("peers") or []]))
        self.report(now, peers_index)
        self.save()

    def report(self, now, peers_index):
        status = [{"key": "state", "value": "up" if self.up else "down"},
                  {"key": "wg-quick@wg0", "value": "active" if self.up else "inactive"}]
        if self.up:
            hs = {}
            for p in self.network.get("peers") or []:
                if not p.get("publicKey") or p.get("disabled"):
                    continue
                other = peers_index.get(p["publicKey"])
                if other is None or not other.up:
                    continue
                back = next((q for q in other.network.get("peers") or [] if q.get("publicKey") == self.public_key and not q.get("disabled")), None)
                if back is None or not (p.get("endpoint") or back.get("endpoint")):
                    continue
                since = max(self.state.get("config_ts", now), other.state.get("config_ts", now))
                hs[p.get("id") or p.get("ip") or p["publicKey"]] = "%d seconds ago" % max(0, int((now - since) % 120))
            status += [{"key": "recv_bytes", "value": str(1024 * len(hs))}, {"key": "sent_bytes", "value": str(1024 * len(hs))},
                       {"key": "last-handshake", "value": hs}]
        if self.state.get("config_ts"):
            status.append({"key": "config-update", "value": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.state["config_ts"]))})
        write_json(os.path.join(self.vm.inv_dir, "wireguard_network_status.json"), {"name": "wireguard_network_status", "status": status})


def agent_loop():
    while True:
        time.sleep(1)
        try:
            with LOCK:
                now = time.time()
                agents = []
                for host in sorted(os.listdir(DATA)) if os.path.isdir(DATA) else []:
                    for vm in list_vms(host):
                        dom = vm.domain()
                        if dom.get("state") == "running" and dom.get("share_inventory"):
                            agents.append((Agent(vm), dom))
                index = {a.public_key: a for a, _ in agents if a.public_key}
                for a, dom in agents:
                    a.tick(now, dom, index)
        except Exception as e:  # noqa: BLE001 模拟器不因一台 VM 出错而停止
            log("agent loop error: %s: %s" % (type(e).__name__, e))


# ---------------------------------------------------------------- utils / schema(无主机状态)

def get_health():
    return 200, {"status": "ok"}


def generate_mac():
    mac = [random.randrange(256) for _ in range(5)]
    return 200, {"macAddress": "0E:" + ":".join("%02X" % b for b in mac)}


def list_schema_resources():
    """SCHEMA_DIR 下有 rest.json 的子目录名(同真实 kvm_host 的 schema_loader.resource_names())。"""
    try:
        return sorted(e for e in os.listdir(SCHEMA_DIR) if os.path.isfile(os.path.join(SCHEMA_DIR, e, "rest.json")))
    except OSError:
        return []


def get_schema_index():
    names = list_schema_resources()
    return 200, {
        "note": "GET /api/v1/schema/<resource> for that resource's rest.json; "
                "GET /api/v1/schema/data/<resource> for its data.schema.json (not every resource has one).",
        "resources": {n: "/api/v1/schema/%s" % n for n in names},
    }


def get_schema_one(resource):
    data = load_schema_json(resource, "rest.json", fallback=None)
    if data is None:
        raise ApiError(404, "NOT_FOUND", "No rest.json for resource [%s]" % resource)
    return 200, data


def get_schema_data_index():
    names = [n for n in list_schema_resources() if load_schema_json(n, "data.schema.json", fallback=None) is not None]
    return 200, {
        "note": "GET /api/v1/schema/data/<resource> for that resource's data.schema.json.",
        "resources": {n: "/api/v1/schema/data/%s" % n for n in names},
    }


def get_schema_data_one(resource):
    data = load_schema_json(resource, "data.schema.json", fallback=None)
    if data is None:
        raise ApiError(404, "NOT_FOUND", "No data.schema.json for resource [%s]" % resource)
    return 200, data


# ---------------------------------------------------------------- 镜像(images)
# sim 不真的下载/用 qemu-img 创建磁盘文件,只记录定义 JSON 并立即标为 ready(真实 API 异步下载,轮询
# GET 才会看到 ready;这里省掉等待,但 POST 的响应仍按契约报 "in-progress",符合"要轮询"这个约定)。

def image_json_path(host, name):
    return os.path.join(DATA, host, "image", "%s.json" % name)


def list_images(host):
    parent = os.path.join(DATA, host, "image")
    names = sorted(n[:-5] for n in os.listdir(parent) if n.endswith(".json")) if os.path.isdir(parent) else []
    return 200, {"images": [{"name": n, "managed": True, "file": None} for n in names]}


def create_image(host, name, body):
    if not NAME_RE.match(name or ""):
        raise ApiError(400, "VALIDATION_ERROR", "invalid image name '%s'" % name)
    path = image_json_path(host, name)
    exists = os.path.isfile(path)
    data = dict(body, downloadState="ready")
    write_json(path, data)
    log("%s: %s image %s" % (host, "update" if exists else "create", name))
    return (200 if exists else 202), {"name": name, "imagePath": data.get("imagePath"), "downloadState": "in-progress"}


def get_image(host, name):
    data = read_json(image_json_path(host, name))
    if data is None:
        raise ApiError(404, "NOT_FOUND", "Image '%s' not found" % name)
    return 200, dict(data, id=name, managed=True)


def delete_image(host, name):
    path = image_json_path(host, name)
    if not os.path.isfile(path):
        raise ApiError(404, "NOT_FOUND", "Image '%s' not found" % name)
    os.remove(path)
    log("%s: delete image %s" % (host, name))
    return 200, {"name": name, "deleted": True}


# ---------------------------------------------------------------- 安装介质(kvm_iso)
# POST(远程下载)跟 images 一样是假的、立即 ready;PUT(上传)是真的——原样把请求体写成 .iso 文件,
# 这部分纯粹是文件 I/O,没有理由伪造。

def iso_json_path(host, name):
    return os.path.join(DATA, host, "iso", "%s.json" % name)


def iso_file_path(host, name):
    return os.path.join(DATA, host, "iso", "%s.iso" % name)


def list_kvm_iso(host):
    parent = os.path.join(DATA, host, "iso")
    names = sorted(n[:-5] for n in os.listdir(parent) if n.endswith(".json")) if os.path.isdir(parent) else []
    items = []
    for n in names:
        data = read_json(iso_json_path(host, n), {})
        items.append({"name": n, "managed": True, "file": None,
                      "isoSource": data.get("isoSource"), "downloadState": data.get("downloadState")})
    return 200, {"kvm_iso": items}


def get_kvm_iso(host, name):
    data = read_json(iso_json_path(host, name))
    if data is None:
        raise ApiError(404, "NOT_FOUND", "ISO '%s' not found" % name)
    out = dict(data, id=name, managed=True)
    fpath = iso_file_path(host, name)
    out["sizeInBytes"] = os.path.getsize(fpath) if os.path.isfile(fpath) else None
    return 200, out


def _check_iso_replaceable(prev, name):
    if prev is not None and prev.get("downloadState") == "ready":
        raise ApiError(409, "CONFLICT", "ISO '%s' already exists; DELETE it first to replace it" % name)


def download_kvm_iso(host, name, body):
    if not NAME_RE.match(name or ""):
        raise ApiError(400, "VALIDATION_ERROR", "invalid ISO name '%s'" % name)
    link = body.get("downloadLink")
    if not isinstance(link, str) or not link.startswith(("http://", "https://")):
        raise ApiError(400, "VALIDATION_ERROR", "'downloadLink' must be an http(s) URL")
    prev = read_json(iso_json_path(host, name))
    _check_iso_replaceable(prev, name)
    write_json(iso_json_path(host, name), {"isoSource": "remote", "downloadLink": link, "downloadState": "ready"})
    log("%s: download iso %s from %s" % (host, name, link))
    return (200 if prev is not None else 202), {"name": name, "isoPath": None, "downloadState": "in-progress"}


def upload_kvm_iso(host, name, raw, sha256_expected):
    if not NAME_RE.match(name or ""):
        raise ApiError(400, "VALIDATION_ERROR", "invalid ISO name '%s'" % name)
    prev = read_json(iso_json_path(host, name))
    _check_iso_replaceable(prev, name)
    digest = hashlib.sha256(raw).hexdigest()
    if sha256_expected and digest != sha256_expected.lower():
        raise ApiError(400, "VALIDATION_ERROR", "sha256 mismatch: expect [%s], got [%s]" % (sha256_expected.lower(), digest))
    path = iso_file_path(host, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(raw)
    write_json(iso_json_path(host, name), {"isoSource": "upload", "downloadState": "ready", "sha256": digest})
    log("%s: upload iso %s (%d bytes)" % (host, name, len(raw)))
    return (200 if prev is not None else 201), {"name": name, "downloadState": "ready",
                                                 "sizeInBytes": len(raw), "sha256": digest}


def delete_kvm_iso(host, name):
    jpath = iso_json_path(host, name)
    if not os.path.isfile(jpath):
        raise ApiError(404, "NOT_FOUND", "ISO '%s' not found" % name)
    users = [v.name for v in list_vms(host) if (v.definition() or {}).get("installIso") == name]
    if users:
        raise ApiError(409, "CONFLICT", "ISO '%s' is attached to VM(s) %s; eject it first" % (name, users))
    os.remove(jpath)
    fpath = iso_file_path(host, name)
    if os.path.isfile(fpath):
        os.remove(fpath)
    log("%s: delete iso %s" % (host, name))
    return 200, {"name": name, "deleted": True}


# ---------------------------------------------------------------- 网桥(bridges)
# sim 没有真实网络,不创建/读取真实网桥,只记录定义 JSON(真实 API 还会发现宿主机已有的网桥并叠加实时
# 接口状态,sim 跳过这部分——没有宿主机网桥可发现)。

def bridge_json_path(host, name):
    return os.path.join(DATA, host, "bridge", "%s.json" % name)


def list_bridges(host):
    parent = os.path.join(DATA, host, "bridge")
    names = sorted(n[:-5] for n in os.listdir(parent) if n.endswith(".json")) if os.path.isdir(parent) else []
    return 200, {"bridges": names}


def create_bridge(host, body):
    name = body.pop("id", None)
    if not name:
        raise ApiError(400, "VALIDATION_ERROR", "Missing 'id' field in request body")
    path = bridge_json_path(host, name)
    exists = os.path.isfile(path)
    write_json(path, body)
    log("%s: %s bridge %s" % (host, "update" if exists else "create", name))
    return (200 if exists else 201), {"name": name}


def get_bridge(host, name):
    data = read_json(bridge_json_path(host, name))
    if data is None:
        raise ApiError(404, "NOT_FOUND", "Bridge '%s' not found" % name)
    return 200, dict(data, id=name)


def delete_bridge(host, name):
    path = bridge_json_path(host, name)
    if not os.path.isfile(path):
        raise ApiError(404, "NOT_FOUND", "Bridge '%s' not found" % name)
    os.remove(path)
    log("%s: delete bridge %s" % (host, name))
    return 200, {"name": name, "deleted": True}


# ---------------------------------------------------------------- HTTP

def log(msg):
    print("[%s] %s" % (now_z(), msg), flush=True)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def reply(self, status, data=None, err=None):
        body = {"success": True, "data": data} if err is None else {"success": False, "error": err}
        raw = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            data = json.loads(self.rfile.read(n))
        except ValueError:
            raise ApiError(400, "BAD_REQUEST", "Request body is not valid JSON")
        if not isinstance(data, dict):
            raise ApiError(400, "BAD_REQUEST", "Request body must be a JSON object")
        return data

    def raw_body(self):
        """kvm_iso 上传用:原样读请求体字节,不当 JSON 解析(同真实 PUT /api/v1/kvm_iso/<name>)。"""
        length = self.headers.get("Content-Length")
        if length is None:
            raise ApiError(411, "BAD_REQUEST", "Content-Length header is required")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        if ctype != "application/octet-stream":
            raise ApiError(400, "BAD_REQUEST", "Content-Type must be application/octet-stream")
        return self.rfile.read(int(length))

    def route(self, method):
        path_part, _, query = self.path.partition("?")
        parts = [p for p in path_part.split("/") if p]
        if not parts:
            if method == "GET":
                hosts = sorted(os.listdir(DATA)) if os.path.isdir(DATA) else []
                return 200, {"hosts": hosts, "usage": "{base}=/<host>, kvm_host API under {base}/api/v1"}
            raise ApiError(404, "NOT_FOUND", "no route %s %s" % (method, self.path))
        if len(parts) < 3 or parts[1:3] != ["api", "v1"] or not NAME_RE.match(parts[0]):
            raise ApiError(404, "NOT_FOUND", "no route %s %s" % (method, self.path))
        host, rest = parts[0], parts[3:]
        if not rest:
            raise ApiError(404, "NOT_FOUND", "no route %s %s" % (method, self.path))
        resource, rest = rest[0], rest[1:]

        with LOCK:
            # /{host}/api/v1/info[/schema]
            if resource == "info" and method == "GET":
                if not rest:
                    return get_info(host)
                if rest == ["schema"]:
                    return get_info_schema(host)
            elif resource == "info" and not rest:
                raise ApiError(405, "METHOD_NOT_ALLOWED", "%s %s" % (method, self.path))

            # /{host}/api/v1/schema[/data][/<resource>] — 不看 host,只是沿用同一套 URL 前缀
            elif resource == "schema" and method == "GET":
                if not rest:
                    return get_schema_index()
                if rest == ["data"]:
                    return get_schema_data_index()
                if len(rest) == 2 and rest[0] == "data":
                    return get_schema_data_one(rest[1])
                if len(rest) == 1:
                    return get_schema_one(rest[0])

            # /{host}/api/v1/utils/health|mac — 同样不看 host
            elif resource == "utils" and len(rest) == 1 and method == "GET":
                if rest[0] == "health":
                    return get_health()
                if rest[0] == "mac":
                    return generate_mac()

            # /{host}/api/v1/images[/<name>]
            elif resource == "images":
                if not rest and method == "GET":
                    return list_images(host)
                if len(rest) == 1:
                    if method == "POST":
                        return create_image(host, rest[0], self.body())
                    if method == "GET":
                        return get_image(host, rest[0])
                    if method == "DELETE":
                        return delete_image(host, rest[0])

            # /{host}/api/v1/kvm_iso[/<name>]
            elif resource == "kvm_iso":
                if not rest and method == "GET":
                    return list_kvm_iso(host)
                if len(rest) == 1:
                    if method == "GET":
                        return get_kvm_iso(host, rest[0])
                    if method == "POST":
                        return download_kvm_iso(host, rest[0], self.body())
                    if method == "PUT":
                        sha256 = parse_qs(query).get("sha256", [None])[0]
                        return upload_kvm_iso(host, rest[0], self.raw_body(), sha256)
                    if method == "DELETE":
                        return delete_kvm_iso(host, rest[0])

            # /{host}/api/v1/bridges[/<name>]
            elif resource == "bridges":
                if not rest:
                    if method == "GET":
                        return list_bridges(host)
                    if method == "POST":
                        return create_bridge(host, self.body())
                elif len(rest) == 1:
                    if method == "GET":
                        return get_bridge(host, rest[0])
                    if method == "DELETE":
                        return delete_bridge(host, rest[0])

            # /{host}/api/v1/vms[/...] — usb/block/console/commit 不模拟,落到下面统一 404
            # (没有真实硬件/QEMU 可对应,见模块说明)
            elif resource == "vms":
                if not rest:
                    if method == "GET":
                        return 200, {"vms": [{"name": v.name, "virshState": v.virsh_state(), "managed": True} for v in list_vms(host)]}
                    if method == "POST":
                        return create_vm(host, self.body())
                elif len(rest) == 1:
                    name = rest[0]
                    if method == "GET":
                        return get_vm(host, name)
                    if method == "PATCH":
                        return patch_vm(host, name, self.body())
                    if method == "DELETE":
                        return delete_vm(host, name)
                elif len(rest) == 2 and rest[1] in ("start", "stop") and method == "POST":
                    return set_state(host, rest[0], "running" if rest[1] == "start" else "stopped")
                elif len(rest) == 2 and rest[1] == "eject-iso" and method == "POST":
                    return eject_iso(host, rest[0])
                elif len(rest) == 2 and rest[1] == "inventory":
                    if method == "GET":
                        return list_inventory(host, rest[0])
                    if method == "POST":
                        return post_inventory(host, rest[0], self.body())
                elif len(rest) == 3 and rest[1] == "inventory":
                    if method == "GET":
                        return get_inventory(host, rest[0], rest[2])
                    if method == "PATCH":
                        return patch_inventory(host, rest[0], rest[2], self.body())

        raise ApiError(404, "NOT_FOUND", "no route %s %s" % (method, self.path))

    def handle_any(self, method):
        try:
            status, data = self.route(method)
            self.reply(status, data)
        except ApiError as e:
            self.reply(e.status, err={"code": e.code, "message": e.message})
        except Exception as e:  # noqa: BLE001
            self.reply(500, err={"code": "INTERNAL_ERROR", "message": "%s: %s" % (type(e).__name__, e)})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_PATCH(self):
        self.handle_any("PATCH")

    def do_DELETE(self):
        self.handle_any("DELETE")

    def do_PUT(self):
        self.handle_any("PUT")


def main():
    os.makedirs(DATA, exist_ok=True)
    threading.Thread(target=agent_loop, daemon=True).start()
    log("kvm_host simulator on :%d, data %s, agent boot %ss, poll %ss" % (PORT, DATA, BOOT_SECONDS, AGENT_POLL))
    ThreadingHTTPServer(("", PORT), Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(main())
