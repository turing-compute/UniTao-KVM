#!/usr/bin/env python3
"""kvm-host:按 UniTao-KVM kvm_host 的 REST 接口创建 VM、配置 VM 中的 WireGuard(wireguard_network 场景 W118–W122)。

Foreman 经 stdin 传入一个 JSON(见 UniTao-Modeling src/lib/Backend/Foreman/executor.go 的 ExecPayload):
  {run_id, action, schema, record: {url, inventory_service, type, ds, id, data_services}, input: {字段: 记录路径}, return: {字段: 记录路径}, context}
按 input 映射经 Inventory Service 读字段(GET {record.url}/{路径},可以穿过 CMT 引用,由 IS 解析;404 为 null),
调用 kvm_host({host_endpoint}/api/v1/...),按 return 映射把结果写回记录后退出。退出码 0 为成功;stdout 输出 {operations, record_changes, error}。

与 kvm_host 的对应(字段转换在这里做,记录与 Model 保持自己的名字与单位,W120):
- VM 名:记录字段 kvm_vm_id(kvm_host 用它作 hostname);记录 key vm_id 是 {kvm_vm_id}@{host},含 host 以区分不同主机上的同名 VM。
- memory_mb -> ramInGB(须是 1024 的整数倍),ip_address + prefix_len -> ipv4(CIDR),gateway -> gateway4,image -> osImage,
  os_variant -> osVariant(缺省 ubuntu24.04),vmHostName = VM 名,shareInventoryData = true(wg_agent 需要)。
- create 只创建(kvm_host 创建后 VM 是停止的),start 另行调用;已存在时不再 POST(kvm_host 对已有 id 的 POST 会重新生成定义与磁盘)。
- update 只能改 cpu / 内存 / 网桥(PATCH,VM 须已停止);ip / 网关变化 kvm_host 不支持,失败。
- WireGuard 经 VM 的 inventory 文件 wireguard_network.json 交换:接口与全部 peer 一起 PATCH data.network 的
  assigned_ip / listen_port / switch / peers(R65 续:kvm_host 的 peers 本来就只能整体替换,不再逐个 peer 管理,W121)。
- 生效是异步的(VM 中的 wg_agent 轮询):apply 只写配置就返回,实际状态由 sync 读 wireguard_network_status.json 得到(W122)。
"""

import json
import sys
import urllib.error
import urllib.parse
import urllib.request

NET_FILE = "wireguard_network.json"
STATUS_FILE = "wireguard_network_status.json"
DEFAULT_OS_VARIANT = "ubuntu24.04"


class Fail(Exception):
    pass


def http(method, url, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            text = resp.read().decode()
            return resp.status, (json.loads(text) if text.strip().startswith(("{", "[")) else text)
    except urllib.error.HTTPError as e:
        text = e.read().decode()
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, text


# ---------------------------------------------------------------- Inventory 记录

def get_path(data, path):
    node = data
    for seg in path.split("/"):
        if not isinstance(node, dict) or seg not in node:
            return None
        node = node[seg]
    return node


def set_path(data, path, value):
    segs = path.split("/")
    node = data
    for seg in segs[:-1]:
        if not isinstance(node.get(seg), dict):
            node[seg] = {}
        node = node[seg]
    if value is None:
        node.pop(segs[-1], None)
    else:
        node[segs[-1]] = value


class Record:
    """执行程序读写的记录:读 IS,写记录所在的 vDS"""

    def __init__(self, ref):
        self.ref = ref
        status, body = http("GET", ref["url"])
        if status == 404:
            raise Fail("record %s not found" % ref["url"])
        if status != 200 or not isinstance(body, dict):
            raise Fail("GET %s: %s %s" % (ref["url"], status, body))
        self.data = body
        self.changes = {}

    def write(self, mapping, values):
        """按 return 映射把 values 写回记录(只写 values 中有、有映射的字段),有变化时 PUT 整条记录"""
        changed = False
        for field, value in values.items():
            path = mapping.get(field)
            if not path:
                continue
            old = get_path(self.data, path)
            if old != value:
                set_path(self.data, path, value)
                self.changes[path] = {"old": old, "new": value}
                changed = True
        if changed:
            self._put()

    def _put(self):
        status, schema = http("GET", "%s/schema/%s" % (self.ref["inventory_service"].rstrip("/"), self.ref["type"]))
        ver = schema.get("data", {}).get("version", "") if isinstance(schema, dict) else ""
        record = {"__id": self.ref["id"], "__type": self.ref["type"], "__ver": ver, "data": self.data}
        self._each_ds("PUT", record)

    def delete(self):
        self._each_ds("DELETE", None, ok_404=True)
        self.changes["*"] = {"old": "record", "new": None}

    def _each_ds(self, method, body, ok_404=False):
        errors = []
        for ds in self.ref.get("data_services") or []:
            url = "%s/%s/%s" % (ds.rstrip("/"), self.ref["type"], self.ref["id"])
            try:
                status, text = http(method, url, body)
            except OSError as e:
                errors.append("%s %s: %s" % (method, url, e))
                continue
            if 200 <= status < 300 or (ok_404 and status == 404):
                return
            raise Fail("%s %s: %s %s" % (method, url, status, text))
        raise Fail("no data service reachable: %s" % "; ".join(errors))


def read_input(record, mapping):
    """按 input 映射经 IS 读字段(GET {record.url}/{路径}),404 为 null"""
    result = {}
    for field, path in mapping.items():
        url = "%s/%s" % (record.ref["url"].rstrip("/"), urllib.parse.quote(path.strip("/"), safe="/[]*"))
        status, body = http("GET", url)
        if status == 404:
            result[field] = None
        elif status == 200:
            if isinstance(body, str):  # 标量:IS 返回 JSON 文本(字符串带引号、数字)
                try:
                    body = json.loads(body)
                except ValueError:
                    pass
            result[field] = body
        else:
            raise Fail("GET %s: %s %s" % (url, status, body))
    return result


# ---------------------------------------------------------------- kvm_host

class Host:
    def __init__(self, inp, ops):
        endpoint = inp.get("host_endpoint")
        if not endpoint:
            raise Fail("input [host_endpoint] has no value (kvm_host REST address of the VM's host)")
        vm_id = inp.get("vm_id")
        if not vm_id:
            raise Fail("input [vm_id] has no value in the record")
        self.base = endpoint.rstrip("/") + "/api/v1"
        self.vm_id = vm_id
        name = inp.get("kvm_vm_id")
        if not name:
            raise Fail("input [kvm_vm_id] has no value in the record")
        self.name = name  # kvm_host 的 VM id/hostname 由记录字段给出,不再从 vm_id 里切 @
        self.ops = ops

    def call(self, method, path, body=None, ok=(200, 201), allow=()):
        url = self.base + path
        try:
            status, resp = http(method, url, body)
        except OSError as e:
            raise Fail("%s %s: %s" % (method, url, e))
        if status in ok:
            return status, (resp.get("data") if isinstance(resp, dict) else resp)
        if status in allow:
            return status, None
        msg = resp.get("error", {}).get("message") if isinstance(resp, dict) and isinstance(resp.get("error"), dict) else resp
        raise Fail("kvm_host %s %s: %s %s" % (method, url, status, msg))

    def vm(self):
        """GET /vms/<name>;不存在时 None"""
        _, data = self.call("GET", "/vms/%s" % self.name, allow=(404,))
        return data

    def inventory(self, filename):
        """GET /vms/<name>/inventory/<file>:(content, timestamp);不存在时 (None, None)"""
        _, data = self.call("GET", "/vms/%s/inventory/%s" % (self.name, filename), allow=(404,))
        if not data:
            return None, None
        return data.get("content"), data.get("timestamp")

    def patch_network(self, network):
        self.call("PATCH", "/vms/%s/inventory/%s" % (self.name, NET_FILE), {"data": {"network": network}})

    def status(self):
        """wireguard_network_status.json 的 key/value 列表转换成 dict"""
        content, _ = self.inventory(STATUS_FILE)
        return {item.get("key"): item.get("value") for item in (content or {}).get("status") or [] if isinstance(item, dict)}


def vm_files(data, prefix):
    return next((v for k, v in data.items() if k.startswith(prefix) and k.endswith(".json") and isinstance(v, dict)), {})


def vm_spec(data):
    """GET /vms/<name> 的结果转换成 Modeling 的字段"""
    if data is None:
        return {"state": "absent", "applied_cpu": None, "applied_memory_mb": None, "applied_ip_address": None}
    d = vm_files(data, "vm-")
    net = vm_files(data, "net-")
    ip4 = net.get("ip4") or ""
    return {"state": "running" if data.get("virshState") == "running" else "stopped",
            "applied_cpu": d.get("smp"),
            "applied_memory_mb": d["ramInGB"] * 1024 if isinstance(d.get("ramInGB"), int) else None,
            "applied_ip_address": ip4.split("/")[0] or None}


def ram_gb(inp):
    mb = inp.get("memory_mb")
    if mb is None:
        return None
    if mb % 1024:
        raise Fail("memory_mb %s is not a whole number of GB (kvm_host takes ramInGB)" % mb)
    return mb // 1024


def vm_action(action, inp, ops):
    host = Host(inp, ops)
    data = host.vm()
    if action == "create":
        if data is not None:
            ops.append("vm %s already exists on %s" % (host.name, host.base))
        else:
            body = {"id": host.name, "vmHostName": host.name, "cpu": inp.get("cpu"), "ramInGB": ram_gb(inp),
                    "osImage": inp.get("image"), "osVariant": inp.get("os_variant") or DEFAULT_OS_VARIANT,
                    "bridge": inp.get("bridge"), "shareInventoryData": True, "authType": "HostKey"}
            if inp.get("ip_address"):
                if inp.get("prefix_len") is None:
                    raise Fail("input [prefix_len] has no value, kvm_host needs ipv4 in CIDR notation")
                body["ipv4"] = "%s/%s" % (inp["ip_address"], inp["prefix_len"])
            if inp.get("gateway"):
                body["gateway4"] = inp["gateway"]
            host.call("POST", "/vms", body)
            ops.append("POST %s/vms %s" % (host.base, json.dumps(body, ensure_ascii=False)))
    elif action in ("start", "stop", "update") and data is None:
        raise Fail("vm %s does not exist on %s" % (host.name, host.base))
    elif action in ("start", "stop"):
        want = "running" if action == "start" else "stopped"
        if vm_spec(data)["state"] != want:
            host.call("POST", "/vms/%s/%s" % (host.name, action))
            ops.append("POST %s/vms/%s/%s" % (host.base, host.name, action))
    elif action == "update":
        d, net = vm_files(data, "vm-"), vm_files(data, "net-")
        ip4 = "%s/%s" % (inp["ip_address"], inp.get("prefix_len")) if inp.get("ip_address") else None
        if (ip4 and ip4 != net.get("ip4")) or (inp.get("gateway") and inp["gateway"] != net.get("gateway4")):
            raise Fail("kvm_host can not change ip address / gateway of an existing vm (%s -> %s, %s -> %s); the vm has to be recreated" % (
                net.get("ip4"), ip4, net.get("gateway4"), inp.get("gateway")))
        patch = {}
        if inp.get("cpu") is not None and inp["cpu"] != d.get("smp"):
            patch["cpu"] = inp["cpu"]
        gb = ram_gb(inp)
        if gb is not None and gb != d.get("ramInGB"):
            patch["ramInGB"] = gb
        if inp.get("bridge") and inp["bridge"] != net.get("bridgeName"):
            patch["bridge"] = inp["bridge"]
        if patch:
            host.call("PATCH", "/vms/%s" % host.name, patch)
            ops.append("PATCH %s/vms/%s %s" % (host.base, host.name, json.dumps(patch)))
    elif action == "delete":
        if inp.get("desired_state") not in (None, "absent"):
            raise Fail("refuse to delete vm %s: desired_state is %s, expect absent" % (host.name, inp.get("desired_state")))
        if data is not None:
            host.call("DELETE", "/vms/%s" % host.name, allow=(404,))
            ops.append("DELETE %s/vms/%s" % (host.base, host.name))
        return None
    return vm_spec(host.vm())


def peers_from_configs(inp):
    """peer_configs 是完整 peer 对象的数组(Model 侧由 Foreman 内置的 MatchExecInput 按字段名从记录匹配出来,
    executor-dataflow.md):每个元素各自独立,不是按下标对应的并行数组,没有公钥的 peer 跳过(等公钥到达后
    下一次 apply 自然补上)。"""
    peers = []
    for cfg in inp.get("peer_configs") or []:
        if not isinstance(cfg, dict) or not cfg.get("client_id") or not cfg.get("public_key"):
            continue
        peers.append(peer_item(cfg))
    return sorted(peers, key=lambda p: p.get("id") or p.get("description") or "")


def wireguard_action(action, inp, ops):
    """接口:assigned_ip / listen_port / switch,一起整体替换 peers(R65 续:kvm_host 的 peers 本来就只能整体替换,
    不再逐个 peer 管理,W121);sync 只读回公钥与状态,不读 peer 状态(不做监控)。"""
    host = Host(inp, ops)
    data = host.vm()
    if data is None:
        if action == "apply":
            raise Fail("vm %s does not exist on %s" % (host.name, host.base))
        return {"public_key": None, "state": None, "config_applied": None}
    content, _ = host.inventory(NET_FILE)
    if action == "apply":
        if data.get("virshState") != "running":
            raise Fail("vm %s is not running (virshState %s)" % (host.name, data.get("virshState")))
        if content is None:
            raise Fail("wg_agent of vm %s has not uploaded %s yet (no public key), retry later" % (host.name, NET_FILE))
        ip = inp.get("assigned_ip") or ""
        want = {"assigned_ip": ip if (not ip or "/" in ip) else ip + "/32", "listen_port": inp.get("listen_port"),
                "switch": "on", "peers": peers_from_configs(inp)}
        have = ((content.get("data") or {}).get("network")) or {}
        diff = {k: v for k, v in want.items() if have.get(k) != v}
        if diff:
            host.patch_network(diff)
            ops.append("PATCH %s/vms/%s/inventory/%s data.network %s" % (host.base, host.name, NET_FILE, json.dumps(diff)))
    st = host.status()
    key = (((content or {}).get("data") or {}).get("public_keys") or {}).get("primary")
    return {"public_key": key, "state": st.get("state") or "down", "config_applied": st.get("config-update")}


def peer_item(inp):
    ip = inp.get("wg_ip") or ""
    item = {"id": inp["client_id"], "description": inp["client_id"], "publicKey": inp["public_key"], "ip": ip if "/" in ip else ip + "/32"}
    if inp.get("domain") and inp.get("port"):
        item["endpoint"] = "%s:%s" % (inp["domain"], inp["port"])
        item["persistentKeepalive"] = 25
    return item


def main():
    ops = []
    record = None
    try:
        payload = json.load(sys.stdin)
        action, schema = payload["action"], payload["schema"]
        record = Record(payload["record"])
        inp = read_input(record, payload.get("input") or {})
        if schema == "vm":
            result = vm_action(action, inp, ops)
        elif schema == "wireguard":
            result = wireguard_action(action, inp, ops)
        else:
            raise Fail("unknown schema [%s]" % schema)
        if result is None:
            record.delete()
            ops.append("delete record %s" % payload["record"]["url"])
        else:
            record.write(payload.get("return") or {}, result)
        print(json.dumps({"operations": ops, "record_changes": record.changes}, ensure_ascii=False))
        return 0
    except Fail as e:
        print(json.dumps({"operations": ops, "record_changes": record.changes if record else {}, "error": str(e)}, ensure_ascii=False))
        return 2
    except Exception as e:  # noqa: BLE001 未预料的错误也按失败返回,便于 review
        print(json.dumps({"operations": ops, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False))
        return 3


if __name__ == "__main__":
    sys.exit(main())
