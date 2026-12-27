#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SwitchBot 智能可视门铃（普通款 W1050000 主屏）只读信息与私有热点 (8213/8214) 提取脚本
====================================================================================
严格只读保证：
- 仅调用账号登录、设备列表查询 (/homepage/v1/device/getall)、
  属性影子读取 (/device/device/v1/shadow/getByIDs) 与物模型只读查询 (functionID=841)。
- 绝不调用任何写属性、重绑 MAC、重置通信密钥 (getLinkKey) 或解绑接口，100% 不影响门口现役门铃。
- 账号密码仅在本地终端输入直连 SwitchBot 官方接口，不落盘、不外传（除非显式指定 --save-json）。
"""

from __future__ import annotations

import argparse
import base64
import getpass
import gzip
import json
import os
import re
import socket
import ssl
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

SWITCHBOT_CLIENT_ID = "5nnwmhmsa9xxskm14hd85lm9bm"
ACCOUNT_BASE = "https://account.api.switchbot.net"

DOORBELL_TYPES = {
    "W1050000": "室内主屏 (WoDoorbellIndoor)",
    "W1050001": "基础版室外机 (WoBasicOutdoor)",
    "W1050002": "Pro 室外机 (WoDoorbellOutdoor)",
    "W1050003": "室内副屏/扩展屏 (WoDoorbellRelay)",
    "W1215000": "可视门铃 Vision",
    "W1231000": "可视门铃 Vision Quick",
}


def normalize_device_id(raw: str) -> str:
    """按官方 App PhoneUtils.d() 规范化为 xxxx-xxxx-xxxx-xxxx（16 位十六进制）。"""
    hex_only = re.sub(r"[^0-9a-fA-F]", "", raw or "")
    if len(hex_only) < 16:
        return raw
    head16 = hex_only[:16].lower()
    return "-".join(head16[i * 4 : i * 4 + 4] for i in range(4))


def simp_mac(mac: str) -> str:
    return (mac or "").replace(":", "").replace("-", "").upper()


def http_post_json(
    url: str,
    body: dict[str, Any] | None = None,
    token: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "SwitchBot/10.13.2 (Android)",
    }
    if token:
        headers["authorization"] = token
    data = json.dumps(body).encode("utf-8") if body is not None else b"{}"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} 请求失败 ({url}): {err_body}") from exc


# ---------------------------------------------------------------------------
# 极简纯标准库 MQTT 3.1.1 TLS 客户端（免安装 paho-mqtt，仅作只读订阅等待回包）
# ---------------------------------------------------------------------------
def _encode_remaining_length(length: int) -> bytes:
    out = bytearray()
    while True:
        digit = length % 128
        length //= 128
        if length > 0:
            digit |= 0x80
        out.append(digit)
        if length == 0:
            break
    return bytes(out)


def _decode_remaining_length(sock: ssl.SSLSocket) -> int:
    multiplier = 1
    value = 0
    while True:
        b = sock.recv(1)
        if not b:
            raise EOFError("MQTT 连接已关闭")
        encoded = b[0]
        value += (encoded & 127) * multiplier
        if (encoded & 128) == 0:
            return value
        multiplier *= 128
        if multiplier > 128 * 128 * 128:
            raise ValueError("MQTT Remaining Length 格式错误")


def _encode_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def _recv_exact(sock: ssl.SSLSocket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("MQTT 读取中断")
        buf.extend(chunk)
    return bytes(buf)


class MinimalTlsMqttSubscriber:
    """只读 MQTT 3.1.1 TLS 订阅器：用于接收 functionID=841 的设备实时属性响应。"""

    def __init__(self, endpoint_url: str, client_id: str, cert_pem: bytes, key_pem: bytes) -> None:
        parsed = urllib.parse.urlsplit(endpoint_url)
        self.host = parsed.hostname or endpoint_url
        self.port = parsed.port or 8883
        self.client_id = client_id
        self.cert_pem = cert_pem
        self.key_pem = key_pem
        self.sock: ssl.SSLSocket | None = None

    def connect_and_subscribe(self, topics: list[str]) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="sb_mqtt_")
        cert_path = os.path.join(tmp_dir, "cert.pem")
        key_path = os.path.join(tmp_dir, "key.pem")
        try:
            with open(cert_path, "wb") as cf:
                cf.write(self.cert_pem)
            with open(key_path, "wb") as kf:
                kf.write(self.key_pem)

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.options |= ssl.OP_NO_COMPRESSION
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        finally:
            for p in (cert_path, key_path):
                try:
                    os.remove(p)
                except OSError:
                    pass
            try:
                os.rmdir(tmp_dir)
            except OSError:
                pass

        raw_sock = socket.create_connection((self.host, self.port), timeout=12.0)
        self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)

        # MQTT 3.1.1 CONNECT (CleanSession=1, KeepAlive=60)
        var_header = _encode_utf8("MQTT") + bytes([0x04, 0x02]) + struct.pack("!H", 60)
        payload = _encode_utf8(self.client_id)
        pkt = bytes([0x10]) + _encode_remaining_length(len(var_header) + len(payload)) + var_header + payload
        self.sock.sendall(pkt)

        # 读取 CONNACK
        first = _recv_exact(self.sock, 1)[0]
        rem_len = _decode_remaining_length(self.sock)
        connack = _recv_exact(self.sock, rem_len)
        if (first >> 4) != 2 or len(connack) < 2 or connack[1] != 0:
            rc = connack[1] if len(connack) >= 2 else -1
            raise RuntimeError(f"MQTT CONNACK 鉴权或连接失败: packet_type={first >> 4}, rc={rc}")

        # MQTT SUBSCRIBE
        pkt_id = 1
        sub_payload = bytearray()
        for t in topics:
            sub_payload.extend(_encode_utf8(t))
            sub_payload.append(0x00)  # QoS 0
        sub_vh = struct.pack("!H", pkt_id)
        sub_pkt = (
            bytes([0x82])
            + _encode_remaining_length(len(sub_vh) + len(sub_payload))
            + sub_vh
            + bytes(sub_payload)
        )
        self.sock.sendall(sub_pkt)

    def poll_messages(self, timeout_sec: float = 12.0) -> list[tuple[str, Any]]:
        if not self.sock:
            return []
        deadline = time.time() + timeout_sec
        received: list[tuple[str, Any]] = []
        while time.time() < deadline:
            remaining = max(0.3, deadline - time.time())
            self.sock.settimeout(min(2.5, remaining))
            try:
                first_b = self.sock.recv(1)
                if not first_b:
                    break
                first = first_b[0]
                rem_len = _decode_remaining_length(self.sock)
                body = _recv_exact(self.sock, rem_len) if rem_len > 0 else b""
            except socket.timeout:
                continue
            except OSError:
                break

            pkt_type = first >> 4
            qos = (first >> 1) & 0x03
            if pkt_type == 3:  # PUBLISH
                topic_len = struct.unpack("!H", body[:2])[0]
                idx = 2 + topic_len
                topic = body[2:idx].decode("utf-8", errors="replace")
                if qos > 0:
                    pkt_id = struct.unpack("!H", body[idx : idx + 2])[0]
                    idx += 2
                    if qos == 1:
                        self.sock.sendall(bytes([0x40, 0x02]) + struct.pack("!H", pkt_id))
                raw_msg = body[idx:]
                parsed_msg = _decode_mqtt_payload(raw_msg)
                received.append((topic, parsed_msg))
                # 如果已拿到物模型 response 回包，立即提前结束等待
                if topic.endswith("/response"):
                    break
        return received

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.sendall(bytes([0xE0, 0x00]))  # DISCONNECT
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def _decode_mqtt_payload(raw: bytes) -> Any:
    text = raw.decode("utf-8", errors="replace").strip()
    try:
        obj = json.loads(text)
        if isinstance(obj, dict) and isinstance(obj.get("messages"), str):
            try:
                decompressed = gzip.decompress(base64.b64decode(obj["messages"])).decode("utf-8")
                obj["messages"] = json.loads(decompressed)
            except Exception:
                pass
        return obj
    except Exception:
        return text


# ---------------------------------------------------------------------------
# SwitchBot 官方账号登录（含邮箱二次验证 MFA 支持）与只读查询流程
# ---------------------------------------------------------------------------
def switchbot_login(username: str, password: str, device_id: str) -> dict[str, Any]:
    norm_dev_id = normalize_device_id(device_id)
    login_body = {
        "clientId": SWITCHBOT_CLIENT_ID,
        "deviceInfo": {
            "deviceId": norm_dev_id,
            "deviceName": "SwitchBotReadOnlyInspector",
            "model": "SwitchBot-ReadOnly-Inspector",
        },
        "grantType": "password",
        "password": password,
        "username": username,
        "verifyCode": "",
    }
    resp = http_post_json(f"{ACCOUNT_BASE}/account/api/v2/user/login", login_body)
    if resp.get("statusCode") != 100:
        raise RuntimeError(f"登录失败 (statusCode={resp.get('statusCode')}): {resp.get('message') or resp}")

    body = resp.get("body") or {}
    if body.get("mfa_enabled") and "access_token" not in body:
        mfa_token = body["mfa_token"]
        print("[!] 账号开启了邮箱两步验证 (MFA)，正在请求发送邮箱验证码...")
        send_resp = http_post_json(
            f"{ACCOUNT_BASE}/account/api/v2/verification/code/send",
            {
                "clientId": SWITCHBOT_CLIENT_ID,
                "method": "email",
                "ops": "mfa",
                "proof": {"mfaToken": mfa_token},
            },
        )
        if send_resp.get("statusCode") != 100:
            raise RuntimeError(f"发送 MFA 验证码失败: {send_resp}")
        code = input("请输入邮箱收到的 SwitchBot 验证码: ").strip()
        verify_resp = http_post_json(
            f"{ACCOUNT_BASE}/account/api/v1/user/mfa/verify",
            {
                "clientId": SWITCHBOT_CLIENT_ID,
                "auth": {"method": "email", "credential": code},
                "mfaToken": mfa_token,
                "deviceInfo": login_body["deviceInfo"],
            },
        )
        if verify_resp.get("statusCode") != 100:
            raise RuntimeError(f"MFA 验证失败: {verify_resp}")
        body = verify_resp.get("body") or {}

    access_token = body.get("access_token")
    if not access_token:
        raise RuntimeError(f"登录返回中缺少 access_token: {list(body.keys())}")

    user_resp = http_post_json(f"{ACCOUNT_BASE}/account/api/v1/user/userinfo", token=access_token)
    if user_resp.get("statusCode") != 100:
        raise RuntimeError(f"获取 userinfo 失败: {user_resp}")
    user_info = user_resp["body"]
    bot_region = user_info["botRegion"]
    user_id = user_info["userID"]

    ep_resp = http_post_json(
        f"{ACCOUNT_BASE}/admin/admin/api/v1/botregion/endpoint",
        {"botRegion": bot_region},
        token=access_token,
    )
    if ep_resp.get("resultCode") != 100:
        raise RuntimeError(f"获取区域节点失败: {ep_resp}")

    endpoints = ep_resp.get("data") or []
    wonderlab_ep = next((e["host"] for e in endpoints if e.get("name") == "wonderlabs"), None)
    mqtt_ep = next((e["host"] for e in endpoints if e.get("name") == "MQTTSelfSigned"), None)
    if not wonderlab_ep:
        raise RuntimeError(f"未找到 wonderlabs 节点: {endpoints}")

    return {
        "access_token": access_token,
        "user_id": user_id,
        "bot_region": bot_region,
        "device_id": norm_dev_id,
        "wonderlab_endpoint": wonderlab_ep,
        "mqtt_endpoint": mqtt_ep,
    }


def fetch_mqtt_cert_pem(wonderlab_ep: str, access_token: str) -> tuple[bytes, bytes]:
    resp = http_post_json(
        f"{wonderlab_ep}/wonder/user/policyCer",
        {"MQTTSelfSigned": True},
        token=access_token,
    )
    if resp.get("statusCode") != 100:
        raise RuntimeError(f"获取 MQTT 临时证书失败: {resp}")
    p12_bytes = base64.b64decode(resp["body"])
    loaded = pkcs12.load_pkcs12(p12_bytes, b"12345678")
    key_pem = loaded.key.private_bytes(
        serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = loaded.cert.certificate.public_bytes(serialization.Encoding.PEM)
    return cert_pem, key_pem


def fetch_all_devices(wonderlab_ep: str, access_token: str) -> list[dict[str, Any]]:
    grp_resp = http_post_json(f"{wonderlab_ep}/homepage/v1/group/getall", token=access_token)
    if grp_resp.get("resultCode") != 100:
        raise RuntimeError(f"获取家庭分组失败: {grp_resp}")
    groups = (grp_resp.get("data") or {}).get("groups") or []
    all_devs: list[dict[str, Any]] = []
    for g in groups:
        gid = g.get("groupID")
        dev_resp = http_post_json(
            f"{wonderlab_ep}/homepage/v1/device/getall",
            {"groupID": gid},
            token=access_token,
        )
        if dev_resp.get("resultCode") == 100:
            all_devs.extend(((dev_resp.get("data") or {}).get("devices")) or [])
    return all_devs


def read_shadow_properties(
    wonderlab_ep: str, access_token: str, device_mac: str, prop_ids: list[int]
) -> dict[str, Any]:
    """调用 /device/device/v1/shadow/getByIDs 只读获取云端缓存的物模型属性。"""
    resp = http_post_json(
        f"{wonderlab_ep}/device/device/v1/shadow/getByIDs",
        {"deviceID": simp_mac(device_mac), "propertyIDs": prop_ids},
        token=access_token,
    )
    return resp


def query_live_properties_841(
    session: dict[str, Any],
    device_mac: str,
    prop_ids: list[str],
) -> dict[str, Any]:
    """
    完全复刻 APK 内 lh5.invokeSuspend / dmhttp.js httpInvokeFunc 的只读查询：
    通过 functionID=841 向在线主屏实时读取 ["8213", "8214", "845", "846"]。
    """
    mqtt_ep = session.get("mqtt_endpoint")
    if not mqtt_ep:
        return {"error": "当前区域无 MQTTSelfSigned 节点"}

    user_id = session["user_id"]
    client_id = f"APP_Android_{user_id}_{session['device_id']}"
    resp_topic = f"v1_1/{user_id}/{client_id}/response"
    req_id = str(uuid.uuid4())

    cert_pem, key_pem = fetch_mqtt_cert_pem(session["wonderlab_endpoint"], session["access_token"])
    sub = MinimalTlsMqttSubscriber(mqtt_ep, client_id, cert_pem, key_pem)
    try:
        sub.connect_and_subscribe([resp_topic, f"v1_1/{user_id}/#"])
        invoke_body = {
            "deviceID": simp_mac(device_mac),
            "functionID": 841,
            "params": {"0": prop_ids},
            "notify": {"url": resp_topic, "type": "mqtt"},
            "optSrc": "app",
            "timeout": 20000,
            "requestID": req_id,
        }
        http_ack = http_post_json(
            f"{session['wonderlab_endpoint']}/command/cmd/api/v1/func/invoke",
            invoke_body,
            token=session["access_token"],
        )
        msgs = sub.poll_messages(timeout_sec=14.0)
        return {"http_ack": http_ack, "mqtt_messages": msgs}
    finally:
        sub.close()


def extract_wifi_from_results(shadow_resp: dict[str, Any], live_resp: dict[str, Any]) -> dict[str, str | None]:
    result: dict[str, str | None] = {
        "8213_indoorSsid": None,
        "8214_indoorPwd": None,
        "845_lanIp": None,
        "846_homeWifiSsid": None,
    }
    # 1. 从 shadow/getByIDs 提取
    s_data = shadow_resp.get("data") if isinstance(shadow_resp, dict) else None
    if isinstance(s_data, dict):
        for pid, key in (
            ("8213", "8213_indoorSsid"),
            ("8214", "8214_indoorPwd"),
            ("845", "845_lanIp"),
            ("846", "846_homeWifiSsid"),
        ):
            item = s_data.get(pid)
            if isinstance(item, dict) and item.get("value") is not None:
                result[key] = str(item["value"])
            elif isinstance(item, (str, int)):
                result[key] = str(item)

    # 2. 从实时 MQTT response (zpb.onSuccess 结构: payload.params["1"]["8213"]) 提取覆盖
    for _topic, payload in (live_resp.get("mqtt_messages") or []):
        if not isinstance(payload, dict):
            continue
        # 兼容两层包装: res.data.payload.params 或 payload.params
        candidates = [
            payload,
            payload.get("data") if isinstance(payload.get("data"), dict) else None,
            payload.get("payload") if isinstance(payload.get("payload"), dict) else None,
        ]
        if isinstance(payload.get("data"), dict) and isinstance(payload["data"].get("payload"), dict):
            candidates.append(payload["data"]["payload"])

        for cand in candidates:
            if not isinstance(cand, dict):
                continue
            params = cand.get("params")
            if isinstance(params, dict):
                prop_map = params.get("1") if isinstance(params.get("1"), dict) else params
                if isinstance(prop_map, dict):
                    if prop_map.get("8213"):
                        result["8213_indoorSsid"] = str(prop_map["8213"])
                    if prop_map.get("8214"):
                        result["8214_indoorPwd"] = str(prop_map["8214"])
                    if prop_map.get("845"):
                        result["845_lanIp"] = str(prop_map["845"])
                    if prop_map.get("846"):
                        result["846_homeWifiSsid"] = str(prop_map["846"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="只读查询 SwitchBot 门铃室内主屏 (W1050000) 私有热点 SSID/密码 (8213/8214) 与关联元数据"
    )
    parser.add_argument("--email", help="SwitchBot 账号邮箱（不填则在终端交互输入）")
    parser.add_argument(
        "--save-json",
        metavar="PATH",
        help="可选：将完整返回保存为本地 JSON 文件（默认不落盘以保护密码）",
    )
    args = parser.parse_args()

    print("=" * 72)
    print(" SwitchBot 门铃主屏 (W1050000) 只读私有热点 (8213/8214) 提取工具")
    print(" [安全模式] 全程仅执行只读查询，绝不修改任何设备绑定或配网状态")
    print("=" * 72)

    email = args.email or input("请输入 SwitchBot 账号邮箱: ").strip()
    if not email:
        print("[-] 未输入邮箱，已退出。")
        return 1
    try:
        password = getpass.getpass("请输入 SwitchBot 账号密码（输入时不回显）: ").strip()
    except Exception:
        password = input("请输入 SwitchBot 账号密码: ").strip()
    if not password:
        print("[-] 未输入密码，已退出。")
        return 1

    rand_device_id = uuid.uuid4().hex[:16]
    print("\n[1/4] 正在登录 SwitchBot 官方账号接口...")
    session = switchbot_login(email, password, rand_device_id)
    print(
        f"  [+] 登录成功！区域: {session['bot_region']} | "
        f"Wonderlabs 节点: {session['wonderlab_endpoint']}"
    )

    print("\n[2/4] 正在枚举账号下的门铃系列设备...")
    all_devices = fetch_all_devices(session["wonderlab_endpoint"], session["access_token"])
    doorbell_devices = []
    for d in all_devices:
        detail = d.get("device_detail") or {}
        dtype = detail.get("device_type") or ""
        if dtype in DOORBELL_TYPES or "doorbell" in dtype.lower() or dtype.startswith("W105"):
            doorbell_devices.append(d)

    if not doorbell_devices:
        print(f"  [!] 未找到 W105 系列门铃设备（账号下共 {len(all_devices)} 台设备）：")
        for d in all_devices:
            det = d.get("device_detail") or {}
            print(f"      - {d.get('device_name')} | MAC={d.get('device_mac')} | type={det.get('device_type')}")
        return 0

    full_dump: list[dict[str, Any]] = []
    for d in doorbell_devices:
        det = d.get("device_detail") or {}
        dtype = det.get("device_type", "")
        mac = d.get("device_mac", "")
        print("-" * 72)
        print(f"设备名称 : {d.get('device_name')}")
        print(f"设备类型 : {dtype} — {DOORBELL_TYPES.get(dtype, '门铃相关设备')}")
        print(f"设备 MAC : {mac} (Wi-Fi MAC: {det.get('wifi_mac', 'N/A')})")
        print(f"关联对端 : parent_device = {det.get('parent_device', 'N/A')}")
        print(f"固件版本 : {det.get('version', 'N/A')} | KVS 区域: {det.get('awsRegion', 'N/A')}")
        print(f"KVS 通道 : {det.get('channelARN', 'N/A')}")

        entry_record: dict[str, Any] = {"device": d}

        if dtype in ("W1050000", "W1050003"):
            print(f"\n[3/4] 正在读取 {mac} 云端影子属性 (845, 846, 8213, 8214)...")
            try:
                shadow_resp = read_shadow_properties(
                    session["wonderlab_endpoint"],
                    session["access_token"],
                    mac,
                    [845, 846, 8213, 8214],
                )
            except Exception as exc:
                shadow_resp = {"error": str(exc)}
                print(f"  [!] 影子读取异常: {exc}")
            entry_record["shadow_845_846_8213_8214"] = shadow_resp

            live_resp: dict[str, Any] = {}
            if dtype == "W1050000":
                print(f"[4/4] 正在通过物模型 functionID=841 实时向主屏 {mac} 查询私有热点 (8213/8214)...")
                try:
                    live_resp = query_live_properties_841(
                        session, mac, ["8213", "8214", "845", "846"]
                    )
                except Exception as exc:
                    live_resp = {"error": str(exc)}
                    print(f"  [!] 实时物模型查询异常: {exc}")
                entry_record["live_841_8213_8214"] = live_resp

            parsed_wifi = extract_wifi_from_results(shadow_resp, live_resp)
            entry_record["parsed_wifi"] = parsed_wifi

            print("\n  ================ 提取结果 ================")
            print(f"  家庭路由局域网 IP (845) : {parsed_wifi['845_lanIp'] or '未返回'}")
            print(f"  所连家庭 Wi-Fi 名 (846) : {parsed_wifi['846_homeWifiSsid'] or '未返回'}")
            if dtype == "W1050000":
                print(f"  ★ 主屏私有热点名称 (8213 indoorSsid) : {parsed_wifi['8213_indoorSsid'] or '未返回 (见下方原始回包)'}")
                print(f"  ★ 主屏私有热点密码 (8214 indoorPwd)  : {parsed_wifi['8214_indoorPwd'] or '未返回 (见下方原始回包)'}")
                if not parsed_wifi["8213_indoorSsid"]:
                    print("  [原始 shadow 回包]:", json.dumps(shadow_resp, ensure_ascii=False))
                    print("  [原始 841 MQTT 回包]:", json.dumps(live_resp, ensure_ascii=False))
            print("  ==========================================")

        full_dump.append(entry_record)

    if args.save_json:
        with open(args.save_json, "w", encoding="utf-8") as f:
            json.dump(full_dump, f, ensure_ascii=False, indent=2)
        print(f"\n[+] 完整只读报告已保存至: {args.save_json}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
