#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SwitchBot 门铃主屏 / 私有热点网段只读探测辅助脚本
================================================
用途：
1. 在家庭路由器网段下，只读检测指定主屏/副屏 IP 的开放端口与协议头；
2. 当用笔记本无线网卡连上 `read_switchbot_doorbell_wifi.py` 读出的主屏私有热点 (IPC_XXXX) 后，
   自动识别当前私有热点的网关 IP（即主屏在私有热点侧的真实 IP），只读扫描开放端口，
   并输出对应的 Wireshark 抓包过滤表达式。
"""

from __future__ import annotations

import argparse
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_IOT_PORTS = [
    22, 23, 53, 80, 81, 88, 443, 554, 1883, 1935, 3478, 3702,
    5000, 5001, 5060, 5353, 6000, 6668, 7000, 7443,
    8000, 8008, 8080, 8081, 8088, 8090, 8443, 8554,
    8800, 8883, 8888, 8899, 9000, 9001, 9090, 9527, 10000, 10554, 49152,
]


def detect_gateways_windows() -> list[str]:
    gateways: list[str] = []
    try:
        out = subprocess.check_output(["ipconfig"], text=True, errors="ignore")
        for line in out.splitlines():
            if "Default Gateway" in line or "默认网关" in line:
                parts = line.split(":", 1)
                if len(parts) == 2:
                    ip = parts[1].strip()
                    if ip and "." in ip and ip not in gateways:
                        gateways.append(ip)
    except Exception:
        pass
    return gateways


def check_tcp_port(ip: str, port: int, timeout: float = 0.35) -> tuple[int, bool, str]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        banner = ""
        s.settimeout(0.8)
        if port in (554, 8554, 10554):
            s.sendall(f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode("ascii"))
            banner = s.recv(512).decode("ascii", errors="replace").splitlines()[0]
        elif port in (80, 81, 88, 8000, 8008, 8080, 8081, 8088, 8090):
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii"))
            banner = s.recv(512).decode("ascii", errors="replace").splitlines()[0]
        else:
            try:
                raw = s.recv(256)
                if raw:
                    banner = f"server-banner={raw[:32].hex()}"
                else:
                    banner = "open (peer closed on empty probe)"
            except socket.timeout:
                banner = "open (waiting for client handshake)"
        return port, True, banner
    except Exception:
        return port, False, ""
    finally:
        try:
            s.close()
        except Exception:
            pass


def scan_host(ip: str, full_range: bool = False) -> list[tuple[int, str]]:
    ports = list(range(1, 65536)) if full_range else COMMON_IOT_PORTS
    open_ports: list[tuple[int, str]] = []
    # 控制并发连接数，避免压垮嵌入式设备的轻量级 TCP 协议栈
    with ThreadPoolExecutor(max_workers=24) as pool:
        futures = {pool.submit(check_tcp_port, ip, p, 0.25 if full_range else 0.4): p for p in ports}
        for fut in as_completed(futures):
            port, is_open, banner = fut.result()
            if is_open:
                open_ports.append((port, banner))
    open_ports.sort(key=lambda x: x[0])
    return open_ports


def main() -> int:
    parser = argparse.ArgumentParser(description="只读探测 SwitchBot 主屏在局域网或私有热点网段开放的端口")
    parser.add_argument(
        "--target",
        help="指定目标 IP（例如 192.168.0.x；连上主屏私有热点后若不填则自动检测默认网关 IP）",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="扫描完整 1-65535 TCP 端口（并发限制 24，约耗时 1-2 分钟；默认仅快速检测 39 个常用物联网端口）",
    )
    args = parser.parse_args()

    targets = [args.target] if args.target else detect_gateways_windows()
    seen = set()
    unique_targets = [t for t in targets if not (t in seen or seen.add(t))]

    print("=" * 68)
    print(" SwitchBot 主屏只读端口探测辅助工具")
    print("=" * 68)
    if not unique_targets:
        print("[!] 未自动检测到默认网关，请使用 --target <IP> 指定目标地址。")
        return 1

    for ip in unique_targets:
        print(f"\n[*] 正在只读检测 {ip} ({'全端口 1-65535' if args.full else '常用 IoT/音视频端口'})...")
        found = scan_host(ip, full_range=args.full)
        if not found:
            print(f"  [-] {ip} 未检测到开放端口（或当前网卡不在该网段）")
        else:
            for p, info in found:
                print(f"  [+] OPEN {ip}:{p:<5d} -> {info}")
            port_filter = " || ".join(f"tcp.port == {p}" for p, _ in found)
            print(f"\n  [Wireshark 建议抓包过滤器]: ip.addr == {ip} && ({port_filter} || udp)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
