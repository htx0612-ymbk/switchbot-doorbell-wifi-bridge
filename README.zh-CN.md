# SwitchBot 智能可视门铃（普通款）私有热点 `IPC_XXXX` 有线 VLAN 桥接完全指南

**语言 / Languages:** [English](./README.md) | **简体中文** | [日本語](./README.ja.md)

> **无需挪动门铃与室内主屏、无需重新拉线、无需解绑原厂配对——用现有网线 + 户外 AP + OpenWrt 迷你路由，彻底解决隔厚钢筋混凝土墙、金属防盗门或跨楼层导致的门铃画面卡死、无声与漏铃问题。**

---

## 一、为什么把家里路由器搬到门口，门铃画面还是卡？

如果你使用的是 **SwitchBot 智能可视门铃（普通款 / 日版スマートテレビドアホン）**——即 **室内主屏 `W1050000`（`W6802000`）+ 室外机 `W1050001`（`W6702001`）**，你可能会发现：哪怕门口的家庭 Wi-Fi 信号满格，按门铃时主屏依然转圈、静帧或没声音。

通过 APK 字节码逆向与真机抓包实测，我们查明了完整底层机制：

1. **主屏内部采用“一芯双网（STA + SoftAP）”隔离架构**：
   - **STA 客户端接口**：连接你家的 2.4GHz 路由器 Wi-Fi，仅用于访问 SwitchBot 云服务器（手机 App 远程查看）以及与室内副屏（`W1050003`）通信。
   - **SoftAP 私有热点接口（`IPC_XXXX`）**：主屏自己发射一个独立的 2.4GHz 私有 Wi-Fi 热点 **`IPC_XXXX`**（`XXXX` 取自主屏蓝牙 MAC 后四位；**出厂默认初始密码为 `123456789`**，可用本仓库只读脚本一键核实你自家的真实密码）。
2. **室外机的实时音视频根本不走家庭路由器 Wi-Fi**：
   - 门口室外机平时直连主屏发出的 `IPC_XXXX`。
   - 一旦中间隔着**厚钢筋混凝土承重墙、室外墙体结构、跨楼层**或**金属防盗门**，2.4GHz 信号衰减到 `-80 dBm` 以下，实时高清视频就会严重丢包冻结。

本项目公开了全套已验证的底层通信原理、**严格只读的主屏热点密码提取工具**，以及基于 **户外 VLAN AP + OpenWrt（GL-MT3000）单客户端二层 MAC-NAT 透明桥接方案**，让门铃的 `IPC_XXXX` 信号借道现有网线绕过墙体障碍。

---

## 二、真机实测核心发现（避坑必读）

| 关键问题 | 逆向与真机实测结论 |
| :--- | :--- |
| **如何安全获取自家主屏的 `IPC_XXXX` 密码？** | 官方 App 在首次配网（`DoorbellBindActivity` → `lh5` 协程）时，通过云端物模型发送**只读查询 `functionID = 841`**，索取属性 **`8213`（`indoorSsid`）** 与 **`8214`（`indoorPwd`）** 并经 MQTT 回传。本仓库 [`tools/read_switchbot_doorbell_wifi.py`](./tools/read_switchbot_doorbell_wifi.py) 仅复刻这一步只读询问（零售机实测默认密码为 **`123456789`**，APK 内置回退值为 `wocao_12` / `woankeji`），**不改配对、不轮换密钥，100% 不影响现役门铃**。 |
| **为什么用手机连 `IPC_XXXX` 提示“无法连接”（非密码错误）？** | 主屏 `IPC_XXXX` **没有无线 MAC 白名单，也没有单终端踢除拦截，但它不开 DHCP 服务器！** 现代安卓/iOS 收不到 DHCP 地址会直接断开报错；用 Windows 笔记本连接则能一次通过握手并退回 `169.254.x.x` 链路本地地址稳定保持在线。 |
| **主屏与室外机用什么 IP 通信？** | 室外机固件写死了**固定静态 IP `222.111.112.100`**，室内主屏私有侧固定为 **`222.111.112.1`**，双方直接通过 ARP + IPv4 UDP 传输音视频。 |
| **注意区分室外机的“两套 MAC 地址”！** | SwitchBot App 设备信息页只显示室外机的 **蓝牙 BLE MAC**（`B0:E9:FE:...`，卧安科技段）；而室外机内部的 **2.4GHz Wi-Fi 模组** 拥有完全独立的硬件 MAC（实测常见为 **深圳微联 V-Link 段 `1C:4E:A2:...`**）。配置网桥过滤规则时必须填 **Wi-Fi MAC**！ |
| **室外机锁死主屏 BSSID 吗？挑加密方式吗？** | **不锁 BSSID！** 蓝牙配网帧（`0x57 0x0F`）只写入了 SSID 与密码。虽然 Windows 直连主屏会协商出 `WPA2-PSK GCMP`，但实测室外机**完全兼容普通户外 AP（如 EAP225 原厂固件）的标准 `WPA2-PSK (AES/CCMP)` 加密**。 |
| **同信道锁定至关重要！** | 主屏 `IPC_XXXX` 的信道会跟随它所连家庭 2.4GHz 路由器的信道变化。实测发现：若户外 AP 与主屏处在不同信道（如信道 1 vs 信道 9），室外机会在通话中途出现 10~14 秒断流重连；**将【家庭主路由 + 主屏 + 户外 AP】全部固定在同一 2.4GHz 信道（如信道 9）后，按铃通话稳定顺畅。** |

---

## 三、方案网络拓扑

```text
[门口室外机 W1050001]
  静态 IP: 222.111.112.100 | Wi-Fi MAC: 1C:4E:A2:XX:XX:XX
        │
        │ 2.4 GHz Wi-Fi（SSID: IPC_XXXX，WPA2-PSK AES，固定信道 9）
        ▼
[户外 / 门廊附近无线 AP（如 TP-Link EAP225-Outdoor）]
  新建 2.4G SSID "IPC_XXXX" ──▶ 绑定独立 802.1Q VLAN 99（与家庭 192.168.x.x 主网隔离）
        │
        │ 现有入户网线（可穿过支持透传标签的交换机，彻底绕开厚混凝土墙体障碍）
        ▼
[室内主屏旁的 OpenWrt 迷你路由（如 GL.iNet GL-MT3000）]
  WAN 口 eth0.99 ◀──▶ br-db99 ◀──▶ veth (db-ins/db-air) + tc + nftables 单客户端 MAC-NAT ◀──▶ apcli0
        │
        │ 2.4 GHz 无线客户端（严格锁定室内主屏 BSSID B2:E9:FE:XX:XX:XX，信道 9）
        ▼
[室内原装主屏 W1050000]
  私有热点口: IPC_XXXX (222.111.112.1)  +  家庭 Wi-Fi 客户端口 (192.168.x.x)
```

### 为什么要用 `eth0.99` + `veth` + `tc` + `nftables` 二层 MAC-NAT？
普通 IEEE 802.11 三地址无线客户端接口（`apcli0`）不能直接塞进 Linux 普通网桥，否则上游主屏 SoftAP 会拒绝源 MAC 与已关联客户端不一致的无线帧。
`doorbell99` 服务通过一对 `veth` 虚拟网卡 + `tc mirred` 重定向 + `nftables` 二层/ARP 硬件地址单客户端双向改写，在不改动路由器原有 LAN、科学上网或 Tailscale 组网的前提下，实现 `222.111.112.100 ↔ 222.111.112.1` 的全透明有线穿墙桥接。

---

## 四、所需硬件清单

1. **户外或靠近玄关、支持 Multi-SSID + VLAN 的 2.4GHz 无线 AP**（有网线通往室内）：
   - 实测通过：**TP-Link EAP225-Outdoor V3**（原厂 `5.1.5` 独立管理固件即可，**无需刷机**）。其他支持给单独 SSID 打 VLAN 标签的 Omada / UniFi / OpenWrt AP 均可。
2. **中间交换机（如有）**：
   - 推荐使用网管交换机透传 VLAN 99；实测主流非网管千兆交换机（如绿联 `UGREEN UG206P` PoE+ 交换机与绿联 8 口交换机）也可原样透传带 802.1Q VLAN 99 标签的以太网帧。
3. **放在室内主屏附近（1~3 米内）的 OpenWrt 迷你路由器**：
   - 实测通过：**GL.iNet GL-MT3000（Beryl AX）** 原厂固件（基于 OpenWrt + 联发科 `ra0`/`apcli0` 驱动，带 `tc`、`kmod-veth`、`nftables` 桥接表支持）。

---

## 五、手把手配置步骤

### 第 1 步：只读提取自家主屏的 `IPC_XXXX` 名称与密码

在任意装有 Python 3.10+ 的电脑上安装 `cryptography`（`pip install cryptography`），运行：

```bash
python tools/read_switchbot_doorbell_wifi.py
```

按终端提示在本地输入你的 SwitchBot 账号邮箱与密码（支持二次验证码 MFA，密码绝不落盘），即可直接打印出：
- **`8213` (`indoorSsid`)**：主屏私有热点名（如 `IPC_XXXX`）
- **`8214` (`indoorPwd`)**：主屏私有热点密码（出厂通常为 **`123456789`**）

*(可选验证)* 在 Windows 10/11 笔记本上运行 [`windows-diagnostics/IPC-Check-v2.ps1`](./windows-diagnostics/IPC-Check-v2.ps1) 并从系统 Wi-Fi 菜单连接一次 `IPC_XXXX`，只要显示“已连接 / 仅链路本地 `169.254.x.x`”即证明密码完全正确。

---

### 第 2 步：在户外 AP 上创建 `IPC_XXXX`（VLAN 99）并查出室外机真实 Wi-Fi MAC

1. 登录户外 AP 管理后台（以 TP-Link EAP225 为例）：
   - 进入 **Wireless → Wireless Settings → 2.4GHz**，点击 **+ Add** 新增一条无线网（保留原有家庭 Wi-Fi 不动）：
     - **SSID**：填入第 1 步读出的 `IPC_XXXX`（一字不差，区分大小写）
     - **Security Mode**：`WPA-Personal` / `WPA2-PSK` / 加密选 **`AES`**
     - **Wireless Password**：填入第 1 步读出的密码（如 `123456789`）
     - **Guest Network（访客网络）**：保持关闭
   - 进入左侧 **Wireless → VLAN**（⚠️ **注意：只改 `Wireless` 下的 `VLAN`，切勿修改 `System` 下的 `Management VLAN`！**）：
     - 将 `IPC_XXXX` 的 VLAN 设为 **`Enable`**，填入 **`99`** 并保存。
2. **获取室外机真实的 Wi-Fi MAC 地址**：
   - 临时拔掉室内一楼主屏电源 30 秒，去门口**按一下实体门铃按键**唤醒室外机，刷新户外 AP 的 **Monitoring → Clients（客户端列表）**；
   - 列表中会出现一台连接在 `IPC_XXXX`、IP 显示为 **`222.111.112.100`** 的设备，记下它的 **`MAC Address`**（通常为 `1C-4E-A2-XX-XX-XX`）；
   - 将室内主屏插回电源。

---

### 第 3 步：将全链路 2.4GHz 锁定在同一信道（防通话断流）

1. 登录家里主路由器，将 **家庭 2.4GHz Wi-Fi 的信道从“自动”改为固定信道（例如 `信道 9`）**——室内主屏重启或重连后，它的 `IPC_XXXX` 会自动跟随到信道 9。
2. 在户外 AP 的 **Wireless → Radio Settings → 2.4GHz** 中，也将信道从 `Auto` 改为**同一个固定信道（`信道 9`）**。

---

### 第 4 步：查出室内主屏 BSSID 并在 GL-MT3000 上部署 `doorbell99` 服务

1. SSH 登录放在室内主屏附近的 `GL-MT3000`，扫描并确认**室内主屏**自己的 `IPC_XXXX` BSSID（室内主屏距离近，信号在 `-35 ~ -50 dBm` 左右，通常以 `B2:E9:FE:...` 开头，千万别选成信号较弱的户外 AP BSSID）：
   ```sh
   iwpriv ra0 set SiteSurvey=1
   sleep 4
   iwpriv ra0 get_site_survey | grep IPC_
   ```
2. 将本仓库 [`openwrt-bridge/`](./openwrt-bridge/) 下的文件上传到路由器：
   - `/etc/doorbell99/config.env`（由 `config.env.example` 复制并 `chmod 600`，填入你自家的 `IPC_SSID`、`MONITOR_BSSID`、`DOORBELL_WIFI_MAC`、`VLAN_ID=99`）
   - `/etc/doorbell99/monitor.key`（`chmod 600`，单行写入主屏热点密码如 `123456789`）
   - `/etc/doorbell99/filter.nft.in`、`up`、`down`、`service`（均 `chmod 700`）
   - `/etc/init.d/doorbell99`（由 `doorbell99.init` 复制并 `chmod 755`）
3. 启动并设为开机自启：
   ```sh
   /etc/init.d/doorbell99 enable
   /etc/init.d/doorbell99 start
   sleep 15
   sh /etc/doorbell99/service check
   ```
   看到输出 `isolated`、`associated`、`uplink-ready` 以及 `channel=9 monitor=9` 即代表桥接就绪！现在去门口按门铃，室内主屏即可流畅出画并双向通话。

---

## 六、已知物理边界与进阶升级路线（蓝牙 BLE 休眠唤醒说明）

为了不让大家走弯路，这里把**这套 Wi-Fi 有线桥能 100% 解决什么**以及**还受什么物理限制**彻底讲透：

### 1. 现役直接搞定的核心场景（出路 1：满足来客按铃高清通话）
- **门口访客按实体门铃 100% 可用**：按下门铃实体键时，外机由硬件中断直接唤醒 Wi-Fi 模组连入户外 AP，不依赖蓝牙唤醒，1~2 秒即可在主屏响铃并建立高清画面与双向语音。
- **日常提示**：待机久了没人按门铃时，主屏或手机 App 可能会显示 *“子设备/室外机未连接”*——**请放心忽略，这完全不影响门口来客按铃响铃和视频通话**！

### 2. 为什么隔着厚重混凝土墙体时，从主屏“主动发起监看”仍可能转圈？
- 经核查无线电认证资料（FCC `2AKXB-W6702001` / `2AKXB-W6802000` 及 TELEC），整机**只有 2.4GHz Wi-Fi 和 2.4GHz 蓝牙 BLE 5.0**（无 Sub-1GHz 远距离射频）；同时抓包证实主屏 Wi-Fi 信标中仅有标准微软 WMM 字段（`00:50:F2`），**无 Wi-Fi 信标唤醒位**。
- 通话挂断约 5 秒后（`SetSleepOrder(5)`），即便外机接了低压常电线，固件仍会自动断开 Wi-Fi 进入省电态，改为周期发送 **`ConnectableUndirected` 蓝牙 BLE 5.0 广播**。
- 平时主屏靠收听这条蓝牙广播判断“子机在线”；当你在无人按铃时点主屏「主动监看」，主屏必须先收到外机的蓝牙广播并建立**直连蓝牙 GATT 连接**才能叫醒外机开 Wi-Fi。如果中间隔着厚重混凝土结构把直连蓝牙衰减到 `-90 dBm` 以下，主动唤醒就会超时。

### 3. 进阶可选方案（出路 2：双 `ESP32-C3` 蓝牙借 Wi-Fi 穿墙桥蓝图）
如果你未来还想把“主屏随时秒开主动监看 + 消除待机未连接提示”也彻底打通，只需添置两块拇指大的 USB-C 版 **`ESP32-C3`**：
- **窗边/户外哨兵端 ESP32 #1**：近距离接收门外外机的 BLE `ADV_IND` 广播并通过家庭 Wi-Fi UDP 发回室内；
- **主屏旁替身端 ESP32 #2**：克隆外机 BLE MAC 在主屏旁贴脸广播心跳（厚墙体天然隔离室内外信号不冲突），并在主屏点击主动监看发起 BLE GATT 写入（SwitchBot GATT `cba20d00-224d-11e6-9fb8-0002a5d5c51b` 链路层无系统配对绑定，加密封装在 `0x57 0x0F` 应用层载荷内）时，经家庭 Wi-Fi 毫秒级透传给窗边哨兵 ESP32 #1 唤醒真外机。

---

## 七、致谢与贡献分工

本项目由真实家庭复杂墙体环境下的多轮排障实践整理而成，凝聚了人机协作的完整工程记录：

- **现场实测与场景验证**：项目作者（保留原位、原画质与现有布线完成全流程多轮对照验证）。
- **APK 逆向、热点只读提取工具与协议/BLE 根因定案**：**Antigravity**（逆向还原 `functionID=841` `8213`/`8214` 私有热点只读提取脚本、验证 `222.111.112.100` 静态网段与 EAP225 接管可行性、解析内核 ARP / `0x0008` L2UF 重关联动态、定案 BLE GATT 唤醒物理边界与双 ESP32 穿墙架构）。
- **OpenWrt `doorbell99` 二层 MAC-NAT 桥接工程与被动观测套件**：**GPT / Codex**（设计并验证 `GL-MT3000` 隔离 `eth0.99` + `veth` + `tc` + `nftables` 单客户端地址转换服务、55 项桥接帧分类计数器、同信道锁定验证及 Windows `IPC-Check` / `Wake-Check` 被动观测工具）。

*免责声明：本项目为第三方家庭局域网互通工程经验分享，与 SwitchBot / 卧安科技官方无关。所有脚本均为只读查询或运行在用户自有路由器上，不修改门铃原厂固件。*
