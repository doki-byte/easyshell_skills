---
name: easyshell-c2
description: >-
  执棋 默认 C2 通道 = 本机 easyshell MCP（外部 MCP 条目 easyshell，工具前缀 easyshell_*，
  默认绑定 easyshell-package/easyshell-mcp）。仅在已取得真实控制权后，需要看已上线植入体、下发命令、开隧道、做后渗透、
  生成载荷或钓鱼时才用 easyshell_* 工具；它是后渗透 C2 管理通道，不是 ssh/nc/curl/扫描器或目标连通性测试工具。旧内置 c2_* 监听器/会话默认已下线。让目标上线一律优先监听器「一键上线」命令
  （直接在目标上执行，注意窗口期；不要走 Web 分发）。控制台地址、账号密码与 token 由
  「系统设置 → C2 设置」维护，AI 不修改该配置。
  Use when the task needs C2 operations (sessions, command execution, tunnels, payloads, phishing)
  in 执棋 only after a real foothold is confirmed: call the easyshell_* MCP tools bound by default.
metadata:
  tags: [C2, easyshell, MCP, 默认通道, 后渗透]
---

# EasyShell C2（默认通道：easyshell MCP）

> **使用边界（先读）**：EasyShell / WebShell MCP 是**后渗透 C2 管理通道**，不是 ssh / nc / telnet / curl / 浏览器 / 端口扫描器，也不是“测试目标能否连上”的连接器。
> 只有已取得真实控制权（命令执行 / 主机权限 / 应用或数据库权限，或已连接成功的真实 WebShell）且确需后渗透时才调用；开局侦察、Web/API 请求、PWN 远端交互、常规连接先用原生工具（http_send / curl / exec / pwntools 等）。
> 会话类工具必须使用 `easyshell_list_clients` 返回的真实在线 UID / `webshell_connect` 返回的 `session_id`；不编造 UID、不反复上线/建监听；经典单点题拿到 Flag 或判题成功即停止后渗透动作。

执棋 的 C2 能力由本机 easyshell MCP 提供：平台启动时自动把
`easyshell-package/easyshell-mcp/server.py` 登记为外部 MCP（stdio），
运维在「系统设置 → C2 设置」填控制台地址（如 `http://192.168.42.1:58090`）、账号密码，
点「保存并登录」后平台自动换取 JWT 并重启该 MCP。

## 何时用

- 任何 C2 语义的需求：在线植入体、执行命令、文件上下行、SOCKS5/端口转发、插件内存执行、
  截屏、浏览器凭据、载荷生成、钓鱼投递。
- 旧内置 C2（`c2_*`：监听器/会话/任务/Payload/事件/流量伪装）**默认关闭**：
  `config.yaml` 里 `c2.enabled: false`，侧栏 C2 入口隐藏。若这些工具不存在，不要去“修复”，
  直接用 `easyshell_*`。

## 让目标上线：优先「一键上线」命令，不走 Web 分发

已经有执行能力（RCE / 命令注入 / webshell / 已上线的植入体）时要新开一台上线，
**直接开监听器的「一键上线」并把那条命令在目标上执行**，不要绕 Web 分发：

1. `easyshell_list_listeners()` 确认有 open 的监听器，记下 `protocol://connectAddress`；
2. 在 TeamServer 控制台对该监听器开「一键上线」，拿到那一条上线命令（分阶段下载并执行的一行命令）；
3. 把这条命令**直接在目标上执行**（用已有的 `easyshell_exec_cmd` / webshell / RCE 通道），一条命令完成；
4. `easyshell_list_clients(online_only=True)`（必要时 `easyshell_get_client(uid)`）轮询确认上线。

**一键上线有窗口期**：默认是临时开放的分阶段下载路径，过时即失效。两种处理方式：

- 能动 TeamServer 系统设置时：打开「监听器一键上线（永久）」，让这条下载路径长期有效；
- 动不了设置时：**临时开启并让它一直运行到上线为止** —— 开窗后立刻在目标上执行命令，
  窗口内反复用 `easyshell_list_clients` 确认；没上线就**重新开窗再试**，
  不要只发一次就判定失败；确认上线（或确认放弃）后再按需关闭，别把下载路径长期裸奔。

**什么时候才退回 Web 分发 / 其它投递**：只有目标**没有命令执行能力**、必须让受害者自己下载或双击时才用：

- `easyshell_start_webdelivery` + `easyshell_webdelivery_control("temp-unlock", port)`
  —— 要额外占一个端口、还要开匿名下载窗口，属于下策；
- `easyshell_gen_payload` —— 生成到操作员本机，还得再想办法上传落地；
- `easyshell_gophish_build_attachment` —— 钓鱼 ZIP 附件。

判断口径只有一句：**我们能在目标上执行命令 → 一键上线；不能 → 才谈投递。**

## 内网横向（子机连不到 TeamServer）：只有一条正路

上面那条「一键上线」只在**目标能访问监听器 ConnectAddress** 时成立。内网深处的子机
往往只能到已控的跳板机，这时一键命令里的 URL 它根本拉不到（现场表现：命令执行了、
子机永远不上线、`easyshell_list_clients` 什么都没有）。

正确做法是「级联投递」（MCP 与控制台同一个后端接口，连界面都能直接做）：

1. `easyshell_cascade_plan(parent_uid=跳板机, child_host=子机IP)` —— 先只读预检；
   它会说清父机、中继网卡、可用监听器、桥地址预览，以及**不要做**的事；
2. `easyshell_cascade_deliver(parent_uid=跳板机, c2_listener=…, relay_ip=父机在子机网段的IP, os_name=…)` —— 一条调用完成
   「建桥 + 开窗 + 父机反向隧道 + 给出投递命令」（控制台：监听管理 → 行内「级联投递」按钮）；
3. 把返回的那条命令丢到**子机**的命令通道执行（webshell / RCE / cmd exec 都行），
   子机会从跳板机拉取带 `?proxy=<桥地址>` 的载荷，跑起来后经桥回连，自动落 parent/child；
4. `easyshell_list_clients` 复核新会话（ParentUid = 父机），再 `easyshell_cascade_verify` 验隧道。

**三条禁忌**（都是把时间白白烧掉的写法）：

- 不要建 `connect=<桥地址>` 的「承接监听器」再取一键命令 —— 分阶段端点在监听器自己的端口上，
  桥指过去的是别的端口，目标拉到的载荷与配置对不上；
- 不要把跳板机 IP 填进监听器的 `ListenAddress`（那是平台侧绑定地址）；
- 子机到不了 TeamServer 时不要用 Web 投递 / 一键上线当主路，它们只在「能直连」时成立。


## 工具入口（按需探索）

- 先 `easyshell_server_info` / `easyshell_list_clients` 看服务端能力与在线植入体；
- 命令与文件：`easyshell_exec_cmd`、`easyshell_list_dir`、`easyshell_read_file`、
  `easyshell_upload_file`、`easyshell_request_download`；
- 隧道：`easyshell_start_socks5`、`easyshell_start_tcp_tunnel`、`easyshell_start_stcp_tunnel`、
  `easyshell_start_http_tunnel`、`easyshell_start_backward_tunnel`（配合 `easyshell_tunnel_probe`、
  `easyshell_tunnel_curl` 验证）；
- 后渗透：`easyshell_list_processes`、`easyshell_memory_exec`、`easyshell_migrate_process`、
  `easyshell_screen_capture`、`easyshell_dump_browser`、`easyshell_search_sensitive`；
- 载荷/投递（**均已上线时不用**，见上一节）：`easyshell_gen_payload`（级联必须带
  `outbound_proxy=桥地址`）、`easyshell_gen_shellcode`、`easyshell_start_webdelivery`、
  `easyshell_gophish_*`；
- 级联/横向：`easyshell_cascade_plan`、`easyshell_cascade_deliver`、`easyshell_cascade_bridge`、
  `easyshell_cascade_verify`、`easyshell_set_relay_ip`、`easyshell_get_tunnel_route`。

具体参数以工具 schema 为准；工具列表来源是 easyshell MCP 自身，不要在平台侧另造一套。

## 纪律

1. **MCP 绑定由运维维护**：地址/账号/密码/token 在系统设置页配置，AI 不调用配置接口、
   不改 `config.yaml` 的 `easyshell` 段、不把 token 抄进对话或报告。
2. **一次一发**：命令/隧道/后渗透动作一条条来，拿到回显再决定下一步；不要批量并发压目标。
3. **隧道优先于直连**：目标不可直达时先开 SOCKS5（`easyshell_start_socks5`），
   再用 `easyshell_tunnel_curl` 验证连通，再走业务请求。
4. **证据落盘**：关键回显、文件列表、凭据来源写进事实黑板/漏洞记录，不要把大段输出贴回对话。
5. **失败先诊断**：`easyshell_*` 报连接/认证错误时，提示运维去「系统设置 → C2 设置」看
   MCP 状态与 token 有效期，点「保存并登录」刷新；不要反复重试同一命令。
