# -*- coding: utf-8 -*-
from __future__ import unicode_literals
"""
Hermes Burp Extender — 将 Hermes Agent 接入 Burpsuite
======================================================
右键菜单调用 Hermes CLI 进行安全分析、Payload 生成、SQLMap 优化、批量审计

使用前提：
  1. Hermes Agent 已安装并可 CLI 调用 (hermes chat -q "...")
  2. Burp → Extender → Options → Python Environment 设置 Jython jar 路径

安装步骤：
  Burp → Extender → Extensions → Add → Type: Python → 选本文件 → Next

作者: 逍遥子大表哥 / Hermes Agent
"""

from burp import IBurpExtender, IContextMenuFactory, ITab
from javax.swing import (
    JMenuItem, JTextArea, JScrollPane, JPanel, JButton,
    JLabel, JTextField, JSplitPane, JTabbedPane, JList,
    DefaultListModel, BorderFactory
)
from java.awt import BorderLayout
from java.lang import Runtime
from java.io import File, FileWriter
import re
import json
import time
import threading


class BurpExtender(IBurpExtender, IContextMenuFactory, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Hermes Agent")

        # 历史记录存储
        self._history = []  # [(timestamp, action, url, summary)]

        # 注册右键菜单
        callbacks.registerContextMenuFactory(self)

        # 创建 UI 面板
        self._build_ui()

        # 添加自定义 Tab
        callbacks.addSuiteTab(self)

        callbacks.printOutput("[+] Hermes Agent 扩展已加载")
        callbacks.printOutput("[+] 右键请求 → Hermes 分析/生成 Payload/SQLMap/批量审计")
        callbacks.issueAlert("[Hermes] 扩展加载成功，可使用右键菜单")

        # 防止任务重复执行
        self._task_busy = False

    # ==================== ITab 接口 ====================

    def getTabCaption(self):
        return "Hermes"

    def getUiComponent(self):
        return self._main_panel

    # ==================== UI 构建 ====================

    def _build_ui(self):
        """构建 Hermes 历史记录面板"""
        self._main_panel = JPanel(BorderLayout())

        # 顶部信息栏
        top_panel = JPanel(BorderLayout())
        title = JLabel("<html><b>Hermes Agent 分析记录</b>&nbsp;&nbsp;— 右键请求/响应即可调用</html>")
        title.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8))
        top_panel.add(title, BorderLayout.WEST)

        clear_btn = JButton("清空记录", actionPerformed=lambda x: self._clear_history())
        top_panel.add(clear_btn, BorderLayout.EAST)

        self._main_panel.add(top_panel, BorderLayout.NORTH)

        # 历史列表
        self._history_model = DefaultListModel()
        self._history_list = JList(self._history_model)
        scroll = JScrollPane(self._history_list)
        scroll.setBorder(BorderFactory.createTitledBorder("分析历史"))
        self._main_panel.add(scroll, BorderLayout.CENTER)

        # 详情区域
        self._detail_area = JTextArea(8, 80)
        self._detail_area.setEditable(False)
        detail_scroll = JScrollPane(self._detail_area)
        detail_scroll.setBorder(BorderFactory.createTitledBorder("详情 / 结果"))
        self._main_panel.add(detail_scroll, BorderLayout.SOUTH)

        # 选中历史条目时显示详情
        self._history_list.addListSelectionListener(
            lambda e: self._show_history_detail()
        )

    def _clear_history(self):
        self._history_model.clear()
        self._history = []
        self._detail_area.setText("")

    def _add_history(self, action, url, result):
        timestamp = time.strftime("%H:%M:%S")
        short_url = (url[:60] + "..") if len(url) > 60 else url
        display = "[%s] %s | %s" % (timestamp, action, short_url)
        self._history_model.addElement(display)
        self._history.append((timestamp, action, url, result))
        # 自动选中最新一条
        idx = self._history_model.size() - 1
        self._history_list.setSelectedIndex(idx)

    def _show_history_detail(self):
        idx = self._history_list.getSelectedIndex()
        if idx >= 0 and idx < len(self._history):
            ts, action, url, result = self._history[idx]
            detail = "时间: %s\n操作: %s\nURL: %s\n\n%s" % (ts, action, url, result)
            self._detail_area.setText(detail)

    # ==================== IContextMenuFactory ====================

    def createMenuItems(self, invocation):
        """创建右键菜单"""
        self._invocation = invocation
        menu = []

        # --- 单请求菜单 ---
        menu.append(self._make_menu_item("\U0001f50d Hermes 分析此请求",
            lambda x: self._run_async(self._do_analyze)))

        menu.append(self._make_menu_item("\U0001f3af Hermes 生成测试 Payload",
            lambda x: self._run_async(self._do_payload)))

        menu.append(self._make_menu_item("\U0001f9ea Hermes SQLMap 优化分析",
            lambda x: self._run_async(self._do_sqlmap)))

        menu.append(self._make_menu_item("\U0001f4cb Hermes 批量审计（多选）",
            lambda x: self._run_async(self._do_batch)))

        return menu

    def _make_menu_item(self, label, handler):
        item = JMenuItem(label)
        item.addActionListener(handler)
        return item

    # ==================== 异步执行（不卡 Burp UI） ====================

    def _run_async(self, task_fn):
        if self._task_busy:
            self._callbacks.printOutput("[Hermes] 已有任务在运行，请等待完成")
            return
        self._task_busy = True
        t = threading.Thread(target=lambda: self._safe_run(task_fn))
        t.daemon = True
        t.start()

    def _safe_run(self, fn):
        try:
            fn()
        except Exception as e:
            self._callbacks.printError("[Hermes] 执行出错: " + str(e))
            self._callbacks.issueAlert("[Hermes] \u2716 分析出错: " + str(e)[:80])
        finally:
            self._task_busy = False

    # ==================== 请求提取 ====================

    def _get_messages(self):
        """获取当前选中的消息列表"""
        inv = self._invocation
        if not inv:
            return []
        msgs = inv.getSelectedMessages()
        return msgs if msgs else []

    def _get_request_text(self, msg):
        """提取请求原文"""
        req = msg.getRequest()
        if req:
            return self._helpers.bytesToString(req)
        return ""

    def _get_response_text(self, msg):
        """提取响应原文（前 3000 字符）"""
        resp = msg.getResponse()
        if resp:
            text = self._helpers.bytesToString(resp)
            return text[:3000]
        return ""

    def _extract_url(self, msg):
        """从请求中提取 URL"""
        req = msg.getRequest()
        if not req:
            return "未知"
        info = self._helpers.analyzeRequest(msg)
        return str(info.getUrl())

    def _extract_method(self, msg):
        req = msg.getRequest()
        if not req:
            return "GET"
        info = self._helpers.analyzeRequest(msg)
        return str(info.getMethod())

    def _extract_params(self, msg):
        """提取参数列表"""
        req = msg.getRequest()
        if not req:
            return []
        info = self._helpers.analyzeRequest(msg)
        params = info.getParameters()
        return [str(p.getName()) + "=" + str(p.getValue())[:50] for p in params]

    def _extract_headers(self, msg):
        """提取关键 Headers"""
        req = msg.getRequest()
        if not req:
            return ""
        info = self._helpers.analyzeRequest(msg)
        headers = info.getHeaders()
        # 只保留关键头
        important = [h for h in headers if any(
            h.lower().startswith(x) for x in [
                "host", "cookie", "authorization", "content-type",
                "x-", "origin", "referer", "user-agent"
            ])]
        return "\n".join(important)

    def _get_context(self):
        """判断当前选中的是请求还是响应"""
        inv = self._invocation
        if not inv:
            return "request"
        ctx = inv.getInvocationContext()
        if ctx in (inv.CONTEXT_MESSAGE_EDITOR_REQUEST,
                   inv.CONTEXT_MESSAGE_VIEWER_REQUEST):
            return "request"
        return "response"

    # ==================== 终端检测与启动 ====================

    def _detect_terminal(self):
        """按优先级检测可用的终端模拟器"""
        terminals = [
            ("qterminal", ["qterminal", "-e"]),
            ("xfce4-terminal", ["xfce4-terminal", "-e"]),
            ("gnome-terminal", ["gnome-terminal", "--"]),
            ("xterm", ["xterm", "-e"]),
            ("konsole", ["konsole", "-e"]),
            ("lxterminal", ["lxterminal", "-e"]),
        ]
        for name, cmd in terminals:
            try:
                proc = Runtime.getRuntime().exec(["which", name])
                proc.waitFor()
                if proc.exitValue() == 0:
                    self._callbacks.printOutput("[Hermes] 使用终端: " + name)
                    return cmd
            except Exception:
                pass
        # fallback
        self._callbacks.printOutput("[Hermes] 未找到图形终端，回退到 xterm")
        return ["xterm", "-e"]

    def _run_in_terminal(self, prompt_text, action_label, url):
        """
        1. 将 prompt 写入临时文件
        2. 生成 shell helper 脚本并启动终端
        3. 后台等待终端关闭后记录历史
        """
        import os
        tmpdir = "/tmp/hermes_burp"
        # 使用 Java File API 确保跨平台
        f = File(tmpdir)
        if not f.exists():
            f.mkdirs()

        ts = str(int(time.time() * 1000))
        prompt_file = "%s/prompt_%s.txt" % (tmpdir, ts)

        # 写 prompt 文件（直接用 Java FileWriter 避免编码问题）
        fw = FileWriter(prompt_file)
        fw.write(prompt_text)
        fw.close()

        # 写 helper 脚本（简洁 banner，URL 在 Burp 面板查看）
        script_file = "%s/run_%s.sh" % (tmpdir, ts)
        script_content = (
            "#!/bin/bash\n"
            "cd ~\n"
            "clear\n"
            "cat << 'HERMES_BANNER'\n"
            "============================================\n"
            "  Hermes Agent - " + action_label + "\n"
            "============================================\n"
            "\n"
            "HERMES_BANNER\n"
            "hermes chat -q \"$(cat '" + prompt_file + "')\"\n"
            "EXITCODE=$?\n"
            "echo\n"
            "echo '============================================'\n"
            "echo '  分析完成，进入交互模式，可继续向Hermes提问'\n"
            "echo '  例如: 帮我生成这个参数的SQL注入payload'\n"
            "echo '  例如: 这个漏洞怎么利用'\n"
            "echo '============================================'\n"
            "echo\n"
            "hermes --continue\n"
        )

        fw2 = FileWriter(script_file)
        fw2.write(script_content)
        fw2.close()

        # chmod +x
        Runtime.getRuntime().exec(["/bin/chmod", "+x", script_file]).waitFor()

        # 检测终端并启动
        term_cmd = self._detect_terminal()
        cmd = term_cmd + [script_file]
        Runtime.getRuntime().exec(cmd)

        # 记录操作到历史（结果在终端看）
        self._add_history(action_label, url, "(实时输出见弹窗终端)")
        self._callbacks.issueAlert("[Hermes] \u23f3 " + action_label + " ... " + url[:60])

    # ==================== 功能核心 ====================

    def _extract_prompt_vars(self, msg):
        """从消息中提取公共变量"""
        url = self._extract_url(msg)
        method = self._extract_method(msg)
        params = self._extract_params(msg)
        headers = self._extract_headers(msg)
        content = self._get_request_text(msg)
        return url, method, params, headers, content

    # ==================== Prompt 构建 ====================

    def _build_prompt_for_hermes(self, system_role, user_content):
        """拼接完整的 prompt"""
        return "%s\n\n请求内容：\n```\n%s\n```" % (system_role, user_content)

    # ==================== 功能 1: 安全分析（弹终端） ====================

    def _do_analyze(self):
        msgs = self._get_messages()
        if not msgs:
            self._callbacks.printOutput("[!] 请先选中一个请求/响应")
            return

        msg = msgs[0]
        url = self._extract_url(msg)
        method = self._extract_method(msg)
        params = self._extract_params(msg)
        headers = self._extract_headers(msg)

        context = self._get_context()
        if context == "response":
            content = self._get_response_text(msg)
        else:
            content = self._get_request_text(msg)

        prompt = self._build_prompt_for_hermes(
            "你是安全测试专家。分析以下HTTP请求，给出：\n"
            "1. 该端点可能存在哪些安全漏洞（SQL注入、XSS、SSRF、LFI、命令注入、IDOR等）\n"
            "2. 可疑参数及其可能的攻击面\n"
            "3. 建议下一步测试的Payload思路\n"
            "4. 风险等级评估（高/中/低）\n"
            "\n"
            "请求方法: %s\n"
            "参数列表: %s\n"
            "关键Header:\n"
            "%s\n"
            "\n"
            "请用中文回答，每条建议附简要理由。\n" % (method, ", ".join(params) if params else "无", headers),
            content
        )

        self._run_in_terminal(prompt, "安全分析", url)

    # ==================== 功能 2: 生成 Payload（弹终端） ====================

    def _do_payload(self):
        msgs = self._get_messages()
        if not msgs:
            self._callbacks.printOutput("[!] 请先选中一个请求")
            return

        msg = msgs[0]
        url = self._extract_url(msg)
        method = self._extract_method(msg)
        params = self._extract_params(msg)
        content = self._get_request_text(msg)

        prompt = self._build_prompt_for_hermes(
            "你是渗透测试Payload生成专家。基于以下HTTP请求，生成针对性的测试Payload：\n"
            "\n"
            "请输出格式：\n"
            "## SQL注入Payload（参数: xxx）\n"
            "- payload1 | 说明 | 预期检测点\n"
            "- payload2 | 说明 | 预期检测点\n"
            "\n"
            "## XSS Payload（参数: xxx）\n"
            "- ...\n"
            "\n"
            "## SSRF/命令注入/其他（如适用）\n"
            "- ...\n"
            "\n"
            "要求：\n"
            "- Payload 要贴合请求的实际参数名称和上下文\n"
            "- 每个 Payload 附简明说明\n"
            "- 优先给出最可能成功的 3-5 个\n"
            "- 包含对应的 WAF 绕过思路\n"
            "\n"
            "请求方法: %s\n"
            "参数列表: %s\n" % (method, ", ".join(params) if params else "无"),
            content
        )

        self._run_in_terminal(prompt, "生成Payload", url)

    # ==================== 功能 3: SQLMap 优化（弹终端） ====================

    def _do_sqlmap(self):
        msgs = self._get_messages()
        if not msgs:
            self._callbacks.printOutput("[!] 请先选中一个请求")
            return

        msg = msgs[0]
        url = self._extract_url(msg)
        method = self._extract_method(msg)
        params = self._extract_params(msg)
        content = self._get_request_text(msg)

        # 提取 Cookie
        cookie_match = re.search(r'Cookie:\s*(.+?)\r?\n', content, re.I)
        cookie = cookie_match.group(1).strip() if cookie_match else ""

        prompt = self._build_prompt_for_hermes(
            "你是SQL注入专家。分析以下HTTP请求，给出最优的 SQLMap 命令：\n"
            "\n"
            "1. 首推命令（完整sqlmap命令，含所有优化参数）\n"
            "2. 备选命令（不同注入类型）\n"
            "3. 建议使用的 sqlmap 技术（B/E/U/S/T/Q）及理由\n"
            "4. 参数中哪些最可能是注入点\n"
            "5. WAF 检测和绕过建议\n"
            "\n"
            "请求方法: %s\n"
            "参数: %s\n"
            "Cookie: %s\n"
            "\n"
            "输出格式示例：\n"
            "```bash\n"
            "# 首选命令\n"
            "sqlmap -u \"http://...\" --data=\"...\" --cookie=\"...\" --level=3 --risk=2 -p \"param\" --batch --threads=10 --random-agent\n"
            "```\n" % (method, ", ".join(params) if params else "无", cookie),
            content
        )

        self._run_in_terminal(prompt, "SQLMap优化", url)

    # ==================== 功能 4: 批量审计（弹终端） ====================

    def _do_batch(self):
        msgs = self._get_messages()
        if not msgs or len(msgs) < 1:
            self._callbacks.printOutput("[!] 请选中至少一个请求（支持多选）")
            return

        count = len(msgs)

        # 提取所有请求摘要
        all_content = []
        first_url = ""
        for msg in msgs:
            url = self._extract_url(msg)
            params = self._extract_params(msg)
            content = self._get_request_text(msg)
            if not first_url:
                first_url = url
            lines = content.split("\n")[:5]
            brief = "\n".join(lines)
            all_content.append("--- %s (params: %s) ---\n%s" % (
                url, ", ".join(params) if params else "无", brief))

        combined = "\n\n".join(all_content)[:5000]

        prompt = self._build_prompt_for_hermes(
            "你是批量安全审计专家。以下是你收到的 %d 个HTTP请求摘要，请：\n"
            "\n"
            "1. 标记出最可能存在安全漏洞的请求（按风险从高到低排序）\n"
            "2. 对每个高风险请求，指出可疑参数和可能的漏洞类型\n"
            "3. 给出优先测试顺序\n"
            "\n"
            "输出格式：\n"
            "## 高风险 (需优先测试)\n"
            "1. [URL] → 可疑点: xxx → 可能漏洞: xxx\n"
            "\n"
            "## 中风险\n"
            "...\n"
            "\n"
            "## 低风险/信息型\n"
            "...\n"
            "\n"
            "## 测试优先级建议\n"
            "- 优先测试: ...\n"
            "- 推荐测试顺序: ...\n" % count,
            combined
        )

        label = "批量审计 %d条" % count
        self._run_in_terminal(prompt, label, first_url)
