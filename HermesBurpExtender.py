# -*- coding: utf-8 -*-
from __future__ import unicode_literals
"""
Hermes Burp Extender — Connects the Hermes Agent to Burp Suite
======================================================
Right-click menu calls the Hermes CLI for security analysis, payload
generation, SQLMap optimization, and batch auditing.
New: a custom Prompt panel (write your own prompt, optionally attach
the currently selected request).

Requirements:
  1. Hermes Agent is installed and callable via CLI (hermes chat -q "...")
  2. Burp -> Extender -> Options -> Python Environment: set the Jython jar path

Install steps:
  Burp -> Extender -> Extensions -> Add -> Type: Python -> select this file -> Next
"""

from burp import IBurpExtender, IContextMenuFactory, ITab
from javax.swing import (
    JMenuItem, JTextArea, JScrollPane, JPanel, JButton,
    JLabel, JTextField, JSplitPane, JTabbedPane, JList,
    DefaultListModel, BorderFactory, JCheckBox, BoxLayout,
    SwingUtilities
)
from java.awt import BorderLayout, Dimension, FlowLayout
from java.lang import Runtime
from java.io import File, FileWriter
import re
import json
import time
import threading


class BurpExtender(IBurpExtender, IContextMenuFactory, ITab):

    EXT_NAME = "Hermes"

    # ==================== IBurpExtender interface ====================

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._invocation = None
        self._task_busy = False
        self._history = []  # list of (ts, action, url, result)

        callbacks.setExtensionName(self.EXT_NAME)

        # Build the UI synchronously so it exists before addSuiteTab() runs
        self._build_ui()

        callbacks.registerContextMenuFactory(self)
        callbacks.addSuiteTab(self)

        callbacks.printOutput("[Hermes] Extension loaded.")

    # ==================== ITab interface ====================

    def getTabCaption(self):
        return "Hermes"

    def getUiComponent(self):
        return self._main_panel

    # ==================== UI construction ====================

    def _build_ui(self):
        self._main_panel = JPanel(BorderLayout())

        tabs = JTabbedPane()

        # ---------- Tab 1: History ----------
        history_panel = JPanel(BorderLayout())

        self._history_model = DefaultListModel()
        self._history_list = JList(self._history_model)
        self._history_list.addListSelectionListener(
            lambda e: self._show_history_detail())
        history_scroll = JScrollPane(self._history_list)
        history_scroll.setPreferredSize(Dimension(300, 400))

        self._detail_area = JTextArea()
        self._detail_area.setEditable(False)
        self._detail_area.setLineWrap(True)
        self._detail_area.setWrapStyleWord(True)
        detail_scroll = JScrollPane(self._detail_area)

        split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, history_scroll, detail_scroll)
        split.setDividerLocation(300)

        top_bar = JPanel(FlowLayout(FlowLayout.LEFT))
        clear_btn = JButton("Clear History")
        clear_btn.addActionListener(lambda e: self._clear_history())
        top_bar.add(clear_btn)

        history_panel.add(top_bar, BorderLayout.NORTH)
        history_panel.add(split, BorderLayout.CENTER)

        tabs.addTab("History", history_panel)

        # ---------- Tab 2: Custom Prompt ----------
        custom_panel = JPanel(BorderLayout())

        info_label = JLabel(
            "<html>Write your own prompt below. If the checkbox is checked, "
            "the content of the last request/response you right-clicked "
            "(or selected) in Burp will be automatically appended.</html>")
        info_label.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8))

        self._custom_prompt_area = JTextArea()
        self._custom_prompt_area.setLineWrap(True)
        self._custom_prompt_area.setWrapStyleWord(True)
        self._custom_prompt_area.setRows(12)
        custom_scroll = JScrollPane(self._custom_prompt_area)
        custom_scroll.setBorder(BorderFactory.createTitledBorder("Prompt text"))

        options_bar = JPanel(FlowLayout(FlowLayout.LEFT))
        self._attach_request_checkbox = JCheckBox(
            "Attach selected request/response from Burp", True)
        options_bar.add(self._attach_request_checkbox)

        self._custom_status_label = JLabel(" ")
        options_bar.add(self._custom_status_label)

        run_bar = JPanel(FlowLayout(FlowLayout.RIGHT))
        run_btn = JButton("\u25b6 Run with Hermes")
        run_btn.addActionListener(lambda e: self._run_async(self._do_custom_prompt))
        clear_prompt_btn = JButton("Clear Text")
        clear_prompt_btn.addActionListener(
            lambda e: self._custom_prompt_area.setText(""))
        run_bar.add(clear_prompt_btn)
        run_bar.add(run_btn)

        bottom_wrap = JPanel(BorderLayout())
        bottom_wrap.add(options_bar, BorderLayout.NORTH)
        bottom_wrap.add(run_bar, BorderLayout.SOUTH)

        custom_panel.add(info_label, BorderLayout.NORTH)
        custom_panel.add(custom_scroll, BorderLayout.CENTER)
        custom_panel.add(bottom_wrap, BorderLayout.SOUTH)

        tabs.addTab("Custom Prompt", custom_panel)

        self._main_panel.add(tabs, BorderLayout.CENTER)

    def _clear_history(self):
        self._history_model.clear()
        self._history = []
        self._detail_area.setText("")

    def _add_history(self, action, url, result):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        self._history.append((ts, action, url, result))
        self._history_model.addElement("[%s] %s — %s" % (ts, action, url[:50]))
        idx = self._history_model.getSize() - 1
        self._history_list.setSelectedIndex(idx)

    def _show_history_detail(self):
        idx = self._history_list.getSelectedIndex()
        if idx >= 0 and idx < len(self._history):
            ts, action, url, result = self._history[idx]
            detail = "Time: %s\nAction: %s\nURL: %s\n\n%s" % (ts, action, url, result)
            self._detail_area.setText(detail)

    def _set_custom_status(self, text):
        SwingUtilities.invokeLater(lambda: self._custom_status_label.setText(text))

    # ==================== IContextMenuFactory ====================

    def createMenuItems(self, invocation):
        """Build the context (right-click) menu."""
        self._invocation = invocation
        menu = []

        # --- single-request menu items ---
        menu.append(self._make_menu_item("\U0001f50d Hermes: Analyze this request",
            lambda x: self._run_async(self._do_analyze)))

        menu.append(self._make_menu_item("\U0001f3af Hermes: Generate test payload",
            lambda x: self._run_async(self._do_payload)))

        menu.append(self._make_menu_item("\U0001f9ea Hermes: SQLMap optimization",
            lambda x: self._run_async(self._do_sqlmap)))

        menu.append(self._make_menu_item("\U0001f4cb Hermes: Batch audit (multi-select)",
            lambda x: self._run_async(self._do_batch)))

        # --- New item: run with custom prompt ---
        menu.append(self._make_menu_item(
            "\u270d\ufe0f Hermes: Save this request for custom prompt",
            lambda x: self._mark_for_custom_prompt()))

        return menu

    def _make_menu_item(self, label, handler):
        item = JMenuItem(label)
        item.addActionListener(handler)
        return item

    def _mark_for_custom_prompt(self):
        """
        Marks the selected request for use in the "Custom Prompt" tab
        so the user can write their own text and use it there.
        """
        msgs = self._get_messages()
        if not msgs:
            self._callbacks.printOutput("[!] No request selected")
            return
        url = self._extract_url(msgs[0])
        self._set_custom_status("Request saved: %s" % url[:60])
        self._callbacks.issueAlert(
            "[Hermes] Request ready for custom prompt. Go to the 'Custom Prompt' tab.")

    # ==================== Async execution (does not block Burp UI) ====================

    def _run_async(self, task_fn):
        if self._task_busy:
            self._callbacks.printOutput("[Hermes] A task is already running, please wait")
            return
        self._task_busy = True
        t = threading.Thread(target=lambda: self._safe_run(task_fn))
        t.daemon = True
        t.start()

    def _safe_run(self, fn):
        try:
            fn()
        except Exception as e:
            self._callbacks.printError("[Hermes] Execution error: " + str(e))
            self._callbacks.issueAlert("[Hermes] \u2716 Error: " + str(e)[:80])
        finally:
            self._task_busy = False

    # ==================== Request extraction ====================

    def _get_messages(self):
        """Get the currently selected message list."""
        inv = self._invocation
        if not inv:
            return []
        msgs = inv.getSelectedMessages()
        return msgs if msgs else []

    def _get_request_text(self, msg):
        req = msg.getRequest()
        if req:
            return self._helpers.bytesToString(req)
        return ""

    def _get_response_text(self, msg):
        resp = msg.getResponse()
        if resp:
            text = self._helpers.bytesToString(resp)
            return text[:3000]
        return ""

    def _extract_url(self, msg):
        req = msg.getRequest()
        if not req:
            return "unknown"
        info = self._helpers.analyzeRequest(msg)
        return str(info.getUrl())

    def _extract_method(self, msg):
        req = msg.getRequest()
        if not req:
            return "GET"
        info = self._helpers.analyzeRequest(msg)
        return str(info.getMethod())

    def _extract_params(self, msg):
        req = msg.getRequest()
        if not req:
            return []
        info = self._helpers.analyzeRequest(msg)
        params = info.getParameters()
        return [str(p.getName()) + "=" + str(p.getValue())[:50] for p in params]

    def _extract_headers(self, msg):
        req = msg.getRequest()
        if not req:
            return ""
        info = self._helpers.analyzeRequest(msg)
        headers = info.getHeaders()
        important = [h for h in headers if any(
            h.lower().startswith(x) for x in [
                "host", "cookie", "authorization", "content-type",
                "x-", "origin", "referer", "user-agent"
            ])]
        return "\n".join(important)

    def _get_context(self):
        inv = self._invocation
        if not inv:
            return "request"
        ctx = inv.getInvocationContext()
        if ctx in (inv.CONTEXT_MESSAGE_EDITOR_REQUEST,
                   inv.CONTEXT_MESSAGE_VIEWER_REQUEST):
            return "request"
        return "response"

    # ==================== Terminal detection & launch ====================

    def _detect_terminal(self):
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
                    self._callbacks.printOutput("[Hermes] Using terminal: " + name)
                    return cmd
            except Exception:
                pass
        self._callbacks.printOutput("[Hermes] No graphical terminal found, falling back to xterm")
        return ["xterm", "-e"]

    def _run_in_terminal(self, prompt_text, action_label, url):
        tmpdir = "/tmp/hermes_burp"
        f = File(tmpdir)
        if not f.exists():
            f.mkdirs()

        ts = str(int(time.time() * 1000))
        prompt_file = "%s/prompt_%s.txt" % (tmpdir, ts)

        fw = FileWriter(prompt_file)
        fw.write(prompt_text)
        fw.close()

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
            "echo '  Done. Entering interactive mode, you can keep asking Hermes'\n"
            "echo '  e.g.: generate a SQL injection payload for this parameter'\n"
            "echo '  e.g.: how would I exploit this vulnerability'\n"
            "echo '============================================'\n"
            "echo\n"
            "hermes --continue\n"
        )

        fw2 = FileWriter(script_file)
        fw2.write(script_content)
        fw2.close()

        Runtime.getRuntime().exec(["/bin/chmod", "+x", script_file]).waitFor()

        term_cmd = self._detect_terminal()
        cmd = term_cmd + [script_file]
        Runtime.getRuntime().exec(cmd)

        self._add_history(action_label, url, "(see the popped-up terminal for live output)")
        self._callbacks.issueAlert("[Hermes] \u23f3 " + action_label + " ... " + url[:60])

    # ==================== Prompt construction ====================

    def _build_prompt_for_hermes(self, system_role, user_content):
        return "%s\n\nRequest content:\n```\n%s\n```" % (system_role, user_content)

    # ==================== Feature 1: Security Analysis ====================

    def _do_analyze(self):
        msgs = self._get_messages()
        if not msgs:
            self._callbacks.printOutput("[!] Please select a request/response first")
            return

        msg = msgs[0]
        url = self._extract_url(msg)
        method = self._extract_method(msg)
        params = self._extract_params(msg)
        headers = self._extract_headers(msg)

        context = self._get_context()
        content = self._get_response_text(msg) if context == "response" else self._get_request_text(msg)

        prompt = self._build_prompt_for_hermes(
            "You are a security testing expert. Analyze the following HTTP request and provide:\n"
            "1. What security vulnerabilities this endpoint might have (SQL injection, XSS, SSRF, LFI, command injection, IDOR, etc.)\n"
            "2. Suspicious parameters and their potential attack surface\n"
            "3. Suggested payload ideas for the next round of testing\n"
            "4. Risk level assessment (High/Medium/Low)\n"
            "\n"
            "Request method: %s\n"
            "Parameter list: %s\n"
            "Key headers:\n"
            "%s\n"
            "\n"
            "Answer in English, with a brief justification for each recommendation.\n" % (method, ", ".join(params) if params else "none", headers),
            content
        )

        self._run_in_terminal(prompt, "Security Analysis", url)

    # ==================== Feature 2: Generate Payload ====================

    def _do_payload(self):
        msgs = self._get_messages()
        if not msgs:
            self._callbacks.printOutput("[!] Please select a request first")
            return

        msg = msgs[0]
        url = self._extract_url(msg)
        method = self._extract_method(msg)
        params = self._extract_params(msg)
        content = self._get_request_text(msg)

        prompt = self._build_prompt_for_hermes(
            "You are a penetration testing payload generation expert. Based on the following HTTP request, generate targeted test payloads:\n"
            "\n"
            "Output format:\n"
            "## SQL Injection Payloads (parameter: xxx)\n"
            "- payload1 | explanation | expected detection point\n"
            "- payload2 | explanation | expected detection point\n"
            "\n"
            "## XSS Payloads (parameter: xxx)\n"
            "- ...\n"
            "\n"
            "## SSRF / Command Injection / Other (if applicable)\n"
            "- ...\n"
            "\n"
            "Requirements:\n"
            "- Payloads must match the request's actual parameter names and context\n"
            "- Each payload should have a brief explanation\n"
            "- Prioritize the 3-5 most likely to succeed\n"
            "- Include corresponding WAF bypass ideas\n"
            "\n"
            "Request method: %s\n"
            "Parameter list: %s\n" % (method, ", ".join(params) if params else "none"),
            content
        )

        self._run_in_terminal(prompt, "Generate Payload", url)

    # ==================== Feature 3: SQLMap Optimization ====================

    def _do_sqlmap(self):
        msgs = self._get_messages()
        if not msgs:
            self._callbacks.printOutput("[!] Please select a request first")
            return

        msg = msgs[0]
        url = self._extract_url(msg)
        method = self._extract_method(msg)
        params = self._extract_params(msg)
        content = self._get_request_text(msg)

        cookie_match = re.search(r'Cookie:\s*(.+?)\r?\n', content, re.I)
        cookie = cookie_match.group(1).strip() if cookie_match else ""

        prompt = self._build_prompt_for_hermes(
            "You are a SQL injection expert. Analyze the following HTTP request and provide the optimal SQLMap command:\n"
            "\n"
            "1. Primary recommended command (complete sqlmap command with all optimization flags)\n"
            "2. Alternative commands (different injection types)\n"
            "3. Recommended sqlmap technique(s) (B/E/U/S/T/Q) and the reasoning\n"
            "4. Which parameters are most likely injection points\n"
            "5. WAF detection and bypass suggestions\n"
            "\n"
            "Request method: %s\n"
            "Parameters: %s\n"
            "Cookie: %s\n"
            "\n"
            "Example output format:\n"
            "```bash\n"
            "# Primary command\n"
            "sqlmap -u \"http://...\" --data=\"...\" --cookie=\"...\" --level=3 --risk=2 -p \"param\" --batch --threads=10 --random-agent\n"
            "```\n" % (method, ", ".join(params) if params else "none", cookie),
            content
        )

        self._run_in_terminal(prompt, "SQLMap Optimization", url)

    # ==================== Feature 4: Batch Audit ====================

    def _do_batch(self):
        msgs = self._get_messages()
        if not msgs or len(msgs) < 1:
            self._callbacks.printOutput("[!] Please select at least one request (multi-select supported)")
            return

        count = len(msgs)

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
                url, ", ".join(params) if params else "none", brief))

        combined = "\n\n".join(all_content)[:5000]

        prompt = self._build_prompt_for_hermes(
            "You are a batch security audit expert. Below are summaries of %d HTTP requests you received. Please:\n"
            "\n"
            "1. Flag the requests most likely to contain security vulnerabilities (sorted from highest to lowest risk)\n"
            "2. For each high-risk request, point out the suspicious parameters and likely vulnerability type\n"
            "3. Suggest a priority testing order\n"
            "\n"
            "Output format:\n"
            "## High Risk (test first)\n"
            "1. [URL] -> Suspicious point: xxx -> Likely vulnerability: xxx\n"
            "\n"
            "## Medium Risk\n"
            "...\n"
            "\n"
            "## Low Risk / Informational\n"
            "...\n"
            "\n"
            "## Suggested Testing Priority\n"
            "- Test first: ...\n"
            "- Recommended order: ...\n" % count,
            combined
        )

        label = "Batch Audit (%d requests)" % count
        self._run_in_terminal(prompt, label, first_url)

    # ==================== Feature 5: Custom Prompt (new) ====================

    def _do_custom_prompt(self):
        """
        Runs the prompt the user wrote in the "Custom Prompt" tab.
        If the attach checkbox is enabled and a request was previously
        selected/right-clicked in Burp, that request's content is
        appended to the prompt as well.
        """
        user_text = self._custom_prompt_area.getText()
        if not user_text or not user_text.strip():
            self._callbacks.printOutput("[!] Prompt text is empty")
            self._set_custom_status("Please write the prompt text first.")
            return

        attach = self._attach_request_checkbox.isSelected()
        url = "custom-prompt"

        if attach:
            msgs = self._get_messages()
            if msgs:
                msg = msgs[0]
                url = self._extract_url(msg)
                method = self._extract_method(msg)
                params = self._extract_params(msg)
                headers = self._extract_headers(msg)
                context = self._get_context()
                content = self._get_response_text(msg) if context == "response" else self._get_request_text(msg)

                prompt = (
                    "%s\n\n"
                    "--- Selected request info from Burp ---\n"
                    "Method: %s\n"
                    "Parameters: %s\n"
                    "Key headers:\n%s\n\n"
                    "Raw content:\n```\n%s\n```\n" % (
                        user_text.strip(), method,
                        ", ".join(params) if params else "none",
                        headers, content)
                )
            else:
                # User wanted attachment but nothing is selected -> proceed with just their text
                self._set_custom_status(
                    "No request was selected in Burp; sent with your text only.")
                prompt = user_text.strip()
        else:
            prompt = user_text.strip()

        self._set_custom_status("Sending to Hermes ...")
        self._run_in_terminal(prompt, "Custom Prompt", url)