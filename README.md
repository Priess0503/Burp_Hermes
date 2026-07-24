# Hermes Burp Extender

A Burp Suite extension that connects the [Hermes Agent](#requirements) CLI to Burp, so you can send any selected request (or a batch of requests) straight to an AI agent for security analysis — without leaving Burp.

## Features

- **🔍 Analyze this request** — asks Hermes to review the selected request/response and flag likely vulnerabilities (SQLi, XSS, SSRF, LFI, command injection, IDOR, etc.), suspicious parameters, and a risk rating.
- **🎯 Generate test payload** — generates targeted payloads (SQLi, XSS, SSRF, command injection) tailored to the request's actual parameters, plus WAF-bypass ideas.
- **🧪 SQLMap optimization** — produces a ready-to-run `sqlmap` command (plus alternatives) tuned to the selected request.
- **📋 Batch audit** — select multiple requests in Burp and get them ranked by risk with a suggested testing order.
- **✍️ Custom Prompt tab** — write your own prompt from scratch. Optionally attach the request/response you last selected in Burp so Hermes has context.
- **History tab** — every run is logged (timestamp, action, URL) so you can revisit past analyses.

Each action opens a terminal window running `hermes chat -q "..."`, so you can keep chatting with Hermes interactively after the initial analysis.

## Requirements

- [Burp Suite](https://portswigger.net/burp) (Community or Pro) with Jython support enabled
  (Extender → Options → Python Environment → point to a `jython-standalone.jar`)
- [Hermes Agent](https://github.com/) CLI installed and available on your `PATH` as `hermes`
  (must support `hermes chat -q "<prompt>"` and `hermes --continue`)


## Installation

1. In Burp Suite, go to **Extender → Extensions → Add**.
2. Set **Extension type** to `Python`.
3. Select `hermes_extender.py` from this repo.
4. Click **Next**. A new **Hermes** tab will appear in the top-level Burp tab bar.

## Usage

### Prebuilt actions
1. Send/browse traffic through Burp as usual (Proxy, Repeater, etc.).
2. Right-click a request (or select multiple in a list view) and choose one of:
   - `Hermes: Analyze this request`
   - `Hermes: Generate test payload`
   - `Hermes: SQLMap optimization`
   - `Hermes: Batch audit (multi-select)`
3. A terminal window opens and runs Hermes with a prompt built from the request data. When it finishes, you can keep chatting with Hermes in the same terminal.

### Custom prompts
1. Right-click a request and choose `Hermes: Save this request for custom prompt` (optional — only needed if you want to attach a request).
2. Open the **Hermes** tab → **Custom Prompt** sub-tab.
3. Write your own prompt.
4. Leave **"Attach selected request/response from Burp"** checked if you want the saved request's method, parameters, headers, and body appended automatically — or uncheck it to send only your own text.
5. Click **▶ Run with Hermes**.

### History
Open the **Hermes** tab → **History** sub-tab to see a log of every action you've run, with timestamp, action name, and target URL. Click an entry to see its details.

## How it works

Under the hood, each action:
1. Extracts the URL, method, parameters, headers, and body from the selected Burp message(s) via Burp's `IExtensionHelpers`.
2. Builds a text prompt describing the task and embedding the request data.
3. Writes the prompt to a temp file under `/tmp/hermes_burp/` and generates a small shell script that runs `hermes chat -q "$(cat prompt_file)"`.
4. Launches that script in a detected terminal emulator, so output streams live and you can continue the conversation with `hermes --continue`.

All Burp UI interaction runs on a background thread so the Burp interface never freezes while Hermes is thinking.

## Notes / Limitations

- This extension only prepares prompts and launches Hermes; it does not parse or display Hermes's output back inside Burp — everything happens in the spawned terminal.
- Requires a Linux/Unix-like desktop with one of the supported terminal emulators. Not tested on Windows or macOS.
- Only the first selected message is used for single-request actions; batch audit uses up to the first 5000 characters of combined request summaries.

## Disclaimer

This tool is intended for authorized security testing and research only. Only use it against systems you own or have explicit permission to test.

## License

MIT License

Copyright (c) 2026 scythoj

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
