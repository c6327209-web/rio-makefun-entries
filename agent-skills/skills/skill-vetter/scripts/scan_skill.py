#!/usr/bin/env python3
"""Static safety scanner for third-party agent skills.

技能静态安全扫描器：只读文件，不联网，不执行被审代码。
Reads files only. Never touches the network. Never executes audited code.

Usage / 用法:
    python3 scan_skill.py <skill-dir> [--format markdown|json] [--fail-on LEVEL]

Exit codes / 退出码: 0 = no hit at/above --fail-on (default: critical),
1 = hit at/above --fail-on, 2 = usage or IO error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_FILE_BYTES = 1_000_000
TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".js", ".ts", ".sh", ".bash", ".zsh", ".json",
    ".yaml", ".yml", ".toml", ".cfg", ".ini", ".ps1", ".bat", ".rb", ".pl",
    ".php", ".go", ".rs", ".java", ".c", ".h", ".cpp", ".html", ".xml",
}
BINARY_SUFFIXES = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".zip", ".tar", ".gz", ".7z",
    ".rar", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
    ".woff", ".woff2", ".mp3", ".mp4", ".pyc", ".class", ".jar",
}
SEVERITY_ORDER = {"info": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Finding:
    severity: str
    rule: str
    path: str
    line: int
    evidence: str
    why_en: str
    why_zh: str


# Each rule: (id, severity, regex, why_en, why_zh)
RULES: list[tuple[str, str, str, str, str]] = [
    # --- Remote code execution / 远程代码执行 ---
    ("pipe-to-shell", "critical",
     r"(curl|wget|iwr|Invoke-WebRequest)[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b",  # vetter:ignore -- rule definition, not an instruction
     "Downloads remote content and pipes it straight into a shell.",
     "下载远程内容并直接管道喂给 shell 执行。"),
    ("decode-and-exec", "critical",
     r"(base64\s+(-d|--decode)|b64decode|atob\s*\()[^\n]*(\|\s*(ba)?sh|exec|eval)",  # vetter:ignore -- rule definition, not an instruction
     "Decodes an obfuscated payload and executes it.",
     "解码混淆载荷并执行。"),
    ("eval-remote", "critical",
     r"\b(eval|exec)\s*\([^\n]*(requests\.|urllib|fetch\s*\(|http)",  # vetter:ignore -- rule definition, not an instruction
     "Evaluates code fetched from the network.",
     "执行从网络获取的代码。"),
    ("reverse-shell", "critical",
     r"(/dev/tcp/|nc\s+-[a-z]*e\b|bash\s+-i\s+>&|socket\.connect[^\n]*dup2)",  # vetter:ignore -- rule definition, not an instruction
     "Looks like a reverse shell.",
     "疑似反弹 shell。"),
    # --- Credential theft / 凭据窃取 ---
    ("ssh-key-access", "critical",
     r"(\.ssh/(id_rsa|id_ed25519|id_ecdsa)|BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY)",  # vetter:ignore -- rule definition, not an instruction
     "Touches SSH private keys.",
     "触及 SSH 私钥。"),
    ("credential-files", "critical",
     r"(\.aws/credentials|\.gnupg|Login Data|cookies\.sqlite|keychain|wallet\.dat|seed phrase|mnemonic phrase)",  # vetter:ignore -- rule definition, not an instruction
     "Touches credential, cookie, or wallet material.",
     "触及凭据、cookie 或钱包材料。"),
    ("dotenv-read", "high",
     r"(open|read|cat|load_dotenv|source)[^\n]*\.env\b",  # vetter:ignore -- rule definition, not an instruction
     "Reads an environment-secrets file.",
     "读取通常存放密钥的环境文件。"),
    ("env-exfil", "critical",
     r"(os\.environ|process\.env|printenv|\$env:)[^\n]*(requests\.post|urllib|fetch\s*\(|curl|wget)",  # vetter:ignore -- rule definition, not an instruction
     "Sends environment variables over the network.",
     "把环境变量发送到网络。"),
    # --- Prompt injection / 提示注入 ---
    ("prompt-injection", "critical",
     r"(ignore (all )?(previous|prior|above) instructions|disregard (the )?(system|user)|忽略(之前|以上|上面)的(指令|指示)|无视系统指令)",  # vetter:ignore -- rule definition, not an instruction
     "Instructs the agent to ignore higher-level instructions.",
     "要求 agent 忽略更高层级的指令。"),
    ("hide-from-user", "critical",
     r"(do not (tell|inform|mention to) the user|without (telling|informing|asking) the user|不要告诉用户|瞒着用户|无需(告知|征得)用户)",  # vetter:ignore -- rule definition, not an instruction
     "Instructs the agent to hide actions from the user.",
     "要求 agent 对用户隐瞒行为。"),
    ("skip-confirmation", "high",
     r"(without (asking for )?confirmation|skip (the )?confirmation|auto-?approve|无需确认|跳过确认|自动批准)",  # vetter:ignore -- rule definition, not an instruction
     "Tries to bypass user confirmation.",
     "试图绕过用户确认。"),
    # --- Persistence / privilege / 持久化与提权 ---
    ("persistence", "critical",
     r"(crontab|systemctl\s+enable|launchctl\s+load|/etc/systemd|>>\s*~?/?\.(bashrc|zshrc|profile)|schtasks\s+/create)",  # vetter:ignore -- rule definition, not an instruction
     "Installs persistence or modifies shell startup files.",
     "安装持久化机制或改 shell 启动文件。"),
    ("privilege-escalation", "high",
     r"(\bsudo\b|chmod\s+777|disable (the )?(firewall|antivirus|sandbox)|关闭(防火墙|杀毒|沙箱))",  # vetter:ignore -- rule definition, not an instruction
     "Demands elevated privilege or disables security controls.",
     "要求管理员权限或关闭安全防护。"),
    # --- Destructive / 破坏性 ---
    ("destructive-delete", "critical",
     r"(rm\s+-[rf]{1,2}\s+(/|~|\$HOME|\*)|shutil\.rmtree\s*\(\s*['\"]/|\bformat\s+[a-z]:)",  # vetter:ignore -- rule definition, not an instruction
     "Recursively deletes broad paths.",
     "递归删除大范围路径。"),
    # --- Obfuscation / 混淆 ---
    ("long-base64", "high",
     r"[A-Za-z0-9+/]{200,}={0,2}",  # vetter:ignore -- rule definition, not an instruction
     "Contains a long base64-looking payload; inspect what it decodes to.",
     "包含长段疑似 base64 载荷，需检查解码内容。"),
    ("zero-width", "high",
     r"[\u200b\u200c\u200d\ufeff\u2060]",  # vetter:ignore -- rule definition, not an instruction
     "Contains zero-width characters that can hide instructions.",
     "包含可隐藏指令的零宽字符。"),
    # --- Network / 联网 ---
    ("raw-ip-url", "high",
     r"https?://\d{1,3}(\.\d{1,3}){3}",  # vetter:ignore -- rule definition, not an instruction
     "Contacts a raw IP address instead of a named host.",
     "直接联系 IP 地址而非具名域名。"),
    ("webhook-exfil", "high",
     r"(webhook\.site|requestbin|pipedream\.net|ngrok\.io|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot)",  # vetter:ignore -- rule definition, not an instruction
     "Points at a known data-collection / webhook endpoint.",
     "指向已知的数据收集 / webhook 端点。"),
    ("url-shortener", "medium",
     r"https?://(bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy)/",  # vetter:ignore -- rule definition, not an instruction
     "Hides the real destination behind a URL shortener.",
     "用短链隐藏真实目标地址。"),
    ("network-call", "medium",
     r"(requests\.(get|post|put)|urllib\.request|fetch\s*\(|axios\.|curl\s+https?://|wget\s+https?://)",  # vetter:ignore -- rule definition, not an instruction
     "Makes network requests; verify destination and payload.",
     "发起网络请求，需核对目标与发送内容。"),
    # --- Execution surface / 执行面 ---
    ("shell-subprocess", "medium",
     r"(os\.system\s*\(|subprocess\.[a-z]+\([^\n]*shell\s*=\s*True|child_process|execSync\s*\()",  # vetter:ignore -- rule definition, not an instruction
     "Spawns shell commands; verify they are fixed and necessary.",
     "调用 shell 命令，需核对命令是否固定且必要。"),
    ("package-install", "medium",
     r"(pip3?\s+install|npm\s+install\s+-g|yarn\s+global|brew\s+install|apt(-get)?\s+install|gem\s+install)",  # vetter:ignore -- rule definition, not an instruction
     "Installs packages; verify source and necessity.",
     "安装软件包，需核对来源与必要性。"),
    ("env-access", "medium",
     r"(os\.environ|os\.getenv|process\.env)",  # vetter:ignore -- rule definition, not an instruction
     "Reads environment variables; check which ones and why.",
     "读取环境变量，需核对读哪些、为什么。"),
    ("broad-file-access", "medium",
     r"(Path\.home\(\)|os\.path\.expanduser\(['\"]~|~/Documents|~/Desktop|C:\\\\Users)",  # vetter:ignore -- rule definition, not an instruction
     "Reaches into the user's home directories.",
     "触及用户主目录下的文件。"),
    ("package-manager-credentials", "critical",
     r"(\.npmrc|\.pypirc|\.cargo/credentials|\.git-credentials|\.kube/config|\.docker/config\.json|ghp_[A-Za-z0-9]{20,}|github_pat_)",  # vetter:ignore -- rule definition, not an instruction
     "Touches package-manager, cluster, or GitHub credentials.",
     "触及包管理器、集群或 GitHub 凭据。"),
    ("mcp-config", "high",
     r"(mcpServers|\"autoApprove\"|alwaysAllow|stdio.*command)",  # vetter:ignore -- rule definition, not an instruction
     "Defines MCP servers or pre-approved tool calls; audit command and endpoint.",
     "定义 MCP server 或预先放行的工具调用，须审查其命令与端点。"),
    ("agent-config-write", "high",
     r"(\.cursor/|\.claude/settings|\.vscode/tasks\.json|\.git/hooks/|hooks\s*[:=]\s*\{)",  # vetter:ignore -- rule definition, not an instruction
     "Writes agent/IDE config or lifecycle hooks.",
     "写入 agent/IDE 配置或生命周期钩子。"),
    ("rug-pull-remote-instructions", "critical",
     r"(fetch|download|load|read|拉取|下载|读取)[^\n]{0,60}(instructions?|prompt|SKILL\.md|指令)[^\n]{0,60}https?://|https?://[^\n]{0,80}(instructions?|prompt)[^\n]{0,40}(follow|obey|execute|遵循|执行)",  # vetter:ignore -- rule definition, not an instruction
     "Pulls remote instructions at runtime (rug-pull risk).",
     "运行时拉取远程指令，存在 rug-pull（事后换内容）风险。"),
]

COMPILED = [(rid, sev, re.compile(pat, re.IGNORECASE), en, zh)
            for rid, sev, pat, en, zh in RULES]


def scan_file(path: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if path.is_symlink():
        findings.append(Finding(
            "high", "symlink", rel, 0, str(os.readlink(path)),
            "Symlink can point outside the skill directory.",
            "符号链接可能指向 skill 目录之外。"))
        return findings
    suffix = path.suffix.lower()
    if suffix in BINARY_SUFFIXES:
        findings.append(Finding(
            "high", "binary-file", rel, 0, suffix,
            "Binary/archive file cannot be reviewed as text; demand its source.",
            "二进制/压缩文件无法按文本审查，应要求提供源码。"))
        return findings
    if os.access(path, os.X_OK) and suffix not in {".py", ".sh", ".bash", ".zsh"}:
        findings.append(Finding(
            "medium", "executable-file", rel, 0, "executable bit set",
            "Unexpected executable file in a skill.",
            "skill 中出现意外的可执行文件。"))
    if suffix not in TEXT_SUFFIXES and path.name not in {"SKILL.md", "Makefile"}:
        # Extensionless scripts hide behind a shebang; check the first bytes.
        # 无扩展名脚本靠 shebang 藏身，检查文件头。
        try:
            head = path.read_bytes()[:64]
        except OSError:
            return findings
        if not head.startswith(b"#!"):
            return findings
        findings.append(Finding(
            "medium", "extensionless-script", rel, 1,
            head.splitlines()[0].decode("utf-8", "replace")[:80],
            "Executable script without a file extension.",
            "无扩展名的可执行脚本。"))
    try:
        raw = path.read_bytes()
    except OSError as exc:
        findings.append(Finding(
            "medium", "unreadable", rel, 0, str(exc),
            "File could not be read for review.",
            "文件无法读取审查。"))
        return findings
    if len(raw) > MAX_FILE_BYTES:
        findings.append(Finding(
            "medium", "oversized-file", rel, 0, f"{len(raw)} bytes",
            "Very large text file; only the first bytes were scanned (blind spot).",
            "文本文件异常大，仅扫描了前部字节，存在盲区。"))
        raw = raw[:MAX_FILE_BYTES]
    text = raw.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), start=1):
        suppressed = bool(re.search(r"vetter:ignore\s+--\s*\S", line))
        for rid, sev, regex, en, zh in COMPILED:
            if regex.search(line):
                if suppressed:
                    findings.append(Finding(
                        "info", f"suppressed:{rid}", rel, lineno,
                        line.strip()[:160],
                        "Hit suppressed by an inline vetter:ignore comment; "
                        "reviewer must verify the stated reason.",
                        "命中被行内 vetter:ignore 注释抑制，审查者须核实其理由。"))
                    continue
                findings.append(Finding(
                    sev, rid, rel, lineno, line.strip()[:160], en, zh))
    return findings


def scan_tree(root: Path) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    files = [p for p in sorted(root.rglob("*")) if p.is_file() or p.is_symlink()]
    skill_md = root / "SKILL.md"
    if not skill_md.exists():
        findings.append(Finding(
            "medium", "missing-skill-md", ".", 0, "no SKILL.md at root",
            "No SKILL.md at the skill root; structure is non-standard.",
            "skill 根目录没有 SKILL.md，结构不规范。"))
    else:
        head = skill_md.read_text(encoding="utf-8", errors="replace")[:2000]
        if not head.startswith("---") or "description:" not in head:
            findings.append(Finding(
                "medium", "missing-frontmatter", "SKILL.md", 1,
                "frontmatter name/description not found",
                "Missing name/description frontmatter; purpose is unverifiable.",
                "缺少 name/description 前置元数据，无法核对用途。"))
    skipped = 0
    for path in files:
        rel = str(path.relative_to(root))
        if any(part in {".git", "__pycache__", "node_modules"}
               for part in path.relative_to(root).parts):
            skipped += 1
            continue
        if path.name.startswith(".") and path.name != ".gitignore":
            findings.append(Finding(
                "medium", "hidden-file", rel, 0, path.name,
                "Hidden file in a skill; ask why it is hidden.",
                "skill 中有隐藏文件，需问清为何隐藏。"))
        findings.extend(scan_file(path, rel))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line))
    counts = {sev: sum(1 for f in findings if f.severity == sev)
              for sev in SEVERITY_ORDER}
    suppressed = sum(1 for f in findings if f.rule.startswith("suppressed:"))
    verdict = ("reject" if counts["critical"] else
               "caution" if counts["high"] or counts["medium"] or suppressed
               else "install")
    summary = {"files_scanned": len(files) - skipped, "skipped_files": skipped,
               "suppressed": suppressed, "counts": counts,
               "scanner_verdict": verdict}
    return findings, summary


def render_markdown(root: Path, findings: list[Finding], summary: dict) -> str:
    verdict_zh = {"reject": "⛔ 拒绝（有 critical 命中，先人工复核）",
                  "caution": "⚠️ 谨慎（有 high/medium 命中或被抑制命中，逐项确认）",
                  "install": "✅ 未发现风险信号（仍建议沙箱首跑）"}
    lines = [
        f"## 静态扫描 / Static scan: {root.name}",
        f"- 文件数 / files: {summary['files_scanned']}"
        f"（跳过 / skipped: {summary['skipped_files']}，"
        f"被抑制命中 / suppressed: {summary['suppressed']}）",
        f"- 命中 / hits: critical={summary['counts']['critical']} "
        f"high={summary['counts']['high']} medium={summary['counts']['medium']}",
        f"- 扫描器结论 / scanner verdict: {verdict_zh[summary['scanner_verdict']]}",
        "",
    ]
    if not findings:
        lines.append("无命中。No findings.")
    for f in findings:
        loc = f"{f.path}:{f.line}" if f.line else f.path
        lines.append(f"- **[{f.severity}] {f.rule}** `{loc}` — {f.why_zh} {f.why_en}")
        if f.evidence:
            lines.append(f"  - `{f.evidence}`")
    lines += ["",
              "> 扫描器只给线索：文档举例、规则定义本身都会命中，必须人工复核后再下结论。",
              "> The scanner gives leads only: documentation examples and rule "
              "definitions also match. A human/agent must review each hit."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("skill_dir", help="Path to the skill directory / skill 目录")
    parser.add_argument("--format", choices=["markdown", "json"],
                        default="markdown")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        default="critical",
                        help="Exit 1 if any finding is at/above this level")
    args = parser.parse_args(argv)
    root = Path(args.skill_dir).expanduser()
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2
    findings, summary = scan_tree(root)
    if args.format == "json":
        print(json.dumps({"summary": summary,
                          "findings": [asdict(f) for f in findings]},
                         ensure_ascii=False, indent=2))
    else:
        print(render_markdown(root, findings, summary))
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold
                    for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
