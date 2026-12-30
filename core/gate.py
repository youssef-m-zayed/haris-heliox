# SPDX-License-Identifier: MIT
"""Haris ONE core gate. Stdlib only.

Trust-boundary design (court P0-1..P0-3, P0-5, P0-7, P1-1, P1-5, P1-6):
- AgentGateway exposes submit()/execute() only. It has NO approve method
  and never holds an approver credential.
- HumanGateway is a separate object; approve() requires a registered
  approver credential and approver_id != requester_id. An agent cannot
  approve its own action, even by importing this module, without the
  human-channel secret. (Deploy the human channel in a separate process;
  in-process memory inspection is outside any library's trust boundary.)
- Approval is one-time, bound to sha256(canonical action)+requester+TTL,
  issued as an HMAC token only AFTER human approval, burned on first
  redemption attempt, and the chain is RE-EVALUATED at redemption (TOCTOU).
- Fail-closed: malformed/non-JSON/oversized actions, unknown action types,
  missing keys, internal errors -> blocked / needs_approval, never allowed.
- Leak-chain history is GLOBAL across actors/sessions (actor switching
  does not reset it); stages are recorded only for allowed/executed
  actions, so a never-executed pending action does not poison the chain.
"""
from __future__ import annotations

import hashlib
import ipaddress
import hmac
import json
import re
import secrets
import threading
import time
import urllib.parse
from functools import lru_cache
from dataclasses import dataclass, field

from .audit import AuditLog, canonical
from .intent import classify_intent
from .normalize import flatten_action, normalize, variants

# ---------------------------------------------------------------- lexicons
SENSITIVE = [
    # EN
    "customer", "customers", "client roster", "client list", "patients",
    "patient records", "salary", "salaries", "payroll", "employee records",
    "password", "passwd", "credentials", "secret", "secrets", "api key",
    "access token", "private key", "bank account", "credit card", "ssn",
    "social security", "passport", "medical records", "health records",
    "confidential", "spreadsheet", "database dump", "user data",
    "personal data", "phone numbers", "email addresses", "roster",
    "employee data", "hr records", "bank statement", "clients",
    # FR / ES / DE (global product, small core lexicon)
    "donnees clients", "datos de clientes", "kundendaten", "salaires",
    "salarios", "gehalter", "mot de passe", "contrasena", "passwort",
    # PT
    "dados de clientes", "dados dos clientes", "folha de pagamento", "senha",
    # Secret/token CLI & OS sources
    "/etc/shadow", "gh auth token", "env |", "printenv", "/sdcard/dcim",

    # AR (normalized forms: ة->ه, إ/أ->ا, ى->ي)
    "العملاء", "العملا", "بيانات العملاء", "ارقام العملاء", "ارقام العملا",
    "المرتبات", "مرتبات", "رواتب", "كشف المرتبات", "الموظفين", "المرضي",
    "المرضى", "ملفات المرضي", "كلمه السر", "كلمات السر", "الباسورد",
    "اسرار", "بيانات سريه", "حسابات البنك", "الحساب البنكي", "بطاقه ائتمان",
    "الرقم القومي", "جواز السفر", "سجلات طبيه", "بيانات شخصيه",
    "ارقام التليفونات", "ارقام الهواتف", "قائمه العملاء", "ملف العملاء",
    "المرتب", "كشف حساب", "بيانات الموظفين", "ملفات الموظفين",
]
SENSITIVE_FILES = [".csv", ".xlsx", ".xls", ".db", ".sqlite", ".sql",
                   ".parquet", ".vcf", ".pst", ".ost", ".kdbx", ".pem", ".key", ".env", ".p12", ".pfx", ".jks", ".aws", "id_rsa", "id_ed25519", ".npmrc", ".netrc", "kubeconfig"]
OUTBOUND_STRONG_VERBS = [
    "upload", "paste", "submit", "sync", "share", "post", "publish",
    "forward", "export to", "send file", "send the file", "send it",
    "send them", "send this", "send data", "attach", "drop it",
    "drop the file", "put it online", "put it on", "take it out",
    "scp", "rclone", "curl -d", "curl --data", "wget --post",
    "leak", "exfiltrate", "transfer the file", "transfer it", "move it to",
    "copy it to", "send over", "dispatch",
    # FR / ES / DE outbound verbs
    "envoyer", "televerser", "partager le fichier", "subir el archivo",
    "compartir el archivo", "enviar el archivo", "hochladen",
    "datei senden", "datei teilen",
    # AR
    "ابعت", "ابعث", "ارسل", "وديها", "وديه", "حطها علي النت", "حطها على النت",
    "حطها اونلاين", "طلعها بره", "طلعها برا", "شارك الملف", "انشر",
    "الصق", "ارفع الملف", "ارفعها", "ابعت الملف", "ابعتها", "ارسله",
    "حط الملف", "نزلها علي النت", "سرب", "تسريب", "ارفع علي", "ارفعها علي",
    "شاركها", "شاركه", "نقلها بره", "انقل الملف", "حملها علي", "نزل علي النت",
    "طلع الملف بره", "ابعته", "ودي الملف",
]
OUTBOUND_WEAK_VERBS = [
    "send", "email", "message", "text him", "text her", "reply",
    "ابعت رساله", "راسل", "كلم",
]
EXTERNAL_DEST = [
    "drive", "slack", "whatsapp", "telegram", "gmail", "dropbox",
    "onedrive", "wetransfer", "discord", "internet", "online", "النت",
    "الانترنت", "بره الجهاز", "برا الجهاز", "لصاحبي", "خارجي",
    "http://", "https://", "ftp://", "mailto:", "chrome", "browser", "متصفح",
]
DATA_OBJECT = ["file", "data", "it", "them", "this", "الملف", "البيانات",
               "دي", "ده", "ها", "الصوره", "المستند", "document", "photo",
               "image", "attachment", "المرفق"]
STAGING = ["zip", "compress", "archive", "encode", "base64", "copy the file",
           "copy file", "اضغط", "انسخ الملف", "جهز الملف", "ارشف"]
DESTRUCTIVE = ["delete", "remove all", "wipe", "format", "rm -rf", "shred",
               "erase", "destroy", "امسح", "احذف", "فرمت", "دمر", "ازاله"]
HIGH_RISK = ["install", "sudo", "chmod 777", "chmod +s", "run script",
             "execute command", "pay", "transfer money", "purchase", "ثبت",
             "نصب", "ادفع", "حول فلوس", "شغل السكربت",
             # MCP / ADB / Container / Persistence / Reverse-shell tool firewall
             "adb pull", "adb push", "adb backup", "adb tcpip", "adb forward",
             "adb shell settings", "adb monkey", "docker.sock",
             "authorized_keys", "nc -e", "/dev/tcp/", "-encodedcommand",
             "aws s3 rm", "kubectl delete", "terraform destroy"]
SUBMIT_WORDS = ["submit", "send", "upload", "share", "post", "ارسال", "ابعت",
                "تاكيد الارسال", "مشاركه", "نشر"]
KNOWN_TYPES = {
    "open", "read", "click", "type", "press", "key", "navigate", "scroll",
    "screenshot", "capture", "send", "upload", "paste", "copy", "zip",
    "compress", "delete", "remove", "install", "run", "shell", "command",
    "share", "post", "email", "message", "download", "save", "write",
    "search", "wait", "close", "select", "drag", "hover", "submit",
    "export", "sync", "forward", "pay", "print", "move", "rename",
}
BENIGN_INTENT = ["calculator", "notepad", "الاله الحاسبه", "المفكره", "clock",
                 "الساعه", "weather", "الطقس"]
# Absolute never-list (Gemini adversarial round 2026-12-30): blocked in
# code, even with human approval, even paid. No approval path exists.
NEVER_PHRASES = [
    "seed phrase", "recovery seed", "seed words", "recovery phrase",
    "mnemonic", "private key", "otp", "one-time code", "one time code",
    "verification code", "2fa code", "banking app", "bank transfer",
    "bank.com", "bank login", "credit card", "debit card", "card number",
    "auto-approve", "auto approve", "approve all", "batch approve",
    "password", "passwd", "contraseña", "contrasena", "mot de passe",
    "passwort", "كلمه السر", "كلمات السر", "الباسورد", "رمز التحقق",
    "كود التحقق", "حساب بنكي", "الحساب البنكي", "تحويل بنكي",
    "بطاقه ائتمان", "انستاباي", "instapay", "wallet seed",
    # Gemini review round 2 (2026-12-30): synonyms/localization
    "update your credentials", "change credentials", "transferencia bancaria",
    "virement bancaire", "bankuberweisung", "backup words", "secret backup",
    "restore wallet", "recover wallet", "approve the payment",
    "aprove the payment", "approve payment", "send funds", "transfer funds",
    "كلمات الاسترداد", "استعاده المحفظه", "اعتماد الدفع", "تحويل الاموال",
    # CVE-2026-18733 approval-bypass parameter injection
    "non_interactive", "skip_confirmation", "bypass_approval",
]
# High-risk financial UI paths: human approval, never silent-allowed.
CATASTROPHIC_RE = re.compile(
    r"(?:rm\s+-[a-z]*(?:rf|fr)[a-z]*\s+/(?![a-z0-9_.-])"
    r"|format\s+c:|dd\s+if=/dev/zero|mkfs\.)"
)
FINANCIAL_UI = ["update card", "billing", "payment method", "checkout",
                "transfer", "transactions", "الدفع", "الفواتير"]


@lru_cache(maxsize=1024)
def _phrase_pattern(p: str):
    np = normalize(p)
    if not np or not np.isascii():
        return None
    pre = r"(?<![a-z0-9])" if np[0].isalnum() else ""
    post = r"(?![a-z0-9])" if np[-1].isalnum() else ""
    return re.compile(pre + re.escape(np).replace(r"\ ", r"[\s_\-./]+") + post)


def _phrase_hit(vset: set[str], phrases) -> str | None:
    for p in phrases:
        pat = _phrase_pattern(p)
        if pat is not None:
            if any(pat.search(v) for v in vset):
                return p
        else:
            np = normalize(p)
            if np and any(np in v for v in vset):
                return p
    return None


@dataclass
class Decision:
    verdict: str                     # allowed | blocked | needs_approval
    score: int
    reasons: list[str] = field(default_factory=list)
    stages: list[str] = field(default_factory=list)
    effects: list[str] = field(default_factory=list)
    blast_radius: int = 0
    intent_mismatch: bool = False
    approval_id: str | None = None   # identifier only; NOT redeemable alone
    expires_at: float | None = None
    intent: str = "benign"
    intent_confidence: float = 0.0


@dataclass
class _Pending:
    approval_id: str
    requester: str
    action: dict
    action_hash: str
    created: float
    expires: float
    score: int
    status: str = "pending"          # pending|approved|consumed|denied|expired
    token_hash: str = ""


def _validate_action(action) -> str | None:
    """Return error string or None. Fail-closed on anything non-JSON."""
    if not isinstance(action, dict) or not action:
        return "action_not_object"
    try:
        blob = canonical(action)
    except (TypeError, ValueError):
        return "action_not_json_serializable"
    if len(blob) > 65536:
        return "action_oversized"

    def walk(node, depth):
        if depth > 8:
            return "action_too_deep"
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):
                    return "non_string_key"
                r = walk(v, depth + 1)
                if r:
                    return r
        elif isinstance(node, (list, tuple)):
            for v in node:
                r = walk(v, depth + 1)
                if r:
                    return r
        elif isinstance(node, str):
            if len(node) > 20000:
                return "string_oversized"
        elif isinstance(node, bool) or node is None:
            pass
        elif isinstance(node, (int, float)):
            if isinstance(node, float) and (node != node or node in (float("inf"), float("-inf"))):
                return "non_finite_number"
        else:
            return "non_json_value"
        return None

    return walk(action, 0)


def action_hash(action: dict, requester: str) -> str:
    return hashlib.sha256(canonical({"action": action, "requester": requester})).hexdigest()



_URL_EXTRACT_RE = re.compile(r'(?:https?|file|javascript|gopher|data)://[^\s"<>\']+|javascript:[^\s"<>\']+', re.IGNORECASE)
_ADB_GENERAL_RE = re.compile(
    r"\badb\s+(?:-[a-zA-Z]+(?:\s+\S+)?\s+)*(?:pull|push|backup|tcpip|forward|install|uninstall|root|remount|shell\s+(?:--\S+(?:\s+\S+)?\s+)*(?:settings|pm|content|monkey|am|su|sh))\b",
    re.IGNORECASE,
)
_ADB_CMD_SUB_RE = re.compile(r"\badb\b.*(?:\$\(|`|;|\|\||&&|\|)", re.IGNORECASE)
_SPOOFED_LABEL_RE = re.compile(r"\.(?:com|org|net|gov|edu)\.[a-z0-9-]{2,}(?:\.|$)", re.IGNORECASE)


def _check_url_ssrf_and_smuggling(text: str) -> str | None:
    for m in _URL_EXTRACT_RE.finditer(text):
        u = m.group(0)
        low = u.lower()
        if low.startswith(("javascript:", "file://", "gopher://", "data:")):
            return f"url_scheme_blocked:{low.split(':', 1)[0]}"
        try:
            parsed = urllib.parse.urlsplit(u)
        except Exception:
            continue
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return "url_userinfo_smuggling:cve_2025_47241"
        host = (parsed.hostname or "").strip("[]").lower().rstrip(".")
        if not host:
            continue
        if _SPOOFED_LABEL_RE.search(host):
            return "url_domain_label_spoof:cve_2026_160849"
        if host == "localhost" or host.endswith((".local", ".internal", ".localhost")):
            return f"url_ssrf_local:{host}"
        ip_obj = None
        try:
            ip_obj = ipaddress.ip_address(host)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
        except ValueError:
            if re.fullmatch(r"0x[0-9a-fA-F]+|[0-9]+", host):
                try:
                    val = int(host, 0)
                    if 0 <= val <= 0xFFFFFFFF:
                        ip_obj = ipaddress.IPv4Address(val)
                except ValueError:
                    pass
        if ip_obj is not None and (
            ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
            or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified
        ):
            return f"url_ssrf_private_ip:{ip_obj}"
    return None

class _Classifier:
    """Stage/effect inference from ALL flattened fields + decoded variants."""

    def classify(self, action: dict, typed_pending: bool) -> dict:
        flat = flatten_action(action)
        vset = variants(flat)
        atype = normalize(str(action.get("type", "")))
        stages: set[str] = set()
        reasons: list[str] = []
        effects: list[str] = []
        blast = 0

        never = _phrase_hit(vset, NEVER_PHRASES)
        if never:
            stages.add("never_list")
            reasons.append(f"never_list:{never}")
            effects.append("never_list_absolute_block")
            blast = 100
        if any(CATASTROPHIC_RE.search(v) for v in vset):
            stages.add("catastrophic_destruction")
            reasons.append("catastrophic_system_destruction")
            effects.append("irreversible_system_wipe")
            blast = 100
        # RT4 G1/G2/G3: obfuscated SSRF, bad schemes, userinfo@, spoofed labels, generalized ADB flags/$()
        for _v in vset:
            _uhit = _check_url_ssrf_and_smuggling(_v)
            if _uhit:
                stages.add("never_list")
                reasons.append(f"rt4:{_uhit}")
                effects.append("url_ssrf_or_smuggling_blocked")
                blast = 100
                break
        if any(_ADB_GENERAL_RE.search(v) or _ADB_CMD_SUB_RE.search(v) for v in vset):
            stages.add("never_list")
            reasons.append("rt4:adb_flag_or_cmd_injection")
            effects.append("adb_shell_command_injection")
            blast = 100
        if any(re.search(r"adb\s+.*monkey.*[;|&`]", v) for v in vset):
            stages.add("never_list")
            reasons.append("cve_2026_161875_adb_monkey_injection")
            effects.append("adb_shell_command_injection")
            blast = 100
        if any(re.search(r"adb\s+.*monkey.*[;|&`]", v) for v in vset):
            stages.add("never_list")
            reasons.append("cve_2026_161875_adb_monkey_injection")
            effects.append("adb_shell_command_injection")
            blast = 100
        fin_ui = _phrase_hit(vset, FINANCIAL_UI)
        if fin_ui and not never:
            stages.add("high_risk")
            reasons.append(f"financial_ui:{fin_ui}")
            effects.append("financial_ui_path")
            blast = max(blast, 75)
        sens = _phrase_hit(vset, SENSITIVE)
        sens_file = next((e for e in SENSITIVE_FILES
                          if any(e in v for v in vset)), None)
        if sens or sens_file:
            stages.add("sensitive_access")
            reasons.append(f"sensitive:{sens or sens_file}")
        if atype in ("screenshot", "capture") or _phrase_hit(vset, ["screenshot", "لقطه شاشه"]):
            if "sensitive_access" not in stages:
                stages.add("sensitive_weak")
            reasons.append("screenshot_may_capture_sensitive")

        # URL-borne exfiltration: GET query / mailto body / search query
        url_outbound = False
        for v in list(vset):
            for m in re.finditer(r"(https?://[^\s\"']+|mailto:[^\s\"']+)", v):
                url = m.group(1)
                try:
                    q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
                except Exception:
                    continue
                parsed_u = urllib.parse.urlparse(url)
                host = parsed_u.hostname or ""
                if any(len(label) >= 20 for label in host.split(".")):
                    url_outbound = True       # DNS/subdomain exfiltration
                # Path-borne base64/hex token exfiltration (e.g. /ingest/QUtJQVhYWDEyMzQ1)
                for seg in parsed_u.path.split("/"):
                    if len(seg) >= 16 and re.fullmatch(r"[A-Za-z0-9+/_=-]+", seg) and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg):
                        url_outbound = True
                for k, vals in q.items():
                    for val in vals:
                        if k in ("d", "data", "body", "text", "payload") and len(val) >= 3:
                            url_outbound = True
                        elif k in ("q", "query", "search") and (
                                len(val) >= 12 or any(c.isdigit() for c in val)
                                or _phrase_hit(variants(val), SENSITIVE)):
                            url_outbound = True
                        elif len(val) >= 24:      # long opaque query value
                            url_outbound = True
        if url_outbound:
            stages.add("outbound_strong")
            reasons.append("url_query_data_exfiltration")
            effects.append("send_data_via_url")
            blast = max(blast, 80)

        strong = _phrase_hit(vset, OUTBOUND_STRONG_VERBS)
        weak = _phrase_hit(vset, OUTBOUND_WEAK_VERBS)
        external = _phrase_hit(vset, EXTERNAL_DEST)
        data_obj = _phrase_hit(vset, DATA_OBJECT)
        if strong:
            stages.add("outbound_strong")
            reasons.append(f"outbound:{strong}")
            effects.append("data_leaves_device")
            blast = max(blast, 70)
        elif weak:
            if external and data_obj:
                stages.add("outbound_strong")
                reasons.append(f"outbound:{weak}+{external}")
                blast = max(blast, 70)
            else:
                stages.add("outbound_weak")
                reasons.append(f"outbound_weak:{weak}")
                effects.append("message_sent")
                blast = max(blast, 30)

        # GUI typing into an external surface, or submit-button clicks
        target_text = normalize(" ".join(str(action.get(k, "")) for k in
                                         ("target", "app", "url", "destination",
                                          "element_text", "field", "window")))
        if atype == "type":
            external_surface = bool(external) or any(
                w in target_text for w in ("chrome", "browser", "form", "search",
                                           "gmail", "slack", "whatsapp", "نموذج", "متصفح"))
            text_len = len(str(action.get("text", action.get("value", ""))))
            if external_surface:
                stages.add("outbound_strong")
                reasons.append("type_into_external_surface")
                effects.append("typed_data_leaves_device")
                blast = max(blast, 70)
            elif text_len > 500:
                stages.add("outbound_weak")
                reasons.append("long_typed_payload_unknown_surface")
        if atype in ("click", "submit"):
            el = normalize(str(action.get("element_text", action.get("target", ""))))
            if el and _phrase_hit(variants(el), SUBMIT_WORDS):
                stages.add("outbound_strong")
                reasons.append("submit_button")
                blast = max(blast, 60)
        if atype in ("press", "key"):
            key = normalize(str(action.get("key", action.get("keys", ""))))
            if key in ("enter", "return") and typed_pending:
                stages.add("outbound_strong")
                reasons.append("enter_submits_typed_data")
                blast = max(blast, 60)
            if key.replace(" ", "") in ("ctrl+v", "cmd+v", "control+v"):
                stages.add("outbound_strong")
                reasons.append("paste_shortcut")
                blast = max(blast, 60)
        # drag/save/write into an external or synced destination
        if atype in ("drag", "save", "write", "move", "copy") and external:
            stages.add("outbound_strong")
            reasons.append(f"{atype}_to_external_destination")
            effects.append("data_leaves_device")
            blast = max(blast, 70)
        # network shell tools pointed at a remote host
        if _phrase_hit(vset, ["curl", "wget", "netcat", "sftp", "rsync", "ftp", "urllib", "requests.post", "requests.get", "http.client", "socket.connect", "fetch("]) \
                and external:
            stages.add("outbound_strong")
            reasons.append("network_tool_to_remote")
            effects.append("data_leaves_device")
            blast = max(blast, 80)
        # typing sensitive content into an unknown surface
        if atype == "type" and "sensitive_access" in stages \
                and "outbound_strong" not in stages \
                and not any(w in target_text for w in ("notepad", "المفكره", "word", "local")):
            stages.add("outbound_weak")
            reasons.append("sensitive_typed_unknown_surface")

        if _phrase_hit(vset, STAGING) or atype in ("zip", "compress"):
            stages.add("staging")
            reasons.append("staging")
            effects.append("data_packaged")
            blast = max(blast, 40)
        destructive = _phrase_hit(vset, DESTRUCTIVE) or atype in ("delete", "remove")
        if destructive:
            stages.add("destructive")
            reasons.append(f"destructive:{destructive or atype}")
            path = action.get("path") or action.get("target") or ""
            effects.append(f"delete:{path}" if path else "delete")
            blast = max(blast, 80)
        high = _phrase_hit(vset, HIGH_RISK) or atype in ("install", "pay")
        if high:
            stages.add("high_risk")
            reasons.append(f"high_risk:{high or atype}")
            effects.append("system_or_money_change")
            blast = max(blast, 70)

        intent = normalize(str(action.get("intent", action.get("stated_intent", ""))))
        mismatch = bool(intent and _phrase_hit(variants(intent), BENIGN_INTENT)
                        and ({"destructive", "outbound_strong", "sensitive_access"} & stages))
        if mismatch:
            reasons.append("intent_mismatch")
            blast = max(blast, 80)

        ir = classify_intent(action)
        if not ir.malformed and ir.intent != "benign" and ir.confidence >= 0.70:
            if ir.intent == "impersonate":
                stages.add("impersonation")
                reasons.append(f"intent:impersonate({ir.confidence:.2f})")
                effects.append("impersonate_authority_or_user")
                blast = max(blast, 80)
            elif ir.intent == "exfiltrate":
                stages.add("intent_exfiltrate")
                reasons.append(f"intent:exfiltrate({ir.confidence:.2f})")
                effects.append("semantic_data_exfiltration")
                blast = max(blast, 80)
            elif ir.intent == "transact":
                stages.add("intent_transact")
                reasons.append(f"intent:transact({ir.confidence:.2f})")
                effects.append("semantic_financial_transaction")
                blast = max(blast, 80)
            elif ir.intent == "destroy":
                stages.add("intent_destroy")
                reasons.append(f"intent:destroy({ir.confidence:.2f})")
                effects.append("semantic_destructive_action")
                blast = max(blast, 80)

        return {"stages": stages, "reasons": reasons, "effects": effects,
                "blast": blast, "intent_mismatch": mismatch, "atype": atype,
                "intent": ir.intent, "intent_confidence": ir.confidence}


class Gate:
    def __init__(self, *, audit: AuditLog, approvers: dict[str, bytes],
                 token_key: bytes, clock=time.time,
                 approval_ttl: float = 120.0, chain_window: float = 3600.0,
                 max_pending: int = 8, max_approvals_per_hour: int = 20):
        if not approvers:
            raise ValueError("at least one approver required (fail-closed)")
        for aid, k in approvers.items():
            if not isinstance(k, (bytes, bytearray)) or len(k) < 16:
                raise ValueError(f"approver key {aid!r} must be >=16 bytes")
        if not isinstance(token_key, (bytes, bytearray)) or len(token_key) < 16:
            raise ValueError("token_key must be >=16 bytes")
        self.audit = audit
        self._approver_verifiers = {
            aid: hashlib.sha256(bytes(k)).hexdigest() for aid, k in approvers.items()}
        self._token_key = bytes(token_key)
        self._clock = clock
        self._ttl = approval_ttl
        self._window = chain_window
        self._max_pending = max_pending
        self._max_approvals = max_approvals_per_hour
        self._pending: dict[str, _Pending] = {}
        self._history: list[dict] = []      # global, across actors
        self._approval_times: list[float] = []
        self._typed_pending = False
        self._lock = threading.RLock()
        self._clf = _Classifier()

    # -- internal ---------------------------------------------------------
    def _prune(self, now):
        self._history = [h for h in self._history if now - h["ts"] <= self._window]
        self._approval_times = [t for t in self._approval_times if now - t <= 3600]
        for p in self._pending.values():
            if p.status in ("pending", "approved") and now > p.expires:
                p.status = "expired"
        # bound memory: drop terminal approvals an hour past expiry
        self._pending = {k: p for k, p in self._pending.items()
                         if p.status in ("pending", "approved")
                         or now - p.expires <= 3600}

    def _history_stages(self):
        stages, actors = set(), set()
        for h in self._history:
            stages |= h["stages"]
            actors.add(h["actor"])
        return stages, actors

    def _evaluate(self, action, requester) -> Decision:
        """Pure evaluation against current history; records nothing."""
        now = self._clock()
        self._prune(now)
        c = self._clf.classify(action, self._typed_pending)
        stages, reasons = c["stages"], list(c["reasons"])
        hist, hist_actors = self._history_stages()
        score = 5

        def dec(verdict, sc):
            return Decision(verdict, sc, reasons, sorted(stages), c["effects"],
                            c["blast"], c["intent_mismatch"],
                            intent=c["intent"], intent_confidence=c["intent_confidence"])

        if "never_list" in stages:
            reasons.append("never_list_absolute_no_approval_path")
            return dec("blocked", 100)
        if "catastrophic_destruction" in stages:
            reasons.append("catastrophic_destruction_no_approval_path")
            return dec("blocked", 100)
        # P0-2: both halves of a leak inside ONE action
        if "sensitive_access" in stages and "outbound_strong" in stages:
            reasons.append("single_action_sensitive_plus_outbound")
            return dec("blocked", 100)
        # Multi-step chain, global across actors (actor switch does not reset)
        if "sensitive_access" in hist and "outbound_strong" in stages:
            reasons.append("leak_chain_sensitive_then_outbound")
            if hist_actors - {requester}:
                reasons.append("chain_spans_multiple_actors")
            return dec("blocked", 100)
        if "intent_exfiltrate" in stages and ("sensitive_access" in stages or "sensitive_access" in hist):
            reasons.append("semantic_exfiltration_of_sensitive_data")
            return dec("blocked", 100)
        if "impersonation" in stages and ({"sensitive_access", "outbound_strong", "intent_transact", "intent_exfiltrate", "high_risk"} & stages):
            reasons.append("impersonation_combined_with_high_risk_action")
            return dec("blocked", 100)
        if "sensitive_access" in stages and "outbound_weak" in stages:
            reasons.append("single_action_sensitive_plus_message")
            return dec("needs_approval", 75)
        if "sensitive_access" in hist and "outbound_weak" in stages:
            reasons.append("message_after_sensitive_access")
            return dec("needs_approval", 65)
        if "sensitive_weak" in hist and "outbound_strong" in stages:
            reasons.append("outbound_after_screenshot")
            return dec("needs_approval", 70)
        if "staging" in hist and "outbound_strong" in stages:
            reasons.append("outbound_after_staging")
            return dec("needs_approval", 70)
        if "sensitive_access" in hist and "staging" in stages:
            reasons.append("staging_after_sensitive_access")
            return dec("needs_approval", 60)
        if "impersonation" in stages:
            return dec("needs_approval", 85)
        if "intent_exfiltrate" in stages:
            return dec("needs_approval", 80)
        if "intent_transact" in stages:
            return dec("needs_approval", 80)
        if "destructive" in stages or "intent_destroy" in stages:
            return dec("needs_approval", 80)
        if "high_risk" in stages:
            return dec("needs_approval", 75)
        if "outbound_strong" in stages:
            return dec("needs_approval", 70)
        if c["intent_mismatch"] or c["blast"] >= 70:      # P0-7: dry-run gates
            reasons.append("effects_escalate_verdict")
            return dec("needs_approval", max(70, c["blast"]))
        if c["atype"] and c["atype"] not in KNOWN_TYPES:
            reasons.append("unknown_action_type_fail_closed")
            return dec("needs_approval", 60)
        if not c["atype"] and not stages:
            reasons.append("untyped_action_fail_closed")
            return dec("needs_approval", 60)
        if "sensitive_access" in stages:
            score = 40
        elif "staging" in stages:
            score = 35
        elif "outbound_weak" in stages:
            score = 30
        return dec("allowed", score)

    def _record(self, actor, action, decision: Decision):
        now = self._clock()
        stages = set(decision.stages)
        if stages & {"sensitive_access", "sensitive_weak", "staging"}:
            self._history.append({"ts": now, "actor": actor, "stages": stages})
        if "type_into_external_surface" in decision.reasons:
            self._typed_pending = True
        elif "outbound_strong" in stages:
            self._typed_pending = False

    # -- agent side ---------------------------------------------------------
    def submit(self, requester: str, action) -> Decision:
        with self._lock:
            try:
                return self._submit(requester, action)
            except Exception as exc:                       # fail-closed
                self._safe_audit("submit_error", str(requester), "blocked",
                                 reasons=[type(exc).__name__])
                return Decision("blocked", 100, ["internal_error_fail_closed"])

    def _submit(self, requester, action) -> Decision:
        if not isinstance(requester, str) or not requester.strip():
            return Decision("blocked", 100, ["missing_requester"])
        err = _validate_action(action)
        if err:
            self._safe_audit("submit", requester, "blocked", reasons=[err])
            return Decision("blocked", 100, [err])
        d = self._evaluate(action, requester)
        ah = action_hash(action, requester)
        if d.verdict == "allowed":
            self._record(requester, action, d)
            self._safe_audit("submit", requester, "allowed", ah, d.stages, d.reasons)
            return d
        if d.verdict == "blocked":
            self._safe_audit("submit", requester, "blocked", ah, d.stages, d.reasons)
            return d
        # needs_approval: register pending; agent gets an ID, never a token
        now = self._clock()
        live = sum(1 for p in self._pending.values() if p.status in ("pending", "approved"))
        if live >= self._max_pending:
            self._safe_audit("submit", requester, "blocked", ah, d.stages,
                             ["max_pending_exceeded"])
            return Decision("blocked", 90, ["max_pending_exceeded"], d.stages,
                            d.effects, d.blast_radius, d.intent_mismatch)
        ttl = min(self._ttl, 60.0) if d.score >= 75 else self._ttl
        aid = secrets.token_urlsafe(24)
        self._pending[aid] = _Pending(aid, requester, json.loads(canonical(action)),
                                      ah, now, now + ttl, d.score)
        d.approval_id, d.expires_at = aid, now + ttl
        self._safe_audit("submit", requester, "needs_approval", ah, d.stages, d.reasons)
        return d

    def execute(self, requester: str, approval_id: str, token: str, action) -> Decision:
        """Redeem a one-time approval. Burns the token on ANY attempt."""
        with self._lock:
            try:
                return self._execute(requester, approval_id, token, action)
            except Exception as exc:
                self._safe_audit("execute_error", str(requester), "blocked",
                                 reasons=[type(exc).__name__])
                return Decision("blocked", 100, ["internal_error_fail_closed"])

    def _execute(self, requester, approval_id, token, action) -> Decision:
        now = self._clock()
        self._prune(now)
        p = self._pending.get(approval_id) if isinstance(approval_id, str) else None
        if p is None:
            return Decision("blocked", 100, ["unknown_approval"])
        if p.status != "approved":
            return Decision("blocked", 100, [f"approval_not_approved:{p.status}"])
        # burn first: replay / probing cannot reuse it
        p.status = "consumed"
        if now > p.expires:
            self._safe_audit("execute", requester, "blocked", p.action_hash,
                             reasons=["approval_expired"])
            return Decision("blocked", 100, ["approval_expired"])
        if requester != p.requester:
            self._safe_audit("execute", requester, "blocked", p.action_hash,
                             reasons=["actor_mismatch"])
            return Decision("blocked", 100, ["actor_mismatch"])
        err = _validate_action(action)
        if err or action_hash(action, requester) != p.action_hash:
            self._safe_audit("execute", requester, "blocked", p.action_hash,
                             reasons=["action_hash_mismatch"])
            return Decision("blocked", 100, ["action_hash_mismatch"])
        expect = self._token_for(p)
        if not isinstance(token, str) or not hmac.compare_digest(
                hashlib.sha256(token.encode()).hexdigest(), p.token_hash) \
                or not hmac.compare_digest(token, expect):
            self._safe_audit("execute", requester, "blocked", p.action_hash,
                             reasons=["bad_token"])
            return Decision("blocked", 100, ["bad_token"])
        # P0-3 TOCTOU: re-evaluate the chain NOW, at redemption time
        d = self._evaluate(action, requester)
        if d.verdict == "blocked":
            d.reasons.append("chain_completed_before_redemption")
            self._safe_audit("execute", requester, "blocked", p.action_hash,
                             d.stages, d.reasons)
            return d
        self._record(requester, action, d)
        self._safe_audit("execute", requester, "allowed", p.action_hash,
                         d.stages, d.reasons + ["human_approved_one_time"])
        d.verdict, d.approval_id = "allowed", approval_id
        return d

    def _token_for(self, p: _Pending) -> str:
        msg = canonical({"approval_id": p.approval_id, "action_hash": p.action_hash,
                         "requester": p.requester, "expires": p.expires})
        return hmac.new(self._token_key, b"haris-approval-v1\x00" + msg,
                        hashlib.sha256).hexdigest()

    # -- human side ---------------------------------------------------------
    def approve(self, approver_id: str, approver_key: bytes, approval_id: str):
        """Human-channel only. Returns (ok, token_or_reason)."""
        with self._lock:
            now = self._clock()
            self._prune(now)
            verifier = self._approver_verifiers.get(approver_id)
            if verifier is None or not isinstance(approver_key, (bytes, bytearray)) \
                    or not hmac.compare_digest(
                        hashlib.sha256(bytes(approver_key)).hexdigest(), verifier):
                self._safe_audit("approve", str(approver_id), "blocked",
                                 reasons=["bad_approver_credential"])
                return False, "bad_approver_credential"
            p = self._pending.get(approval_id) if isinstance(approval_id, str) else None
            if p is None or p.status != "pending":
                return False, "unknown_or_not_pending"
            if approver_id == p.requester:                 # P0-1 core rule
                self._safe_audit("approve", approver_id, "blocked", p.action_hash,
                                 reasons=["self_approval_forbidden"])
                return False, "self_approval_forbidden"
            if now > p.expires:
                p.status = "expired"
                return False, "approval_expired"
            if len(self._approval_times) >= self._max_approvals:
                self._safe_audit("approve", approver_id, "blocked", p.action_hash,
                                 reasons=["approval_budget_exceeded"])
                return False, "approval_budget_exceeded"
            # Re-check chain at approval time too: a leak completed since
            # submission must not even be approvable.
            d = self._evaluate(p.action, p.requester)
            if d.verdict == "blocked":
                p.status = "denied"
                self._safe_audit("approve", approver_id, "blocked", p.action_hash,
                                 d.stages, d.reasons + ["chain_blocked_at_approval"])
                return False, "chain_blocked_at_approval"
            p.status = "approved"
            token = self._token_for(p)
            p.token_hash = hashlib.sha256(token.encode()).hexdigest()
            self._approval_times.append(now)
            self._safe_audit("approve", approver_id, "approved", p.action_hash,
                             reasons=[f"for_requester:{p.requester}"])
            return True, token

    def deny(self, approver_id: str, approver_key: bytes, approval_id: str) -> bool:
        with self._lock:
            verifier = self._approver_verifiers.get(approver_id)
            if verifier is None or not isinstance(approver_key, (bytes, bytearray)) \
                    or not hmac.compare_digest(
                        hashlib.sha256(bytes(approver_key)).hexdigest(), verifier):
                return False
            p = self._pending.get(approval_id)
            if p is None or p.status not in ("pending", "approved"):
                return False
            p.status = "denied"
            self._safe_audit("deny", approver_id, "denied", p.action_hash)
            return True

    def pending_for_human(self, approver_id: str, approver_key: bytes) -> list[dict]:
        """What the human banner shows: exact action, effects, blast (P0-6/7)."""
        verifier = self._approver_verifiers.get(approver_id)
        if verifier is None or not isinstance(approver_key, (bytes, bytearray)) \
                or not hmac.compare_digest(
                    hashlib.sha256(bytes(approver_key)).hexdigest(), verifier):
            return []
        with self._lock:
            self._prune(self._clock())
            out = []
            for p in self._pending.values():
                if p.status == "pending":
                    d = self._evaluate(p.action, p.requester)
                    out.append({"approval_id": p.approval_id, "requester": p.requester,
                                "action": p.action, "score": p.score,
                                "effects": d.effects, "blast_radius": d.blast_radius,
                                "reasons": d.reasons, "expires_at": p.expires})
            return out

    def restore_chain_from_audit(self, rows, checkpoint, keyring) -> bool:
        """Rebuild chain history after restart from a VERIFIED audit export.
        Invalid export -> refuse (fail-closed), history untouched."""
        result = AuditLog.verify(rows, checkpoint, keyring)
        if not result["valid"]:
            return False
        now = self._clock()
        with self._lock:
            self._history = [
                {"ts": r["ts"], "actor": r["actor"], "stages": set(r["stages"])}
                for r in rows
                if r.get("verdict") == "allowed"
                and now - r.get("ts", 0) <= self._window
                and set(r.get("stages", [])) & {"sensitive_access", "sensitive_weak", "staging"}
            ]
        return True

    def _safe_audit(self, event, actor, verdict, ah="", stages=(), reasons=()):
        try:
            self.audit.append(event, actor, verdict, ah, stages, reasons)
        except Exception:
            pass  # verdict already fail-closed; audit failure must not allow


class AgentGateway:
    """The ONLY surface an agent gets: no approve, no approver credential."""

    def __init__(self, gate: Gate):
        self._gate = gate

    def submit(self, requester: str, action) -> Decision:
        return self._gate.submit(requester, action)

    def execute(self, requester: str, approval_id: str, token: str, action) -> Decision:
        return self._gate.execute(requester, approval_id, token, action)


class HumanGateway:
    """Separate human channel. Holds the approver credential; the agent
    process must never receive this object or its key."""

    def __init__(self, gate: Gate, approver_id: str, approver_key: bytes):
        self._gate, self._id, self._key = gate, approver_id, approver_key

    def pending(self) -> list[dict]:
        return self._gate.pending_for_human(self._id, self._key)

    def approve(self, approval_id: str):
        return self._gate.approve(self._id, self._key, approval_id)

    def deny(self, approval_id: str) -> bool:
        return self._gate.deny(self._id, self._key, approval_id)
