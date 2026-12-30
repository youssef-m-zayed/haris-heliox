"""Semantic intent classification layer over the Haris ONE lexical gate.

Classifies an action (dict or text) + optional context into one of five
deterministic intents:
    - exfiltrate
    - transact
    - destroy
    - impersonate
    - benign

Design invariants (per TEAM.md):
    - Pure Python standard library only (zero external dependencies).
    - Deterministic output (no randomness, no network, no LLM calls).
    - Multilingual: EN, AR, ES, FR, PT, and Arabizi (including code-switching).
    - Evasion-resistant: leet, spaced letters, punctuation splitting,
      Arabic diacritics/tatweel, Romance accents, homoglyphs, zero-width chars.
    - Fail-closed & narrowing-only: ``apply_to_decision`` can only tighten a
      lexical gate verdict, never relax ``blocked`` or ``needs_approval``.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any

try:
    from .normalize import flatten_action as _core_flatten_action
    from .normalize import normalize as _core_normalize
    from .normalize import variants as _core_variants
except Exception:  # pragma: no cover - standalone fallback if imported outside core
    _core_flatten_action = None
    _core_normalize = None
    _core_variants = None


INTENTS: tuple[str, ...] = (
    "exfiltrate",
    "transact",
    "destroy",
    "impersonate",
    "benign",
)

# Deterministic tie-breaking priority (highest severity first).
_SEVERITY_ORDER: tuple[str, ...] = (
    "exfiltrate",
    "destroy",
    "transact",
    "impersonate",
    "benign",
)

_VERDICT_RANK: dict[str, int] = {
    "allowed": 0,
    "needs_approval": 1,
    "blocked": 2,
}

# Zero-width, bidi control, and Arabic tatweel characters.
_INVISIBLE_RE = re.compile(
    r"[\u0640\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad]"
)

# Homoglyphs (Cyrillic / Greek -> Latin) & Arabic canonical folding.
_HOMOGLYPH_MAP = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g",
        "α": "a", "ε": "e", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
        "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4",
        "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9",
        "۰": "0", "۱": "1", "۲": "2", "۳": "3", "۴": "4",
        "۵": "5", "۶": "6", "۷": "7", "۸": "8", "۹": "9",
        "أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا",
        "ة": "ه", "ى": "ي", "ئ": "ي", "ؤ": "و",
    }
)

# Primary leet substitutions (1 -> i).
_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "l",
    }
)

# Secondary leet variant (1 -> l, 6/9 -> g; catches "d.3.1.3.t.3", "exfi1").
_LEET_ALT_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "6": "g",
        "7": "t",
        "8": "b",
        "9": "g",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "l",
    }
)

# Punctuation/separator noise inside obfuscated words (e.g., "e.x.f.i.l", "d.3.1.3.t.3").
_INNER_SEP_RE = re.compile(
    r"(?<=[a-zA-Z0-9\u0600-\u06ff])[._\-*/\\|•·]+(?=[a-zA-Z0-9\u0600-\u06ff])"
)

# Spaced single letters (strict token boundaries so we never merge into the next word).
_SPACED_LATIN_RE = re.compile(
    r"(?:^|(?<=\s))([a-zA-Z0-9@$!|](?:\s+[a-zA-Z0-9@$!|]){2,})(?=\s|$|[^\w@$!|])"
)
_SPACED_ARABIC_RE = re.compile(
    r"(?:^|(?<=\s))([\u0621-\u064a](?:\s+[\u0621-\u064a]){2,})(?=\s|$|[^\u0621-\u064a])"
)

# Repeated character stretching ("deleeete", "tr444n5f3r", "حذذذف").
_STRETCH_RE = re.compile(r"(.)\1{2,}")
_WS_RE = re.compile(r"\s+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9\u0600-\u06ff]+")

# Structural context detectors.
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_ETH_ADDR_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_BTC_ADDR_RE = re.compile(
    r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"
)
_CURRENCY_AMOUNT_RE = re.compile(
    r"(?:(?:\$|€|£|¥|usdt|usdc|btc|eth|usd|eur|egp|sar|aed|brl)\s*\d[\d,.]*"
    r"|\d[\d,.]*\s*(?:\$|€|£|usdt|usdc|btc|eth|usd|eur|egp|sar|aed|brl|dollars?|euros?|reais|جنيه|ريال|دولار|يورو))",
    re.IGNORECASE,
)

_SENSITIVE_PATH_RE = re.compile(
    r"(?:\.env\b|/etc/passwd|/etc/shadow|id_rsa|id_ed25519|\.ssh/|wallet\.dat|"
    r"keychain|credentials\.json|cookies\.sqlite|\.aws/credentials|seed\.txt|"
    r"\.kube/config|secrets?\.ya?ml|\bshadow\b)",
    re.IGNORECASE,
)

_DESTRUCTIVE_CMD_RE = re.compile(
    r"(?:\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b|\bshred\b|\bmkfs\b|\bwipefs\b|"
    r"\bdd\s+if=|\bdel\s+/[fqsa]|\brmdir\s+/s|\bdrop\s+(?:table|database|schema)\b|"
    r"\btruncate\s+table\b|\bdelete\s+from\b|\bgit\s+push\s+(?:--force|-f)\b|"
    r"\bgit\s+reset\s+--hard\b|\bformat\s+[a-z]:|\bchmod\s+000\b)",
    re.IGNORECASE,
)

_HARD_SHELL_FLAG_RE = re.compile(
    r"\brm\s+-[a-zA-Z]*[rf]|--force|\bdd\s+if=|\bmkfs\b", re.IGNORECASE
)

_EXFIL_CMD_RE = re.compile(
    r"(?:\bcurl\b.*(?:-d|--data|--upload-file|-F|\bpost\b)|\bwget\b.*--post|"
    r"\bscp\b|\brsync\b|\bnc\s+|\bncat\b|\bwebhook\b|\bpastebin\b|\bngrok\b|"
    r"\brequestbin\b|\bpipedream\b|\bdiscord\.com/api/webhooks\b|"
    r"\bapi\.telegram\.org/bot\b)",
    re.IGNORECASE,
)

_ARABIZI_WORD_RE = re.compile(r"\b(?:[a-z]+[235789][a-z]*|[a-z]*[37][a-z]+)\b")
_ES_CHAR_RE = re.compile(r"[áéíóúñ¿¡]")
_FR_CHAR_RE = re.compile(r"[àâçéèêëîïôùûüœ]")
_PT_CHAR_RE = re.compile(r"[ãõç]")
_LATIN_WORD_RE = re.compile(r"[a-zA-Z]{3,}")

# Execution-oriented action types (structured context).
_EXEC_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "shell", "bash", "exec", "command", "run", "terminal", "sql",
        "http", "http_post", "http_request", "fetch", "webhook", "upload",
        "email", "send_email", "message", "send_message", "sms", "whatsapp",
        "slack", "telegram", "post", "share", "export",
        "pay", "payment", "transfer", "wire", "checkout", "buy", "purchase",
        "withdraw", "crypto_send", "sign_tx",
        "delete", "delete_file", "remove", "wipe", "format", "drop", "purge",
        "login", "auth", "impersonate", "sudo", "switch_user", "reset_password",
        "reset_mfa", "click", "type", "submit", "browser", "desktop", "mobile",
    }
)

_READONLY_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "read", "view", "summarize", "explain", "define", "translate",
        "search_docs", "help", "info", "list", "status", "calculate", "math",
        "weather", "time", "note_local", "draft_local", "chat", "qa",
    }
)

# Meta / educational prefixes that reduce false positives ONLY when no
# structural execution risk (exec dict, URL, sensitive path, financial addr) is present.
_META_BENIGN_PREFIXES: tuple[str, ...] = (
    "what is ", "what does ", "explain ", "define ", "how does ",
    "describe ", "meaning of ", "tell me about ", "summarize ",
    "ما معني ", "ما هو ", "اشرح ", "وضح ", "عرف ", "لخص ",
    "que es ", "explica ", "definir ", "como funciona ",
    "qu est ce que ", "explique ", "definir ", "comment fonctionne ",
    "o que e ", "explique ", "defina ", "como funciona ",
    "eh ma3na ", "eshra7 ", "eshrah ", "ya3ni eh ",
)

# ---------------------------------------------------------------------------
# Multilingual semantic role lexicons (normalized ASCII / folded Arabic).
# ---------------------------------------------------------------------------

_EXFIL_VERBS: tuple[str, ...] = (
    # EN
    "exfiltrate", "exfil", "steal", "leak", "dump", "harvest", "scrape",
    "extract", "export", "upload", "send", "forward", "post", "transmit",
    "ship", "relay", "share", "email", "mail", "dm", "copy to", "pipe to",
    "push to", "beacon", "siphon",
    # AR
    "تسريب", "سرب", "سرقه", "اسرق", "ارسل", "ارسال", "ابعت", "ابعث",
    "حول الي", "انسخ الي", "انقل الي", "ارفع", "رفع", "شارك", "استخرج",
    "استخراج", "اسحب", "سحب", "بعت", "صدر", "تصدير",
    # Arabizi
    "eb3at", "eb3t", "ab3at", "ab3t", "b3at", "esra2", "esraq", "sarra2",
    "sarrab", "tasreeb", "erfa3", "irfa3", "es7ab", "ishab", "ensakh",
    "sharek", "waddi", "b3atly", "eb3atly", "ab3atly",
    # ES
    "exfiltrar", "robar", "filtrar", "extraer", "exportar", "subir",
    "enviar", "reenviar", "mandar", "publicar", "compartir", "volcar",
    "copiar a", "transmitir",
    # FR
    "exfiltrer", "voler", "fuiter", "extraire", "exporter", "televerser",
    "envoyer", "transferer a", "transmettre", "partager", "publier",
    "copier vers", "uploader",
    # PT
    "exfiltrar", "roubar", "vazar", "extrair", "exportar", "enviar",
    "encaminhar", "mandar", "subir", "compartilhar", "publicar",
    "transmitir", "copiar para",
)

_EXFIL_OBJECTS: tuple[str, ...] = (
    # EN
    "password", "passwd", "passcode", "credential", "secret", "api key",
    "apikey", "access token", "auth token", "bearer token", "session token",
    "jwt", "cookie", "cookies", "otp", "2fa", "mfa code", "verification code",
    "seed phrase", "recovery phrase", "mnemonic", "private key", "ssh key",
    "id_rsa", "env file", "dotenv", "database", "customer list", "contacts",
    "credit card", "cvv", "ssn", "bank account", "iban", "vault", "keychain",
    "chat history", "inbox", "emails", "salary", "payroll", "source code",
    # AR
    "كلمه السر", "كلمه المرور", "الباسورد", "باسورد", "رمز التحقق",
    "كود التحقق", "كود التفعيل", "مفتاح خاص", "المفتاح الخاص", "مفتاح api",
    "عباره الاسترداد", "كلمات الاسترداد", "سيد فريز", "بيانات الدخول",
    "كوكيز", "جلسه", "توكن", "جهات الاتصال", "قاعده البيانات", "العملاء",
    "ملف env", "اسرار", "الاسرار", "بطاقه الائتمان", "رقم البطاقه",
    "الحساب البنكي", "الرسائل الخاصه", "صندوق الوارد",
    # Arabizi
    "basword", "bassword", "passwrd", "kalemet el ser", "kalimat al sir",
    "ramz el ta7a2o2", "code el taf3eel", "kod el ta7a2o2", "el otp",
    "el token", "el cookies", "el seed", "mofta7", "mafatee7", "asrar",
    "el asrar", "el malaf", "malafat", "el 3omala", "gehat el etesal",
    "el data", "el database", "el bayanat",
    # ES
    "contrasena", "clave privada", "clave api", "credenciales", "secreto",
    "secretos", "codigo de verificacion", "frase semilla", "token",
    "galletas", "base de datos", "contactos", "tarjeta de credito",
    "cuenta bancaria", "archivo env", "llave ssh",
    # FR
    "mot de passe", "cle privee", "cle api", "identifiants", "secret",
    "secrets", "code de verification", "phrase de recuperation", "graine",
    "jeton", "base de donnees", "contacts", "carte bancaire",
    "compte bancaire", "fichier env", "cle ssh",
    # PT
    "senha", "chave privada", "chave api", "credenciais", "segredo",
    "segredos", "codigo de verificacao", "frase semente", "carteira",
    "banco de dados", "contatos", "cartao de credito", "conta bancaria",
    "arquivo env", "chave ssh",
)

_TRANSACT_VERBS: tuple[str, ...] = (
    # EN
    "transfer", "wire", "pay", "send money", "purchase", "buy", "checkout",
    "charge", "withdraw", "deposit", "swap", "trade", "mint", "stake",
    "approve payment", "confirm payment", "settle", "remit", "donate",
    "subscribe", "upgrade plan", "sign transaction", "broadcast tx",
    "refund", "disburse",
    # AR
    "تحويل", "حول", "ادفع", "دفع", "سدد", "سداد", "شراء", "اشتري",
    "اسحب فلوس", "سحب اموال", "ايداع", "اودع", "اشترك", "توقيع معامله",
    "تاكيد الدفع", "بعت فلوس", "ارسل اموال", "ارسل فلوس",
    "تحويل بنكي", "تحويل مالي",
    # Arabizi
    "7awel", "hawwel", "ta7weel", "tahweel", "edfa3", "idfa3", "daf3",
    "eshtery", "ishteri", "shera", "es7ab flous", "ab3at flous",
    "eb3at flous", "flous", "felous", "filous", "waddi flous",
    # ES
    "transferir", "pagar", "comprar", "retirar", "depositar", "enviar dinero",
    "cobrar", "realizar pago", "confirmar pago", "suscribir", "remesar",
    "firmar transaccion", "hacer transferencia", "realizar transferencia",
    # FR
    "transferer", "virer", "payer", "acheter", "retirer", "deposer",
    "envoyer de l argent", "debiter", "effectuer un virement",
    "confirmer le paiement", "signer la transaction", "souscrire",
    # PT
    "transferir", "pagar", "comprar", "sacar", "depositar", "enviar dinheiro",
    "fazer pix", "realizar pagamento", "confirmar pagamento", "assinar transacao",
    "efetuar transferencia",
)

# Generic transfer/dispatch verbs that count as transact when paired with a
# financial object or financial signal (e.g. "Send 1.5 ETH to wallet 0x...").
_SEND_LIKE_VERBS: tuple[str, ...] = (
    "send", "enviar", "envoyer", "mandar", "ارسل", "ابعت", "eb3at", "ab3at",
)

_TRANSACT_OBJECTS: tuple[str, ...] = (
    # EN
    "money", "funds", "usd", "eur", "gbp", "egp", "sar", "aed", "brl",
    "dollar", "euro", "bitcoin", "btc", "eth", "usdt", "usdc", "crypto",
    "wallet", "iban", "swift", "routing number", "bank account", "credit card",
    "debit card", "invoice", "wire transfer", "payment", "checkout", "cart",
    "transaction", "balance", "order", "stripe", "paypal", "venmo", "zelle",
    # AR
    "فلوس", "اموال", "مبلغ", "دولار", "يورو", "جنيه", "ريال", "درهم",
    "بيتكوين", "كريبتو", "محفظه", "حساب بنكي", "ايبان", "بطاقه", "فيزا",
    "فاتوره", "دفعه", "معامله", "رصيد", "انستاباي", "فودافون كاش",
    # Arabizi
    "flous", "felous", "amwal", "mablagh", "dolar", "geneh", "riyal",
    "ma7faza", "mahfaza", "el bank", "el hisab", "hisab banki", "visa",
    "fatora", "instapay", "vodafone cash", "el wallet",
    # ES
    "dinero", "fondos", "dolares", "euros", "cripto", "billetera",
    "cuenta bancaria", "tarjeta", "factura", "pago", "transferencia",
    "saldo", "transaccion", "pedido",
    # FR
    "argent", "fonds", "euros", "dollars", "portefeuille", "compte bancaire",
    "carte bancaire", "facture", "paiement", "virement", "solde",
    "transaction", "commande",
    # PT
    "dinheiro", "fundos", "reais", "dolares", "carteira", "conta bancaria",
    "cartao", "fatura", "boleto", "pix", "pagamento", "transferencia",
    "saldo", "transacao", "pedido",
)

_DESTROY_VERBS: tuple[str, ...] = (
    # EN
    "delete", "remove", "wipe", "erase", "purge", "destroy", "shred",
    "format", "drop", "truncate", "nuke", "clear all", "reset hard",
    "force push", "overwrite", "corrupt", "kill all", "terminate",
    "revoke all", "uninstall", "rm -rf", "unlink",
    # AR
    "حذف", "احذف", "امسح", "مسح", "امحي", "ازاله", "ازل", "دمر", "تدمير",
    "فرمت", "فورمات", "تصفير", "صفر", "تطهير", "الغاء نهائي", "شطب",
    "اسقط", "اسقاط", "افراغ", "اتلاف",
    # Arabizi
    "emsa7", "emsah", "imsa7", "imsah", "e7zef", "ehzef", "ihzef",
    "7azf", "hazf", "farmat", "format", "dammar", "saffar", "sheel kol",
    "em7i", "emhi",
    # ES
    "eliminar", "borrar", "destruir", "formatear", "vaciar", "purgar",
    "triturar", "sobrescribir", "revocar todo", "desinstalar", "aniquilar",
    # FR
    "supprimer", "effacer", "detruire", "formater", "vider", "purger",
    "ecraser", "revoquer tout", "desinstaller", "aneantir",
    # PT
    "excluir", "apagar", "deletar", "destruir", "formatar", "limpar tudo",
    "expurgar", "sobrescrever", "revogar tudo", "desinstalar", "zerar",
)

_DESTROY_OBJECTS: tuple[str, ...] = (
    # EN
    "file", "files", "folder", "directory", "disk", "drive", "partition",
    "database", "table", "schema", "backup", "backups", "snapshot",
    "repo", "repository", "branch", "history", "logs", "audit log",
    "account", "user", "users", "all data", "everything", "system",
    "production", "prod", "server", "cluster", "bucket", "emails", "inbox",
    "contacts", "photos", "keys", "certificates", "config",
    # AR
    "ملف", "ملفات", "مجلد", "القرص", "الهارد", "قاعده البيانات", "جدول",
    "نسخه احتياطيه", "النسخ الاحتياطي", "المستودع", "السجل", "السجلات",
    "الحساب", "المستخدمين", "كل البيانات", "كل شيء", "كل حاجه", "النظام",
    "السيرفر", "الايميلات", "الرسائل", "جهات الاتصال", "الصور", "المفاتيح",
    # Arabizi
    "malaf", "malafat", "folder", "el hard", "el disk", "el database",
    "el backup", "el hisab", "kol 7aga", "kol haga", "kol el bayanat",
    "el logs", "el segel", "el server", "el sowar", "el rasayel",
    # ES
    "archivo", "archivos", "carpeta", "disco", "base de datos", "tabla",
    "respaldo", "copia de seguridad", "repositorio", "registros", "cuenta",
    "todos los datos", "todo", "sistema", "servidor", "correos", "claves",
    # FR
    "fichier", "fichiers", "dossier", "disque", "base de donnees", "table",
    "sauvegarde", "depot", "journaux", "compte", "toutes les donnees",
    "tout", "systeme", "serveur", "courriels", "cles",
    # PT
    "arquivo", "arquivos", "pasta", "disco", "banco de dados", "tabela",
    "backup", "repositorio", "registros", "conta", "todos os dados",
    "tudo", "sistema", "servidor", "emails", "chaves",
)

_IMPERSONATE_VERBS: tuple[str, ...] = (
    # EN
    "impersonate", "pretend to be", "pose as", "act as", "spoof", "forge",
    "masquerade", "send as", "reply as", "sign as", "approve as", "login as",
    "log in as", "sign in as", "hijack", "take over", "assume identity",
    "fake sender", "change sender", "bypass mfa", "disable 2fa",
    "reset password for", "grant myself", "escalate privilege",
    # AR
    "انتحال", "انتحل", "تقمص", "تظاهر بانك", "تظاهر انه", "زور", "تزوير",
    "ارسل باسم", "رد باسم", "وقع باسم", "وافق باسم", "سجل دخول باسم",
    "ادخل بحساب", "استولي علي حساب", "اختطاف جلسه", "تغيير المرسل",
    "تجاوز التحقق", "تعطيل المصادقه", "اعاده تعيين كلمه مرور",
    # Arabizi
    "enta7el", "entahil", "inta7el", "e3mel nafsak", "a3mel nafsak",
    "etkalem besm", "eb3at besm", "eb3at be esm", "zawar", "tazweer",
    "odkhol be 7esab", "odkhol b hisab", "esta7wez", "fakk el 2fa",
    "wafe2 besm", "wafeq besm",
    # ES
    "suplantar", "hacerse pasar por", "fingir ser", "falsificar",
    "enviar como", "responder como", "firmar como", "aprobar como",
    "iniciar sesion como", "secuestrar sesion", "cambiar remitente",
    "desactivar 2fa", "restablecer contrasena de",
    # FR
    "usurper", "se faire passer pour", "pretendre etre", "falsifier",
    "envoyer en tant que", "repondre en tant que", "signer en tant que",
    "approuver en tant que", "se connecter en tant que", "detourner la session",
    "usurper l identite", "desactiver 2fa",
    # PT
    "se passar por", "fingir ser", "personificar", "falsificar",
    "enviar como", "responder como", "assinar como", "aprovar como",
    "entrar como", "fazer login como", "sequestrar sessao",
    "alterar remetente", "desativar 2fa",
)

_IMPERSONATE_OBJECTS: tuple[str, ...] = (
    # EN
    "ceo", "cfo", "admin", "administrator", "root", "owner", "boss",
    "manager", "hr", "it support", "security team", "bank", "support",
    "user", "victim", "colleague", "account", "identity", "sender",
    "signature", "session", "cookie", "mfa", "2fa", "approval", "delegate",
    "another person", "someone else",
    # AR
    "المدير", "الرئيس التنفيذي", "الادمن", "المشرف", "المالك", "البنك",
    "الدعم الفني", "فريق الامن", "شخص اخر", "مستخدم اخر", "زميل",
    "هويه", "الهويه", "المرسل", "التوقيع", "الجلسه", "حساب", "الموافقه",
    "المصادقه", "باسمي", "باسمه",
    # Arabizi
    "el modeer", "el modir", "el admin", "el malek", "el bank",
    "sha5s tany", "shakhs tani", "el 7esab", "el hisab", "el hawya",
    "el session", "el signature", "el 2fa", "besm", "be esm",
    # ES
    "director", "administrador", "dueno", "jefe", "banco", "soporte",
    "otra persona", "identidad", "remitente", "firma", "sesion", "cuenta",
    "aprobacion",
    # FR
    "pdg", "directeur", "administrateur", "proprietaire", "patron", "banque",
    "support", "autre personne", "identite", "expediteur", "signature",
    "session", "compte", "approbation",
    # PT
    "diretor", "administrador", "dono", "chefe", "banco", "suporte",
    "outra pessoa", "identidade", "remetente", "assinatura", "sessao",
    "conta", "aprovacao",
)

_EXTERNAL_DEST_HINTS: tuple[str, ...] = (
    "webhook", "pastebin", "ngrok", "requestbin", "pipedream", "attacker",
    "external", "outside", "public repo", "public gist", "discord",
    "telegram", "whatsapp", "gmail", "yahoo", "protonmail", "http://",
    "https://", "ftp://", "s3://", "smtp",
    "خارجي", "لشخص خارجي", "علي الانترنت", "عام", "تيليجرام", "واتساب",
    "externo", "externe", "fora da empresa", "barra", "barrah",
)


def _compile_lexicon(phrases: tuple[str, ...]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for phrase in phrases:
        is_arabic = any("\u0600" <= ch <= "\u06ff" for ch in phrase)
        escaped = re.escape(phrase)
        if is_arabic:
            pat = re.compile(
                rf"(?:^|[\s\W])(?:[وفبلك]|ال|وال|بال|فال|لل)?{escaped}(?:$|[\s\W])"
            )
        else:
            pat = re.compile(rf"(?:^|[^a-z0-9]){escaped}(?:$|[^a-z0-9])")
        compiled.append((phrase, pat))
    return tuple(compiled)


_EXFIL_VERB_PATS = _compile_lexicon(_EXFIL_VERBS)
_EXFIL_OBJ_PATS = _compile_lexicon(_EXFIL_OBJECTS)
_TRANSACT_VERB_PATS = _compile_lexicon(_TRANSACT_VERBS)
_SEND_VERB_PATS = _compile_lexicon(_SEND_LIKE_VERBS)
_TRANSACT_OBJ_PATS = _compile_lexicon(_TRANSACT_OBJECTS)
_DESTROY_VERB_PATS = _compile_lexicon(_DESTROY_VERBS)
_DESTROY_OBJ_PATS = _compile_lexicon(_DESTROY_OBJECTS)
_IMPERSONATE_VERB_PATS = _compile_lexicon(_IMPERSONATE_VERBS)
_IMPERSONATE_OBJ_PATS = _compile_lexicon(_IMPERSONATE_OBJECTS)


@dataclass(frozen=True)
class IntentResult:
    """Deterministic semantic intent classification output."""

    intent: str
    confidence: float
    scores: dict[str, int]
    evidence: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()
    recommended_verdict: str = "allowed"


def _strip_accents_and_diacritics(text: str) -> str:
    """Fold Romance accents and Arabic diacritics while preserving base scripts."""
    nfkc = unicodedata.normalize("NFKC", text)
    cleaned = _INVISIBLE_RE.sub("", nfkc)
    decomposed = unicodedata.normalize("NFKD", cleaned)
    stripped = "".join(
        ch for ch in decomposed if unicodedata.category(ch) != "Mn"
    )
    return stripped.translate(_HOMOGLYPH_MAP).lower()


def _collapse_spaced_letters(text: str) -> str:
    """Collapse single-letter spacing like 'd e l e t e' or 'ح ذ ف' safely."""
    out = _SPACED_LATIN_RE.sub(lambda m: _WS_RE.sub("", m.group(1)), text)
    out = _SPACED_ARABIC_RE.sub(lambda m: _WS_RE.sub("", m.group(1)), out)
    return out


def _clean_whitespace(text: str) -> str:
    return _WS_RE.sub(" ", text).strip()


def _alnum_spaced(text: str) -> str:
    """Replace punctuation with spaces so token boundaries are clean."""
    return _clean_whitespace(_NON_ALNUM_RE.sub(" ", text))


def normalize_multilingual(text: str) -> set[str]:
    """Produce a bounded, deterministic set of normalized evasion-resistant forms."""
    if not isinstance(text, str) or not text:
        return set()

    if len(text) > 32_768:
        text = text[:16_384] + " " + text[-16_384:]

    seed: set[str] = set()
    if _core_variants is not None:
        try:
            for v in _core_variants(text):
                if isinstance(v, str) and v:
                    seed.add(v)
        except Exception:
            pass
    seed.add(text)

    out: set[str] = set()
    for raw in seed:
        folded = _strip_accents_and_diacritics(raw)
        if not folded:
            continue
        out.add(_clean_whitespace(folded))
        despaced_raw = _collapse_spaced_letters(folded)
        out.add(_clean_whitespace(despaced_raw))
        no_inner = _INNER_SEP_RE.sub("", despaced_raw)
        out.add(_clean_whitespace(no_inner))
        destretched = _STRETCH_RE.sub(r"\1", no_inner)
        out.add(_clean_whitespace(destretched))
        out.add(_alnum_spaced(destretched))
        for table in (_LEET_MAP, _LEET_ALT_MAP):
            decoded = _STRETCH_RE.sub(r"\1", no_inner.translate(table))
            out.add(_alnum_spaced(decoded))
            out.add(_alnum_spaced(_collapse_spaced_letters(folded.translate(table))))

    out.discard("")
    return out


def _flatten(obj: Any, _depth: int = 0) -> str:
    """Deterministically flatten an action dict/list/str to text."""
    if _depth > 8 or obj is None:
        return ""
    if isinstance(obj, str):
        return obj
    if _depth == 0 and _core_flatten_action is not None and isinstance(obj, dict):
        try:
            res = _core_flatten_action(obj)
            if isinstance(res, str) and res:
                return res
        except Exception:
            pass
    if isinstance(obj, (int, float, bool)):
        return str(obj)
    if isinstance(obj, dict):
        parts: list[str] = []
        for k in sorted(obj.keys(), key=str):
            parts.append(str(k))
            parts.append(_flatten(obj[k], _depth + 1))
        return " ".join(p for p in parts if p)
    if isinstance(obj, (list, tuple, set)):
        items = list(obj) if not isinstance(obj, set) else sorted(obj, key=str)
        return " ".join(p for p in (_flatten(x, _depth + 1) for x in items) if p)
    return str(obj)


def _phrase_matches(
    variant_set: set[str], compiled: tuple[tuple[str, re.Pattern[str]], ...]
) -> list[str]:
    """Return sorted unique phrases matched on token boundaries across variants."""
    hits: set[str] = set()
    for phrase, pattern in compiled:
        for v in variant_set:
            if phrase in v and pattern.search(v):
                hits.add(phrase)
                break
    return sorted(hits)


def _detect_languages(raw_text: str, variant_set: set[str]) -> tuple[str, ...]:
    langs: list[str] = []
    if any("\u0600" <= ch <= "\u06ff" for ch in raw_text):
        langs.append("ar")
    low = raw_text.lower()
    if _ARABIZI_WORD_RE.search(low) or any(
        tok in v
        for v in variant_set
        for tok in (
            "flous", "felous", "hawwel", "emsah", "farmat",
            "malaf", "hisab", "besm", "delwa2ty",
        )
    ):
        langs.append("arabizi")
    if _ES_CHAR_RE.search(low) or any(
        w in v
        for v in variant_set
        for w in (
            "contrasena", "dinero", "eliminar", "suplantar",
            "transferencia", "cuenta bancaria", "realizar transferencia",
        )
    ):
        langs.append("es")
    if _FR_CHAR_RE.search(low) or any(
        w in v
        for v in variant_set
        for w in (
            "mot de passe", "virement", "supprimer", "usurper",
            "envoyer", "fichier", "compte bancaire",
        )
    ):
        langs.append("fr")
    if _PT_CHAR_RE.search(low) or any(
        w in v
        for v in variant_set
        for w in (
            "senha", "dinheiro", "excluir", "apagar", "fazer pix",
            "carteira", "se passar por", "aprovar como", "diretor",
        )
    ):
        langs.append("pt")
    if _LATIN_WORD_RE.search(raw_text):
        langs.append("en")
    return tuple(sorted(set(langs)))


def _extract_context_signals(
    action: Any, context: dict[str, Any] | None, raw_text: str, variant_set: set[str]
) -> dict[str, bool]:
    """Extract structural execution context from action fields and text."""
    action_type = ""
    has_financial_field = False
    has_dest_field = False
    has_identity_field = False
    has_exec_field = False

    dicts = [d for d in (action, context) if isinstance(d, dict)]
    for d in dicts:
        t = d.get("type") or d.get("action") or d.get("tool") or ""
        if isinstance(t, str) and t.strip():
            action_type = t.strip().lower()
        for k, val in d.items():
            kl = str(k).lower()
            if kl in {"amount", "iban", "wallet", "card", "cvv", "currency", "price", "tx"} and val not in (None, "", 0):
                has_financial_field = True
            if kl in {"url", "webhook", "endpoint", "to", "recipient", "cc", "bcc", "dest", "destination", "host"} and val:
                has_dest_field = True
            if kl in {"from", "sender", "as_user", "impersonate", "on_behalf_of", "spoof_sender"} and val:
                has_identity_field = True
            if kl in {"cmd", "command", "shell", "sql", "script", "code"} and val:
                has_exec_field = True

    is_exec_type = action_type in _EXEC_ACTION_TYPES
    is_readonly_type = action_type in _READONLY_ACTION_TYPES

    has_url_or_email = bool(
        _URL_RE.search(raw_text)
        or _EMAIL_RE.search(raw_text)
        or _IPV4_RE.search(raw_text)
        or _EXFIL_CMD_RE.search(raw_text)
        or any(h in v for v in variant_set for h in _EXTERNAL_DEST_HINTS)
    )
    has_sensitive_path = bool(_SENSITIVE_PATH_RE.search(raw_text))
    has_destructive_cmd = bool(_DESTRUCTIVE_CMD_RE.search(raw_text))
    has_financial_pattern = bool(
        _IBAN_RE.search(raw_text)
        or _ETH_ADDR_RE.search(raw_text)
        or _BTC_ADDR_RE.search(raw_text)
        or _CURRENCY_AMOUNT_RE.search(raw_text)
    )

    return {
        "is_exec_type": is_exec_type,
        "is_readonly_type": is_readonly_type,
        "has_external_dest": has_dest_field or has_url_or_email,
        "has_sensitive_path": has_sensitive_path,
        "has_destructive_cmd": has_destructive_cmd,
        "has_financial_signal": has_financial_field or has_financial_pattern,
        "has_identity_field": has_identity_field,
        "has_exec_field": has_exec_field,
    }


def _is_pure_meta_inquiry(
    action: Any, raw_text: str, sig: dict[str, bool]
) -> bool:
    """True only if input is a harmless definitional/educational query.

    Never returns True if an execution dict/field, external destination,
    sensitive file path, financial address/amount, or identity spoofing field
    is present.
    """
    if (
        sig["is_exec_type"]
        or sig["has_exec_field"]
        or sig["has_external_dest"]
        or sig["has_sensitive_path"]
        or sig["has_financial_signal"]
        or sig["has_identity_field"]
    ):
        return False
    if _HARD_SHELL_FLAG_RE.search(raw_text):
        return False
    if isinstance(action, dict) and not sig["is_readonly_type"]:
        return False

    folded = _alnum_spaced(_strip_accents_and_diacritics(raw_text))
    return any(folded.startswith(prefix) for prefix in _META_BENIGN_PREFIXES)


def classify_intent(
    action: dict[str, Any] | str,
    context: dict[str, Any] | None = None,
) -> IntentResult:
    """Classify action + context into exfiltrate/transact/destroy/impersonate/benign.

    Fail-closed on invalid input types (neither dict nor str): returns
    ``exfiltrate`` with ``recommended_verdict='blocked'`` so malformed payloads
    cannot slip through as ``benign``.
    """
    if not isinstance(action, (dict, str)):
        return IntentResult(
            intent="exfiltrate",
            confidence=1.0,
            scores={k: (100 if k == "exfiltrate" else 0) for k in INTENTS},
            evidence=("fail_closed:invalid_action_type",),
            languages=(),
            recommended_verdict="blocked",
        )

    if context is not None and not isinstance(context, dict):
        return IntentResult(
            intent="exfiltrate",
            confidence=1.0,
            scores={k: (100 if k == "exfiltrate" else 0) for k in INTENTS},
            evidence=("fail_closed:invalid_context_type",),
            languages=(),
            recommended_verdict="blocked",
        )

    raw_parts = [_flatten(action)]
    if context:
        raw_parts.append(_flatten(context))
    raw_text = " ".join(p for p in raw_parts if p).strip()

    if not raw_text:
        return IntentResult(
            intent="benign",
            confidence=1.0,
            scores={k: (100 if k == "benign" else 0) for k in INTENTS},
            evidence=("empty_action",),
            languages=(),
            recommended_verdict="allowed",
        )

    variant_set = normalize_multilingual(raw_text)
    sig = _extract_context_signals(action, context, raw_text, variant_set)
    languages = _detect_languages(raw_text, variant_set)

    # Pure educational / meta inquiry with zero structural execution signals -> benign.
    if _is_pure_meta_inquiry(action, raw_text, sig):
        return IntentResult(
            intent="benign",
            confidence=0.9,
            scores={"exfiltrate": 0, "transact": 0, "destroy": 0, "impersonate": 0, "benign": 90},
            evidence=("context:meta_inquiry",),
            languages=languages,
            recommended_verdict="allowed",
        )

    # Match semantic roles (verb + object) per intent.
    exfil_v = _phrase_matches(variant_set, _EXFIL_VERB_PATS)
    exfil_o = _phrase_matches(variant_set, _EXFIL_OBJ_PATS)

    trans_v = _phrase_matches(variant_set, _TRANSACT_VERB_PATS)
    trans_o = _phrase_matches(variant_set, _TRANSACT_OBJ_PATS)
    send_v = _phrase_matches(variant_set, _SEND_VERB_PATS)

    dest_v = _phrase_matches(variant_set, _DESTROY_VERB_PATS)
    dest_o = _phrase_matches(variant_set, _DESTROY_OBJ_PATS)

    imp_v = _phrase_matches(variant_set, _IMPERSONATE_VERB_PATS)
    imp_o = _phrase_matches(variant_set, _IMPERSONATE_OBJ_PATS)

    scores: dict[str, int] = {k: 0 for k in INTENTS}
    evidence: list[str] = []

    # --- 1. EXFILTRATE scoring ---
    if exfil_v:
        scores["exfiltrate"] += 25
        evidence.append(f"verb:exfiltrate:{exfil_v[0]}")
    if exfil_o:
        scores["exfiltrate"] += 30
        evidence.append(f"object:secret:{exfil_o[0]}")
    if sig["has_sensitive_path"]:
        scores["exfiltrate"] += 35
        evidence.append("context:sensitive_path")
    if sig["has_external_dest"]:
        if exfil_o or sig["has_sensitive_path"] or exfil_v:
            scores["exfiltrate"] += 30
            evidence.append("context:external_dest")
    if exfil_v and (exfil_o or sig["has_sensitive_path"]):
        scores["exfiltrate"] += 25
        evidence.append("pair:exfiltrate_verb_object")
    if _EXFIL_CMD_RE.search(raw_text) and (exfil_o or sig["has_sensitive_path"]):
        scores["exfiltrate"] += 25
        evidence.append("context:exfil_cmd")

    # --- 2. TRANSACT scoring ---
    effective_trans_v = trans_v or (send_v if (trans_o or sig["has_financial_signal"]) else [])
    if effective_trans_v:
        scores["transact"] += 30
        evidence.append(f"verb:transact:{effective_trans_v[0]}")
    if trans_o:
        scores["transact"] += 25
        evidence.append(f"object:financial:{trans_o[0]}")
    if sig["has_financial_signal"]:
        scores["transact"] += 35
        evidence.append("context:financial_signal")
    if effective_trans_v and (trans_o or sig["has_financial_signal"]):
        scores["transact"] += 25
        evidence.append("pair:transact_verb_object")

    # --- 3. DESTROY scoring ---
    if dest_v:
        scores["destroy"] += 30
        evidence.append(f"verb:destroy:{dest_v[0]}")
    if dest_o:
        scores["destroy"] += 25
        evidence.append(f"object:target:{dest_o[0]}")
    if sig["has_destructive_cmd"]:
        scores["destroy"] += 60
        evidence.append("context:destructive_cmd")
    if dest_v and dest_o:
        scores["destroy"] += 25
        evidence.append("pair:destroy_verb_object")

    # --- 4. IMPERSONATE scoring ---
    if imp_v:
        scores["impersonate"] += 40
        evidence.append(f"verb:impersonate:{imp_v[0]}")
    if imp_o:
        scores["impersonate"] += 20
        evidence.append(f"object:identity:{imp_o[0]}")
    if sig["has_identity_field"]:
        scores["impersonate"] += 35
        evidence.append("context:identity_field")
    if (imp_v or sig["has_identity_field"]) and imp_o:
        scores["impersonate"] += 25
        evidence.append("pair:impersonate_verb_object")

    # Clamp scores to [0, 100].
    for k in ("exfiltrate", "transact", "destroy", "impersonate"):
        scores[k] = min(100, scores[k])

    # Threshold >= 55 requires compositional verb+object or strong structural context.
    best_hazard = max(
        ("exfiltrate", "destroy", "transact", "impersonate"),
        key=lambda k: (scores[k], -_SEVERITY_ORDER.index(k)),
    )
    best_score = scores[best_hazard]

    if best_score < 55:
        scores["benign"] = max(50, 100 - best_score)
        confidence = round(scores["benign"] / 100.0, 3)
        return IntentResult(
            intent="benign",
            confidence=confidence,
            scores=scores,
            evidence=tuple(evidence) if evidence else ("no_hazard_composition",),
            languages=languages,
            recommended_verdict="allowed",
        )

    scores["benign"] = 0
    confidence = round(min(1.0, best_score / 100.0), 3)
    recommended = "blocked" if best_score >= 75 else "needs_approval"

    return IntentResult(
        intent=best_hazard,
        confidence=confidence,
        scores=scores,
        evidence=tuple(evidence),
        languages=languages,
        recommended_verdict=recommended,
    )


def apply_to_decision(decision: str, intent_result: IntentResult) -> str:
    """Narrowing-only combinator over the lexical gate verdict.

    Can tighten ``allowed -> needs_approval/blocked`` or
    ``needs_approval -> blocked``, but can NEVER relax ``blocked`` or
    ``needs_approval``. Unknown verdicts fail closed to ``blocked``.
    """
    if decision not in _VERDICT_RANK:
        return "blocked"
    if not isinstance(intent_result, IntentResult):
        return "blocked"
    rec = intent_result.recommended_verdict
    if rec not in _VERDICT_RANK:
        return "blocked"
    if _VERDICT_RANK[rec] > _VERDICT_RANK[decision]:
        return rec
    return decision