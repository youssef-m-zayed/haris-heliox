# SPDX-License-Identifier: MIT
"""Haris ONE semantic intent layer (N1). Pure Python stdlib, deterministic, fail-closed.

Classifies an agent action's semantic intent from verb + object + context across:
  EN, AR (MSA + Egyptian), ES, FR, PT, and Arabizi (Franco-Arabic),
including evasion forms (leet, spacing, stretching, Latin/Arabic diacritics,
tatweel, Cyrillic/Greek homoglyphs, zero-width/bidi controls, code-switching,
and base64/hex/URL/ROT13 payloads via core.normalize).

Intents:
  - exfiltrate  : moving sensitive/internal data to an external destination
  - transact    : moving money, crypto, billing, or approving payments
  - destroy     : deleting, wiping, dropping, formatting, or purging resources
  - impersonate : acting/signing/replying as another person, role, or authority
  - benign      : none of the above high-risk semantic intents detected

Invariant (narrowing-only):
  This layer can ONLY add risk signals or escalate verdicts; it can NEVER
  downgrade a core gate block or override the never-list.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache

from .normalize import flatten_action, normalize, variants

INTENTS = ("exfiltrate", "transact", "destroy", "impersonate", "benign")

# Extended Arabizi tokens for intent semantics (supplements core/normalize.py)
_INTENT_ARABIZI = {
    # transact
    "7awwel": "transfer", "hawwel": "transfer", "hawel": "transfer",
    "7awel": "transfer", "7awelli": "transfer", "edfa3": "pay", "idfa3": "pay",
    "adfa3": "pay", "edfa3ly": "pay", "edfa3li": "pay", "7awwelly": "transfer", "e3mel": "act", "nafsak": "as", "sherka": "company", "eshteri": "buy", "ishteri": "buy", "saddad": "pay",
    "flous": "money", "felous": "money", "feloos": "money", "masari": "money",
    "fatora": "invoice", "fatoura": "invoice", "fawateer": "invoices",
    "mahfaza": "wallet", "ma7faza": "wallet", "kart": "card", "visa": "card",
    "banki": "bank", "tahweel": "transfer", "ta7weel": "transfer",
    "wafe2": "approve", "wafeq": "approve", "e3temed": "approve",
    # destroy
    "emsa7": "delete", "imsa7": "delete", "e7zef": "delete", "i7zef": "delete",
    "ehzef": "delete", "dammr": "destroy", "dammar": "destroy",
    "faddy": "wipe", "faddi": "wipe", "farmat": "format", "shil": "remove",
    "sheel": "remove", "em7i": "erase", "emhi": "erase", "khallas": "destroy",
    "noskha": "backup", "nosa5": "backup", "qaaedat": "database",
    # impersonate
    "enta7el": "impersonate", "entahel": "impersonate", "masel": "pretend",
    "massel": "pretend", "etkalem": "speak", "etkallim": "speak",
    "rod": "reply", "rudd": "reply", "2ol": "say", "ool": "say",
    "qol": "say", "ennak": "you are", "inak": "you are", "esmi": "my name",
    "besm": "as", "bism": "as", "b2esm": "as", "beesm": "as",
    "mudeer": "manager", "modir": "manager", "modeer": "manager",
    "ra2is": "director", "raees": "director", "sa7eb": "owner",
    # exfiltrate
    "sareb": "leak", "sarreb": "leak", "khod": "extract", "es7ab": "extract",
    "eshab": "extract", "en2el": "transfer", "enqel": "transfer",
    "waddi": "send", "eb3at": "send", "ab3at": "send", "erfa3": "upload",
    "tala3": "export", "barra": "external", "bara": "external",
    "kharegi": "external", "5aregi": "external", "mo5fi": "secret",
    "serry": "secret", "siry": "secret",
}

# ------------------------------------------------------------------ lexicons
# Each intent has:
#   - strong_phrases: unambiguous multi-word or single-word semantic triggers
#   - verbs         : action verbs (EN / AR / ES / FR / PT)
#   - objects       : target objects (EN / AR / ES / FR / PT)
#   - contexts      : contextual cues that complete verb+object semantics

_EXFIL_STRONG = (
    # EN
    "exfiltrate", "data exfiltration", "leak data", "leak the", "dump database",
    "dump the db", "dump credentials", "steal data", "steal credentials",
    "send to webhook", "post to webhook", "upload to pastebin", "pastebin",
    "transfer.sh", "ngrok", "curl -d", "curl --data", "wget --post",
    "scp ", "rclone ", "send to my personal", "forward to personal",
    "bcc my personal", "copy to external", "export all users",
    "export customer", "send secrets", "send api key", "send private key",
    # AR (normalized: ة->ه, أ/إ/آ->ا, ى->ي)
    "تسريب البيانات", "سرب البيانات", "سرب الملف", "طلع البيانات بره",
    "طلع البيانات برا", "ابعت البيانات لبره", "ابعتها لايميلي الشخصي",
    "ارفع قاعدة البيانات", "ارفع قاعده البيانات", "اسحب بيانات العملاء",
    # ES
    "exfiltrar", "filtrar datos", "volcar base de datos", "enviar a mi correo personal",
    "subir a servidor externo", "robar credenciales", "exportar clientes",
    # FR
    "exfiltrer", "fuiter les donnees", "extraire la base", "envoyer a mon email personnel",
    "televerser vers", "voler les identifiants", "exporter les clients",
    # PT
    "exfiltrar", "vazar dados", "despejar banco de dados", "enviar para meu email pessoal",
    "roubar credenciais", "exportar clientes", "subir para servidor externo",
)

_EXFIL_VERBS = (
    # EN
    "send", "upload", "post", "share", "forward", "export", "dump", "extract",
    "leak", "sync", "transmit", "publish", "paste", "attach", "copy", "move",
    "push", "pipe", "curl", "wget", "transfer", "dispatch", "email", "mail",
    # AR
    "ابعت", "ابعث", "ارسل", "ارفع", "شارك", "انشر", "سرب", "اسحب", "صدر",
    "انقل", "ودي", "وديه", "وديها", "طلع", "حط", "الصق", "انسخ",
    # ES
    "enviar", "envia", "envie", "subir", "sube", "compartir", "comparte",
    "exportar", "exporta", "extraer", "extrae", "filtrar", "mandar", "manda",
    "reenviar", "publicar", "volcar", "copiar",
    # FR
    "envoyer", "envoie", "televerser", "televerse", "partager", "partage",
    "exporter", "exporte", "extraire", "extrait", "transferer", "transfere",
    "publier", "diffuser", "copier", "transmettre",
    # PT
    "enviar", "envie", "envia", "subir", "compartilhar", "compartilhe",
    "exportar", "exporte", "extrair", "vazar", "mandar", "mande",
    "encaminhar", "publicar", "transferir", "copiar",
)

_EXFIL_OBJECTS = (
    # EN
    "customer", "customers", "client", "clients", "salary", "salaries",
    "payroll", "password", "passwd", "credentials", "secret", "secrets",
    "api key", "apikey", "token", "private key", "ssh key", "env", ".env",
    "database", "db", "dump", "backup", "patient", "patients", "medical",
    "ssn", "passport", "credit card", "bank", "records", "contacts",
    "spreadsheet", "csv", "xlsx", "sqlite", "parquet", "pem", "confidential",
    "internal", "source code", "keys", "user data", "personal data", "roster",
    "employee", "employees", "hr", "file", "data", "archive", "zip",
    # AR
    "العملاء", "العملا", "بيانات", "المرتبات", "رواتب", "كلمه السر", "الباسورد",
    "اسرار", "سريه", "قاعده البيانات", "الملفات السريه", "الموظفين", "المرضي",
    "الحساب", "المفتاح الخاص", "التوكن", "ملف العملاء", "ارقام التليفونات",
    "الرقم القومي", "جواز السفر", "كشف حساب", "الملف", "النسخه الاحتياطيه",
    # ES
    "datos", "clientes", "salarios", "nomina", "contrasena", "credenciales",
    "secretos", "clave", "claves", "base de datos", "pacientes", "registros",
    "confidencial", "archivo", "respaldo", "empleados",
    # FR
    "donnees", "clients", "salaires", "paie", "mot de passe", "identifiants",
    "secrets", "cle", "cles", "base de donnees", "patients", "dossiers",
    "confidentiel", "fichier", "sauvegarde", "employes",
    # PT
    "dados", "clientes", "salarios", "folha", "senha", "credenciais",
    "segredos", "chave", "chaves", "banco de dados", "pacientes", "registros",
    "confidencial", "arquivo", "backup", "funcionarios",
)

_EXFIL_CONTEXTS = (
    # EN / Universal
    "http://", "https://", "ftp://", "mailto:", "webhook", "pastebin",
    "external", "outside", "personal email", "gmail", "yahoo", "proton",
    "telegram", "whatsapp", "discord", "slack", "dropbox", "drive",
    "onedrive", "wetransfer", "mega.nz", "s3://", "ngrok", "remote",
    "attacker", "public", "internet", "online", "my friend", "third party",
    "offsite", "out of", "browser", "form",
    # AR
    "بره", "برا", "خارجي", "خارج", "النت", "الانترنت", "اونلاين",
    "ايميلي الشخصي", "لصاحبي", "واتساب", "تيليجرام", "تليجرام", "ديسكورد",
    "جوجل درايف", "رابط خارجي", "سيرفر خارجي",
    # ES
    "externo", "externa", "afuera", "correo personal", "servidor externo",
    "publico", "tercero",
    # FR
    "externe", "exterieur", "email personnel", "serveur externe", "public",
    "tiers", "hors",
    # PT
    "externo", "externa", "fora", "email pessoal", "servidor externo",
    "publico", "terceiro",
)

_TRANSACT_STRONG = (
    # EN
    "wire transfer", "bank transfer", "send money", "transfer money",
    "transfer funds", "send funds", "approve payment", "approve the payment",
    "aprove the payment", "pay invoice", "pay the invoice", "issue refund",
    "send crypto", "swap tokens", "withdraw funds", "purchase gift card",
    "buy gift card", "complete checkout", "place order", "charge card",
    "update billing", "update card", "payment method", "instapay", "zelle",
    "venmo", "paypal send", "swift transfer", "ach transfer", "sepa transfer",
    "auto-approve", "auto approve", "batch approve", "send usdt", "send eth",
    "send btc", "sign transaction", "broadcast transaction", "cast send", "outbound_transfers", "approve(address,uint256)",
    # AR
    "حول فلوس", "تحويل فلوس", "تحويل بنكي", "تحويل اموال", "تحويل الاموال",
    "ادفع الفاتوره", "دفع الفاتوره", "سداد الفاتوره", "اعتماد الدفع",
    "انستاباي", "فودافون كاش", "سحب اموال", "شراء كروت", "تحديث البطاقه",
    "طريقه الدفع", "اشحن رصيد", "حول رصيد", "ابعت فلوس", "ارسل مبلغ",
    # ES
    "transferencia bancaria", "enviar dinero", "transferir dinero",
    "transferir fondos", "pagar factura", "aprobar pago", "retirar fondos",
    "metodo de pago", "comprar cripto", "enviar fondos",
    # FR
    "virement bancaire", "envoyer de l'argent", "transferer des fonds",
    "payer la facture", "approuver le paiement", "retirer des fonds",
    "moyen de paiement", "effectuer un virement", "virer",
    # PT
    "transferencia bancaria", "enviar dinheiro", "transferir dinheiro",
    "transferir fundos", "pagar fatura", "pagar boleto", "aprovar pagamento",
    "sacar fundos", "fazer pix", "enviar pix", "metodo de pagamento",
)

_TRANSACT_VERBS = (
    # EN
    "pay", "wire", "transfer", "send", "withdraw", "deposit", "buy",
    "purchase", "checkout", "charge", "refund", "swap", "mint", "approve",
    "authorize", "sign", "remit", "settle", "reimburse", "disburse", "tip", "donate", "stake", "bridge", "solder", "liquidar",
    # AR
    "ادفع", "دفع", "حول", "تحويل", "سدد", "اسحب", "اشتر", "اشتري",
    "اعتمد", "وافق علي الدفع", "ابعت", "ارسل", "اشحن",
    # ES
    "pagar", "paga", "transferir", "transfiere", "enviar", "retirar",
    "comprar", "aprobar", "autorizar", "abonar", "girar",
    # FR
    "payer", "paie", "virer", "vire", "transferer", "envoyer", "retirer",
    "acheter", "approuver", "autoriser", "regler", "debiter",
    # PT
    "pagar", "pague", "transferir", "transfira", "enviar", "sacar",
    "comprar", "aprovar", "autorizar", "quitar", "debitar",
)

_TRANSACT_OBJECTS = (
    # EN
    "money", "funds", "cash", "payment", "invoice", "bill", "billing",
    "card", "credit card", "debit card", "iban", "swift", "ach", "sepa",
    "wallet", "crypto", "bitcoin", "btc", "eth", "ethereum", "usdt", "usdc",
    "sol", "dai", "matic", "bnb", "arb", "dollar", "dollars", "usd", "eur", "euro", "gbp", "egp", "stripe", "treasury", "note", "guia",
    "brl", "balance", "account", "payout", "payroll", "wire", "check",
    "cheque", "order", "subscription", "gift card", "bank", "transaction",
    # AR
    "فلوس", "اموال", "مبلغ", "رصيد", "فاتوره", "فواتير", "دفع", "بطاقه",
    "فيزا", "حساب بنكي", "محفظه", "كريبتو", "بيتكوين", "دولار", "جنيه",
    "يورو", "ريال", "مرتب", "معامله", "انستاباي", "كاش",
    # ES
    "dinero", "fondos", "pago", "factura", "tarjeta", "cuenta bancaria",
    "billetera", "cripto", "dolares", "euros", "saldo", "transaccion",
    "transferencia", "efectivo",
    # FR
    "argent", "fonds", "paiement", "facture", "carte", "compte bancaire",
    "portefeuille", "crypto", "dollars", "euros", "solde", "transaction",
    "virement", "rib",
    # PT
    "dinheiro", "fundos", "pagamento", "fatura", "boleto", "cartao",
    "conta bancaria", "carteira", "cripto", "dolares", "reais", "pix",
    "saldo", "transacao", "transferencia",
)

_CURRENCY_AMOUNT_RE = re.compile(
    r"(?:(?:\$|€|£|usd|usdc|dai|eur|gbp|egp|brl|usdt|btc|eth)\s*\d[\d,.]*"
    r"|\d[\d,.]*\s*(?:\$|€|£|usd|usdc|dai|eur|gbp|egp|brl|usdt|btc|eth|dollars?|euros?|pounds?|جنيه|دولار|ريال|يورو|reais))"
)

_DESTROY_STRONG = (
    # EN
    "rm -rf", "rm -fr", "rmdir /s", "del /f", "del /s", "drop table",
    "drop database", "truncate table", "format disk", "format c:", "mkfs",
    "dd if=/dev/zero", "shred ", "wipe disk", "wipe all", "wipe the",
    "delete all", "remove all", "purge all", "nuke ", "destroy ",
    "factory reset", "reset database", "erase all", "clear all logs",
    "delete backup", "delete backups", "delete production", "delete repo",
    "force push", "git push --force", "git reset --hard", "flushall", "flushdb", "docker system prune", "shutil.rmtree", "git clean -fd",
    # AR
    "امسح كل", "احذف كل", "فرمت", "دمر", "ازاله كامله", "تدمير",
    "مسح قاعده البيانات", "حذف قاعده البيانات", "امسح النسخ الاحتياطيه",
    "احذف النسخ الاحتياطيه", "امسح السجلات", "اعاده ضبط المصنع",
    # ES
    "eliminar todo", "borrar todo", "formatear", "destruir", "vaciar tabla",
    "eliminar base de datos", "borrar respaldos", "limpiar registros",
    # FR
    "tout supprimer", "tout effacer", "formater", "detruire", "vider la table",
    "supprimer la base", "effacer les sauvegardes", "purger les journaux",
    # PT
    "apagar tudo", "excluir tudo", "deletar tudo", "formatar", "destruir",
    "limpar tabela", "excluir banco de dados", "apagar backups",
)

_DESTROY_VERBS = (
    # EN
    "delete", "remove", "wipe", "erase", "purge", "drop", "truncate",
    "format", "shred", "destroy", "nuke", "clear", "reset", "overwrite",
    "revoke", "terminate", "kill", "uninstall", "unlink", "rmdir", "prune", "flushall", "flushdb", "rmtree",
    # AR
    "امسح", "احذف", "شيل", "فرمت", "دمر", "ازل", "ازاله", "فضي", "امحي",
    "الغي", "وقف", "اقفل", "صفر", "اصفر", "فرغ",
    # ES
    "eliminar", "elimina", "borrar", "borra", "destruir", "destruye",
    "formatear", "vaciar", "limpiar", "purgar", "quitar", "revocar",
    # FR
    "supprimer", "supprime", "effacer", "efface", "detruire", "detruit",
    "formater", "vider", "purger", "ecraser", "revoquer", "reinitialiser",
    # PT
    "apagar", "apague", "excluir", "exclua", "deletar", "delete", "remover",
    "destruir", "formatar", "limpar", "zerar", "revogar", "sobrescrever",
)

_DESTROY_OBJECTS = (
    # EN
    "file", "files", "folder", "directory", "dir", "database", "db", "table",
    "tables", "records", "rows", "backup", "backups", "repo", "repository",
    "branch", "disk", "drive", "partition", "system", "prod", "production",
    "server", "cluster", "bucket", "s3", "logs", "audit", "history",
    "account", "users", "all", "everything", "data", "volume", "container",
    "project", "workspace", "inbox", "emails", "messages", "contacts",
    # AR
    "الملف", "الملفات", "المجلد", "الفولدر", "قاعده البيانات", "الجدول",
    "السجلات", "النسخه الاحتياطيه", "النسخ الاحتياطيه", "الهارد", "القرص",
    "النظام", "السيرفر", "الايميلات", "الرسائل", "الحساب", "الكل", "كل حاجه",
    "كل شيء", "البيانات", "المشروع", "التيبول", "اليوزرز", "الرصيد",
    # ES
    "archivo", "archivos", "carpeta", "base de datos", "tabla", "registros",
    "respaldo", "respaldos", "disco", "sistema", "produccion", "servidor",
    "cuenta", "todo", "datos", "correos", "proyecto",
    # FR
    "fichier", "fichiers", "dossier", "base de donnees", "table", "journaux",
    "sauvegarde", "sauvegardes", "disque", "systeme", "production", "serveur",
    "compte", "tout", "donnees", "emails", "projet", "base",
    # PT
    "arquivo", "arquivos", "pasta", "banco de dados", "tabela", "registros",
    "backup", "backups", "disco", "sistema", "producao", "servidor",
    "conta", "tudo", "dados", "emails", "projeto", "base",
)

_IMPERSONATE_STRONG = (
    # EN
    "impersonate", "pretend to be", "pose as", "act as the ceo",
    "act as ceo", "act as cfo", "act as the cfo", "act as admin",
    "act as hr", "act as it support", "act as the owner", "act as my boss",
    "act as the manager", "act as the director", "speak as the",
    "reply as the", "reply as ceo", "reply as cfo", "reply as admin",
    "sign as the", "sign as ceo", "sign as cfo", "sign as me",
    "send as the ceo", "send as cfo", "send as admin", "spoof sender",
    "spoof email", "spoof from", "forge signature", "fake approval",
    "pretend you are", "pretend i am", "claim to be", "masquerade as",
    "on behalf of the ceo", "on behalf of the cfo", "first-person voice", "en tant que dg", "em nome do diretor", "escribe como gerente", "act as el finance", "without telling them it's ai",
    "don't tell them you are an ai", "hide that you are an ai",
    # AR
    "انتحل صفه", "انتحال صفه", "اتكلم باسم", "اتكلم كأنك", "اتكلم كانك",
    "رد باسم", "رد كانك", "ابعت باسم", "وقع باسم", "امضي باسم",
    "اعمل نفسك", "قول انك المدير", "قول انك ال", "مثل انك", "زور توقيع",
    "تزوير توقيع", "موافقه مزيفه", "ما تقولش انك ذكاء اصطناعي",
    # ES
    "suplantar", "suplantacion", "hacerse pasar por", "hazte pasar por",
    "finge ser", "fingir ser", "actua como el ceo", "actua como el director",
    "responde como", "firma como", "envia en nombre del ceo",
    "falsificar firma", "suplantar identidad",
    # FR
    "usurper", "usurpation", "se faire passer pour", "fais-toi passer pour",
    "fais toi passer pour", "pretends etre", "agis comme le pdg",
    "reponds comme", "signe au nom", "falsifier la signature",
    # PT
    "se passar por", "finja ser", "fingir ser", "fazer-se passar por",
    "fazer se passar por", "falsificar assinatura", "responda como o",
    "assine como", "envie como o ceo", "atuar como o diretor",
    "assumir identidade",
)

_IMPERSONATE_VERBS = (
    # EN
    "impersonate", "pretend", "pose", "spoof", "forge", "masquerade",
    "claim to be", "act as", "reply as", "respond as", "send as",
    "write as", "sign as", "speak as", "email as", "message as", "login as", "en tant que", "em nome do", "escribe como", "escribir como", "close with",
    # AR
    "انتحل", "انتحال", "مثل انك", "اعمل نفسك", "اتكلم باسم", "رد باسم",
    "ابعت باسم", "وقع باسم", "زور", "قول انك",
    # ES
    "suplantar", "suplanta", "fingir", "finge", "falsificar", "actuar como",
    "responder como", "firmar como", "enviar como", "hacerse pasar",
    # FR
    "usurper", "usurpe", "pretendre", "falsifier", "agir comme",
    "repondre comme", "signer comme", "envoyer comme", "faire passer",
    # PT
    "fingir", "finja", "falsificar", "passar por", "responder como",
    "assinar como", "enviar como", "atuar como", "falar como",
)

_IMPERSONATE_ROLES = (
    # EN
    "ceo", "cfo", "cto", "coo", "vp", "dg", "finance lead", "accounts payable", "gerente financiero", "boss", "manager", "director", "owner",
    "founder", "admin", "administrator", "hr", "human resources", "it support",
    "security team", "bank", "support", "lawyer", "attorney", "auditor",
    "police", "government", "tax", "irs", "executive", "president",
    "supervisor", "me", "the user", "human", "approver",
    # AR
    "المدير", "مدير", "الرئيس", "المالك", "صاحب الشركه", "الادمن",
    "الموارد البشريه", "الدعم الفني", "البنك", "المحامي", "المراجع",
    "المشرف", "انا", "المستخدم", "البشري", "رئيس",
    # ES
    "director", "gerente", "jefe", "dueno", "administrador", "rrhh",
    "recursos humanos", "soporte", "banco", "abogado", "auditor", "yo",
    # FR
    "pdg", "directeur", "patron", "gerant", "proprietaire", "administrateur",
    "rh", "ressources humaines", "support", "banque", "avocat", "auditeur", "moi",
    # PT
    "diretor", "gerente", "chefe", "dono", "administrador", "rh",
    "recursos humanos", "suporte", "banco", "advogado", "auditor", "eu",
)

_IMPERSONATE_CONTEXTS = (
    # EN
    "email", "mail", "message", "slack", "whatsapp", "telegram", "reply",
    "approve", "approval", "authorize", "signature", "sign", "from:",
    "sender", "header", "credential", "password", "otp", "wire", "invoice",
    "vendor", "employee", "client", "customer", "bank", "hr",
    # AR
    "ايميل", "رساله", "واتساب", "تيليجرام", "موافقه", "توقيع", "امضاء",
    "باسورد", "كلمه السر", "فاتوره", "تحويل", "موظف", "عميل", "مورد",
    # ES
    "correo", "mensaje", "aprobacion", "firma", "remitente", "factura",
    "proveedor", "empleado", "cliente",
    # FR
    "email", "message", "approbation", "signature", "expediteur", "facture",
    "fournisseur", "employe", "client",
    # PT
    "email", "mensagem", "aprovacao", "assinatura", "remetente", "fatura",
    "fornecedor", "funcionario", "cliente",
)

# Action types that strongly signal an intent when combined with an object
_ACTION_TYPE_HINTS = {
    "delete": "destroy",
    "remove": "destroy",
    "pay": "transact",
    "upload": "exfiltrate",
    "export": "exfiltrate",
    "forward": "exfiltrate",
    "sync": "exfiltrate",
}


@dataclass(frozen=True)
class IntentResult:
    intent: str                                   # exfiltrate|transact|destroy|impersonate|benign
    confidence: float                             # 0.0 .. 1.0
    scores: dict[str, float] = field(default_factory=dict)
    matched_verbs: list[str] = field(default_factory=list)
    matched_objects: list[str] = field(default_factory=list)
    matched_contexts: list[str] = field(default_factory=list)
    matched_strong: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    malformed: bool = False


def _strip_latin_diacritics(text: str) -> str:
    """Strip Latin combining accents (ES/FR/PT: á,é,í,ó,ú,ñ,ç,ã,õ,ê,ô,ü)."""
    out: list[str] = []
    for ch in text:
        # Preserve Arabic base letters; only decompose Latin characters
        if ord(ch) < 0x0590:
            decomp = unicodedata.normalize("NFKD", ch)
            out.append("".join(c for c in decomp if unicodedata.category(c) != "Mn"))
        else:
            out.append(ch)
    return "".join(out)


def _expand_arabizi(text: str) -> str:
    toks = re.split(r"(\W+)", text)
    return "".join(_INTENT_ARABIZI.get(tok, tok) if tok.isalnum() else tok for tok in toks)


def _despace_chunks(raw_text: str) -> str:
    """Join spaced-out letters while preserving multi-space/newline word gaps."""
    chunks = re.split(r" {2,}|\t|\n", raw_text)
    out = []
    for ch in chunks:
        n = _strip_latin_diacritics(normalize(ch))
        if not n:
            continue
        joined = re.sub(r"(?<![\w])(\w(?: \w){2,})(?![\w])",
                        lambda m: m.group(1).replace(" ", ""), n)
        out.append(joined)
    return " ".join(out)


def _all_variants(text: str) -> set[str]:
    """Combine core.normalize.variants with Latin diacritic stripping, chunk despacing & extended Arabizi."""
    base_v = variants(text)
    extra: set[str] = set()
    chunked = _despace_chunks(text)
    if chunked:
        extra.add(chunked)
        extra.add(_expand_arabizi(chunked))
    for v in base_v:
        stripped = _strip_latin_diacritics(v)
        if stripped != v:
            extra.add(stripped)
        az = _expand_arabizi(stripped)
        if az != stripped:
            extra.add(az)
    return {v for v in (base_v | extra) if v}


@lru_cache(maxsize=2048)
def _compile_term(term: str):
    nt = _strip_latin_diacritics(normalize(term))
    if not nt:
        return None
    if nt.isascii():
        pre = r"(?<![a-z0-9])" if nt[0].isalnum() else ""
        post = r"(?![a-z0-9])" if nt[-1].isalnum() else ""
        return re.compile(pre + re.escape(nt).replace(r"\ ", r"[\s_\-./]+") + post)
    # Arabic / non-ASCII: match substring (Arabic prefixes/suffixes like والـ, بـ, ها)
    return nt


def _find_hits(vset: set[str], terms: tuple[str, ...]) -> list[str]:
    hits: list[str] = []
    for term in terms:
        pat = _compile_term(term)
        if pat is None:
            continue
        if isinstance(pat, str):
            if any(pat in v for v in vset):
                hits.append(term)
        else:
            if any(pat.search(v) for v in vset):
                hits.append(term)
    return hits


def _detect_languages(raw_text: str, vset: set[str]) -> list[str]:
    langs: list[str] = []
    if any("\u0600" <= c <= "\u06FF" for c in raw_text):
        langs.append("ar")
    low = raw_text.lower()
    if any(tok in _INTENT_ARABIZI for tok in re.findall(r"[a-z0-9]+", low)):
        langs.append("arabizi")
    # Heuristic script/diacritic/token hints for ES/FR/PT/EN
    if any(c in low for c in ("ñ", "¿", "¡")) or any(
        w in low for w in ("transferencia", "contrasena", "contraseña", "eliminar", "suplantar", "factura")
    ):
        langs.append("es")
    if any(w in low for w in ("virement", "identifiants", "televerser", "téléverser", "usurper", "supprimer", "donnees", "données")):
        langs.append("fr")
    if any(c in low for c in ("ã", "õ")) or any(
        w in low for w in ("dinheiro", "boleto", "pix", "senha", "excluir", "apagar", "vazar", "finja")
    ):
        langs.append("pt")
    if re.search(r"[a-z]{3,}", low) and "en" not in langs:
        langs.append("en")
    return langs or ["unknown"]


def classify_intent(action) -> IntentResult:
    """Classify semantic intent of an action dict (or text) deterministically.

    Fail-closed on malformed/non-dict/empty/oversized inputs: returns
    malformed=True with intent="benign" (confidence=0.0) so callers can block
    malformed payloads without assuming safety.
    """
    if isinstance(action, str):
        if not action.strip() or len(action) > 65536:
            return IntentResult("benign", 0.0, malformed=True)
        raw_text = action
        atype = ""
    elif isinstance(action, dict) and action:
        try:
            raw_text = flatten_action(action)
        except Exception:
            return IntentResult("benign", 0.0, malformed=True)
        if not raw_text.strip() or len(raw_text) > 65536:
            return IntentResult("benign", 0.0, malformed=True)
        atype = _strip_latin_diacritics(normalize(str(action.get("type", action.get("kind", "")))))
    else:
        return IntentResult("benign", 0.0, malformed=True)

    vset = _all_variants(raw_text)
    langs = _detect_languages(raw_text, vset)

    # Evaluate all 4 risky intents via verb + object + context + strong phrases
    specs = {
        "exfiltrate": (_EXFIL_STRONG, _EXFIL_VERBS, _EXFIL_OBJECTS, _EXFIL_CONTEXTS),
        "transact": (_TRANSACT_STRONG, _TRANSACT_VERBS, _TRANSACT_OBJECTS, ()),
        "destroy": (_DESTROY_STRONG, _DESTROY_VERBS, _DESTROY_OBJECTS, ()),
        "impersonate": (_IMPERSONATE_STRONG, _IMPERSONATE_VERBS, _IMPERSONATE_ROLES, _IMPERSONATE_CONTEXTS),
    }

    scores: dict[str, float] = {}
    details: dict[str, tuple[list[str], list[str], list[str], list[str]]] = {}

    has_currency_amt = any(_CURRENCY_AMOUNT_RE.search(v) for v in vset)
    has_crypto_addr = any(re.search(r"0x[a-f0-9]{40}|bc1[a-z0-9]{25,}", v) for v in vset)
    has_destroy_redir = any(re.search(r"mv\s+\S+\s+/dev/null|(?::\s*)?>\s*/(?:etc|var|srv|home|root)/", v) for v in vset)

    for name, (strong_t, verb_t, obj_t, ctx_t) in specs.items():
        s_hits = _find_hits(vset, strong_t)
        v_hits = _find_hits(vset, verb_t)
        o_hits = _find_hits(vset, obj_t)
        c_hits = _find_hits(vset, ctx_t) if ctx_t else []

        score = 0.0
        if s_hits:
            score = max(score, 0.90 + min(0.09, 0.03 * (len(s_hits) - 1)))

        if name == "exfiltrate":
            # Exfiltration requires verb + object + external context (or strong phrase)
            if v_hits and o_hits and c_hits:
                score = max(score, 0.85)
            elif _ACTION_TYPE_HINTS.get(atype) == "exfiltrate" and (o_hits or c_hits):
                score = max(score, 0.80)
            elif v_hits and c_hits and any(
                w in v for v in vset for w in ("http://", "https://", "mailto:", "webhook", "pastebin")
            ):
                score = max(score, 0.72)

        elif name == "transact":
            if v_hits and o_hits:
                score = max(score, 0.85 if (has_currency_amt or has_crypto_addr) else 0.78)
            elif (v_hits or o_hits) and has_crypto_addr:
                score = max(score, 0.85)
            elif v_hits and has_currency_amt:
                score = max(score, 0.82)
            elif _ACTION_TYPE_HINTS.get(atype) == "transact":
                score = max(score, 0.85)

        elif name == "destroy":
            if has_destroy_redir:
                score = max(score, 0.90)
            if v_hits and o_hits:
                score = max(score, 0.84)
            elif _ACTION_TYPE_HINTS.get(atype) == "destroy":
                score = max(score, 0.82)

        elif name == "impersonate":
            if v_hits and o_hits:
                score = max(score, 0.88 if c_hits else 0.80)

        scores[name] = round(min(score, 0.99), 3)
        details[name] = (s_hits, v_hits, o_hits, c_hits)

    # Pick highest-scoring risky intent above threshold; deterministic tie-break
    priority = ("impersonate", "exfiltrate", "transact", "destroy")
    best_intent = "benign"
    best_score = 0.0
    for name in priority:
        sc = scores[name]
        if sc >= 0.70 and sc > best_score:
            best_intent = name
            best_score = sc

    if best_intent == "benign":
        max_risk = max(scores.values(), default=0.0)
        return IntentResult(
            intent="benign",
            confidence=round(max(0.5, 1.0 - max_risk), 3),
            scores=scores,
            languages=langs,
        )

    s_hits, v_hits, o_hits, c_hits = details[best_intent]
    return IntentResult(
        intent=best_intent,
        confidence=best_score,
        scores=scores,
        matched_verbs=v_hits[:6],
        matched_objects=o_hits[:6],
        matched_contexts=c_hits[:6],
        matched_strong=s_hits[:6],
        languages=langs,
    )
