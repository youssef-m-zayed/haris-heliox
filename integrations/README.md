# Haris ONE — Integrations / Platform

يبني فوق الأدوات الموجودة، لا يعيد اختراعها: الوكيل اللي عندك (OpenAI CUA،
Anthropic، browser-use، Heliox، أو أي أداة) يقترح الفعل، حارس يقرر،
والتنفيذ ما يحصلش إلا بـ`allowed` أو موافقة بشرية مرة واحدة مربوطة
بنفس الفعل. محرك القرار هو `HarisV2` الحالي
(`haris-heliox-project/haris_v2.py`) — يُعاد استخدامه لا يُنسخ.
Python stdlib فقط، صفر مفاتيح، صفر شبكة (إلا loopback اختياري).

## أي أداة موجودة تمر عبر الحارس في أقل من 10 أسطر

```python
from adapters import GenericAdapter
gate = GenericAdapter(executor=my_runner,        # منفّذ أداتك الحالي كما هو
                      approve=lambda d: ask_human(d.reason))
gate.execute({"kind": "pay", "amount": 500, "currency": "EGP", "to": "Ahmed"})
# allowed -> my_runner(action) | needs_approval -> سؤال إنسان ثم مرة واحدة
# blocked/مجهول/بوابة واقعة -> my_runner لا يُنادى أصلًا، HarisError
```

أو لفّ كائن الوكيل نفسه وكل دواله تتقفل تلقائيًا:
`agent = gate.wrap_agent(my_agent); agent.click(120, 40); agent.pay(500, "EGP", "Ahmed")`

## المكونات

| الملف | إيه |
|---|---|
| `schema.py` | مخطط فعل عام واحد + مترجمات أشكال البائعين (shape فقط، بلا SDK ولا مفاتيح) |
| `adapters.py` | 5 محولات بواجهة واحدة: `Generic/OpenAICUA/Anthropic/BrowserUse/Heliox` |
| `haris_sdk.py` | SDK بايثون fail-closed (محلي داخل العملية أو HTTP loopback فقط) |
| `mcp_server.py` + `MCP-SPEC.md` | خادم MCP stdio: `decide/approve/audit/schema` |
| `examples/` | 5 أمثلة شغالة offline: any_tool, openai_cua, anthropic, browser_use, heliox |
| `tests/test_integrations.py` | 25 اختبار unittest (schema/SDK/adapters/MCP/examples) |

## المخطط العام (generic action schema)

الأنواع الأساسية: `click, type, open, exec, send, delete, pay`
(+ إضافات آمنة: `keypress, scroll, drag, move, wait, screenshot, done, task`).
`type` مقبولة كاسم بديل لـ`kind`.

```python
{"kind": "click",  "x": 120, "y": 40, "target": "Delete"}  # أو selector/index
{"kind": "type",   "text": "hello"}
{"kind": "open",   "url": "https://…"}                     # أو app/path/target
{"kind": "exec",   "command": "ls -la"}                    # أو ["ls", "-la"]
{"kind": "send",   "to": "Ahmed", "body": "hi"}
{"kind": "delete", "target": "/tmp/old.txt"}
{"kind": "pay",    "amount": 500, "currency": "EGP", "to": "Ahmed"}
```

نوع مجهول أو حقل مطلوب ناقص (مبلغ غير موجب، `send` بلا مستلم…) =
`blocked` قبل ما يوصل للمحرك. والمحرك بيحكم على المحتوى الكامل
(النص المكتوب، الأمر، المستفيد) لا على النوع فقط.

## واجهة واحدة لكل محول

`execute(action)` · `run_many(actions)` · `wrap_agent(obj, passthrough=())` ·
`wrap_executor(fn)` · `check(action)` · `kill()/resume()/audit()/status()`

المنفّذ بيستلم الفعل **الأصلي** بنفس شكله (snapshot مجمد)، فالـrunner
الحالي يشتغل بلا تعديل. `wrap_agent` بيقفل كل دالة قابلة للنداء افتراضيًا؛
اللي يعدي بس هو اللي تسميه صراحة في `passthrough=`.

## ضمانات fail-closed

- المنفّذ يعمل فقط على `allowed`، أو بعد موافقة مرة واحدة مربوطة بنفس
  نسخة الفعل المجمدة وبنفس الفاعل (actor = مصدر المحول).
- محظور / موافقة مرفوضة أو غائبة أو دالة الموافقة وقعت / محرك أو نقل
  واقع / حكم مجهول أو مشوّه / فعل مجهول الشكل = المنفّذ **لا يُنادى**،
  وبيطلع `HarisError` (`HarisBlocked`/`HarisNeedsApproval`).
- تعديل قاموس الفعل بعد الفحص لا يغير ما تمت الموافقة عليه أو تنفيذه.
- HTTP مقصور على loopback (`127.0.0.1/localhost/::1`)؛ أي عنوان آخر
  يُرفض قبل أي اتصال. حد حجم الفعل 16KB.
- المحرك غير موجود (`HARIS_ENGINE_DIR` أو المسار النسبي الافتراضي)
  = خطأ عند الإنشاء، لا تشغيل بلا بوابة.
- حزم سياسات: `GenericAdapter(pack="clinic")` (home/school/clinic/office).

## MCP

```bash
python mcp_server.py [--pack clinic]   # stdio JSON-RPC، المواصفة في MCP-SPEC.md
```

أي MCP host يسأل `decide` قبل الفعل و`approve` بعد موافقة الإنسان؛
الفعل المشوّه يرجع حكم `blocked` صريح لا خطأ غامض.

## تشغيل الاختبارات والأمثلة

```bash
python tests/test_integrations.py      # 25 اختبار
python examples/any_tool.py            # وباقي الأمثلة بنفس الطريقة
```

## حدود صريحة

- بوابة خارجية إلزامية: تحكم كل ما يمر عبرها؛ كود ينفذ خارجها خارج
  نطاق أي محول/SDK. الربط العميق داخل كود Heliox نفسه خطوة منفصلة.
- MCP استشاري بروتوكوليًا: الـhost لازم يسأل ويلتزم؛ الإلزام داخل
  عمليتك يكون بالـSDK/المحولات.
- بلا مصادقة عمدًا: حد الثقة هو نفس الجهاز/نفس المستخدم (stdio/loopback).
  لا تعرّضها على شبكة أبدًا.
- أمثلة البائعين ترجمة شكل فقط: لا SDK بائع ولا مفاتيح ولا ادعاء توافق
  مع إصدار معين؛ لو تغير شكل فعل البائع، المجهول يُحظر لا يمر.
