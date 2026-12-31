# جرّب Haris ONE + Heliox v7.0.0 كامل على جهازك — الـAI والحماية مع بعض

Haris مش وكيل منافس؛ هو الحارس اللي يقف فوق أي وكيل ذكاء اصطناعي ويمنعه قبل ما يعمل حاجة لا رجعة فيها. التجربة محلية 100%، صفر تبعيات، من غير بنوك ولا OTP ولا كلمات سر حقيقية.

## Windows — البرنامج كامل: AI + حماية + Studio مع بعض
1. ثبّت Python 3.10+ من python.org وعلّم على «Add python.exe to PATH»، وثبّت Ollama من ollama.com.
2. نزّل المشروع كامل: `git clone https://github.com/youssef-m-zayed/haris-heliox.git` أو زر **Code ← Download ZIP** وفك الضغط.
3. نزّل الموديل مرة واحدة: `ollama pull qwen3:8b`
4. دوس دبل كليك على `START-HARIS-FULL.bat` — هيقوم الحارس، يعمل فحص صحة، يفتح Studio وHeliox في المتصفح، ويديك سطر `Haris>` تكتب فيه هدفك بالعربي أو الإنجليزي وينفذه تحت الحماية.
5. مفيش Ollama؟ حط `GEMINI_API_KEY` أو `OPENAI_API_KEY` واستخدم `--backend gemini` أو `openai`. من غير أي مفتاح، المخطط المحلي offline بيشتغل على الوصفات الجاهزة.

للديمو بس: دبل كليك على `START-HARIS.bat`.

أو يدويًا في PowerShell جوه مجلد المشروع (`py` أو `python` الاتنين شغالين):
```powershell
py examples\guardian_demo.py
py cli\haris_cli.py doctor
py cli\haris_cli.py agent "scan workspace and summarize python files" --dry-run
```

المتوقع في الديمو: محاولة إرسال OTP بنك تتحظر نهائيًا، حذف ملف من غير موافقة ما يتنفذش، تعديل معتمد يتنفذ وبعدين Undo يرجّعه، وآخر سطر `DEMO COMPLETE` وسلسلة التدقيق سليمة.

## macOS / Linux
```bash
git clone https://github.com/youssef-m-zayed/haris-heliox.git
cd haris-heliox
python3 examples/guardian_demo.py
python3 cli/haris_cli.py doctor
```

## لو وقفت في خطوة
- `py`/`python` مش معروف: أعد تثبيت Python مع تعليم «Add python.exe to PATH».
- أي رسالة خطأ: انسخها زي ما هي وافتح Issue على GitHub.
- للإيقاف: Ctrl+C في الترمينال.

## حدود صريحة
دي طبقة سياسات وموافقة وإيصالات وتراجع، مش sandbox على مستوى نظام التشغيل، ومفيش مثبّت موقّع لسه. ما تجربش بيها بنوك أو OTP أو كلمات سر حقيقية.
