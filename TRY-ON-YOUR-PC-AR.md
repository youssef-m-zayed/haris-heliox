# جرّب Haris ONE v5.0.0 على جهازك — الحارس فوق أي وكيل

Haris مش وكيل منافس؛ هو الحارس اللي يقف فوق أي وكيل ذكاء اصطناعي ويمنعه قبل ما يعمل حاجة لا رجعة فيها. التجربة محلية 100%، صفر تبعيات، من غير بنوك ولا OTP ولا كلمات سر حقيقية.

## Windows — أسرع طريق (أقل من 3 دقائق)
1. ثبّت Python 3.10+ من python.org وعلّم على «Add python.exe to PATH».
2. نزّل المشروع: `git clone https://github.com/youssef-m-zayed/haris-heliox.git` أو زر **Code ← Download ZIP** من GitHub وفك الضغط.
3. دوس دبل كليك على `START-HARIS.bat` — هيشغّل ديمو الحارس وفحص الصحة.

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
