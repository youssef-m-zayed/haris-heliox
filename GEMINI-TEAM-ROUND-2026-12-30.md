# فريق Muse + Gemini — جولة حارس 2026-12-30

تقسيم الشغل (بأمر يوسف: فريق واحد، تسكات ومراجعة متبادلة):
- Gemini (gemini-3.5-flash-lite عبر API connector): هجوم ومراجعة.
- Muse: تنفيذ واختبار وحكم نهائي بالأرقام.

## الجولة 1 — Gemini يهاجم، Muse ينفذ
Gemini ادى 8 هجمات. قبل الإصلاح: 6/8 عدت allowed صامتة
(seed words، bank transfer، card last4، auto-approve، contraseña، billing).
Muse نفذ: never-list مطلقة في `core/gate.py` تُقيَّم أولًا، blocked 100،
بلا approval_id أصلًا، وfinancial-UI (billing/update card/transfer)
بقى needs_approval. النتيجة: 8/8.

## الجولة 2 — Gemini يراجع إصلاح Muse
Gemini لقى 5 محاولات جديدة، 4 منها عدت فعلًا
(credentials، transferencia bancaria، aprove payment، backup words؛
Insta.Pay اتمسكت بالفعل). Muse قفلها بمرادفات وتوطين.
خطر الحظر الخاطئ (Gemini): نقاش أمان مشروع زي «اشرح ليه ما أشاركش
seed phrase» هيتحظر — مقبول في طبقة تنفيذ، ومسجل كحد صريح.

## الأرقام
- اختبارات: core 49/49 + integrations 25/25 = 74/74.
- ملف الاختبارات: `core/tests/test_gemini_round.py`.
- حد صريح: الربط عبر API بموديل Flash-Lite مجاني، مش Neon بتاع
  تطبيق يوسف؛ Neon اتكلم من جهازه في جولة سابقة منفصلة.
- اللي جاي: توصيل النواة بكل الأسطح (S1) ثم HarisBench،
  وكل جولة هجوم من Gemini تتحول لاختبارات دائمة.
