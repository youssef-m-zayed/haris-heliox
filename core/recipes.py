# SPDX-License-Identifier: MIT
"""Haris ONE Built-in High-Value Real-World Recipes (v1.0 — AR + Egyptian AR + EN).

6 everyday autonomous workflows that deliver immediate real user value out of
the box — zero API key required ($0/mo offline deterministic routing), with
Haris ONE's Guardian & 1-Click Undo working silently underneath:
  1. organize_folder  — Sort messy folder by type or date (dry-run preview + Undo)
  2. find_duplicates  — SHA-256 duplicate finder + reclaimable space calculation
  3. research_webpage — SSRF-safe webpage extraction (title, headings, links, tables, brief)
  4. audit_repo       — Codebase stats, tech stack, TODO/FIXME extractor + Markdown report
  5. adb_quick_action — Android phone device list, screenshot, or safe app launch
  6. daily_digest     — Recent modified workspace files + saved daily Markdown note
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from core.normalize import normalize

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_HOURS_RE = re.compile(r"(?:last|اخر|خلال)\s+(\d{1,3})\s*(?:h|hr|hrs|hours|ساعه|ساعات)", re.IGNORECASE)

_ADB_APP_ALIASES: dict[str, str] = {
    "youtube": "com.google.android.youtube",
    "يوتيوب": "com.google.android.youtube",
    "chrome": "com.android.chrome",
    "كروم": "com.android.chrome",
    "maps": "com.google.android.apps.maps",
    "خرايط": "com.google.android.apps.maps",
    "جوجل مابس": "com.google.android.apps.maps",
    "camera": "com.android.camera",
    "كاميرا": "com.android.camera",
    "calendar": "com.android.calendar",
    "تقويم": "com.android.calendar",
    "calculator": "com.android.calculator",
    "حاسبه": "com.android.calculator",
    "clock": "com.android.deskclock",
    "ساعه": "com.android.deskclock",
    "spotify": "com.spotify.music",
    "سبوتيفاي": "com.spotify.music",
}

_DRY_RUN_RE = re.compile(
    r"\b(dry[\s\-]?run|preview)\b|(معاينه|جرب الاول|وريني قبل|من غير ما تنفذ|بدون تنفيذ)",
    re.IGNORECASE,
)


def detect_language(goal: str) -> str:
    has_ar = any("\u0600" <= ch <= "\u06ff" for ch in goal)
    has_en = any("a" <= ch.lower() <= "z" for ch in goal)
    if has_ar and has_en:
        return "mixed"
    return "ar" if has_ar else "en"


@dataclass(frozen=True)
class RecipeSpec:
    recipe_id: str
    title_en: str
    title_ar: str
    description_en: str
    description_ar: str
    example_en: str
    example_ar: str
    patterns: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class RecipeMatch:
    recipe_id: str
    confidence: float
    params: dict[str, Any]
    language: str


RECIPES: dict[str, RecipeSpec] = {
    "organize_folder": RecipeSpec(
        recipe_id="organize_folder",
        title_en="Organize Folder (1-Click Undo)",
        title_ar="تنظيم المجلد (مع تراجع بضغطة واحدة)",
        description_en="Sort messy files into clean category or YYYY-MM date folders with dry-run preview and full SHA-256 Undo.",
        description_ar="ترتيب الملفات تلقائياً حسب النوع أو التاريخ مع معاينة قبل التنفيذ وتراجع كامل بضغطة واحدة.",
        example_en="Organize my folder by type",
        example_ar="رتب ملفات المجلد حسب النوع",
        patterns=(
            re.compile(r"\b(organize|sort|tidy|clean\s*up)\b.*\b(folder|dir|directory|downloads|desktop|files)\b", re.I),
            re.compile(r"(رتب|نظم|نظف|روق|لم).*(مجلد|فولدر|ملفات|تنزيلات|داونلود|ديسكتوب|سطح المكتب)"),
        ),
    ),
    "find_duplicates": RecipeSpec(
        recipe_id="find_duplicates",
        title_en="Find Duplicate Files (SHA-256)",
        title_ar="اكتشاف الملفات المكررة وحساب المساحة",
        description_en="Detect exact byte-identical duplicate files using chunked SHA-256 and compute reclaimable disk space.",
        description_ar="فحص الملفات المكررة بدقة SHA-256 وحساب المساحة اللي تقدر توفرها بدون حذف تلقائي.",
        example_en="Find duplicate files in workspace",
        example_ar="دور على الملفات المكررة واحسب المساحة",
        patterns=(
            re.compile(r"\b(find|detect|scan|check|report)\b.*\b(duplicate|duplicates|dupes)\b", re.I),
            re.compile(r"(دور|ابحث|اكتشف|طلع|شوف|فحص|تقرير).*(مكرر|مكرره|مكررين|نسخ مكرره|متكرر)"),
        ),
    ),
    "research_webpage": RecipeSpec(
        recipe_id="research_webpage",
        title_en="Webpage Research & Data Extractor",
        title_ar="استخراج وتلخيص بيانات أي موقع",
        description_en="Fetch any webpage safely (SSRF-proof), extract title, headings, links, tables, and a clean brief.",
        description_ar="سحب محتوى أي صفحة ويب بأمان واستخراج العناوين والروابط والجداول في ملخص منظم.",
        example_en="Research and extract https://example.com",
        example_ar="لخص واستخرج بيانات https://example.com",
        patterns=(
            re.compile(r"\b(research|extract|scrape|summarize|brief|read|fetch)\b.*https?://", re.I),
            re.compile(r"(لخص|استخرج|اقرا|ابحث|اعمل تقرير|هات بيانات|اسحب).*https?://"),
        ),
    ),
    "audit_repo": RecipeSpec(
        recipe_id="audit_repo",
        title_en="Codebase & Project Audit",
        title_ar="تحليل مشروع الكود واستخراج TODOs",
        description_en="Scan project files, detect tech stack, count lines of code, extract TODO/FIXME items, and save a Markdown report.",
        description_ar="فحص المشروع البرمجي، كشف التقنيات، عدّ السطور، واستخراج كل مهام TODO/FIXME في تقرير Markdown.",
        example_en="Audit this codebase and extract TODOs",
        example_ar="راجع وحلل المشروع وطلع تقرير TODOs",
        patterns=(
            re.compile(r"\b(audit|analyze|inspect|scan|review)\b.*\b(repo|repository|codebase|project|code|todo|todos)\b", re.I),
            re.compile(r"(راجع|افحص|حلل|فحص|مراجعه|تقرير).*(مشروع|ريبو|كود|سورس|برمجي|todo)"),
        ),
    ),
    "adb_quick_action": RecipeSpec(
        recipe_id="adb_quick_action",
        title_en="Android Phone Quick Action (ADB)",
        title_ar="التحكم السريع في موبايل أندرويد",
        description_en="List connected Android devices, take a PNG screenshot, or launch safe apps via argv-only ADB.",
        description_ar="عرض أجهزة الأندرويد المتصلة، أخذ لقطة شاشة، أو تشغيل تطبيقات آمنة مباشرة من الكمبيوتر.",
        example_en="Take a screenshot on my Android phone",
        example_ar="خد سكرينشوت من الموبايل الأندرويد",
        patterns=(
            re.compile(r"\b(adb|android|phone)\b.*\b(devices?|list|screenshot|screencap|open|launch)\b", re.I),
            re.compile(r"(موبايل|تليفون|فون|اندرويد|adb).*(متصل|اجهزه|سكرين|اسكرين|لقطه|صور|افتح|شغل)"),
        ),
    ),
    "daily_digest": RecipeSpec(
        recipe_id="daily_digest",
        title_en="Daily Workspace Digest",
        title_ar="الملخص اليومي لملفات الشغل",
        description_en="Collect recently modified workspace files over the last 24h (or custom window) and write a daily Markdown brief.",
        description_ar="تجميع كل الملفات اللي عدلتها النهارده (أو آخر 48 ساعة) وكتابة ملخص يومي مرتب في ملف Markdown.",
        example_en="Create my daily workspace digest",
        example_ar="اعمل ملخص يومي لملفات الشغل النهارده",
        patterns=(
            re.compile(r"\b(daily|workspace|recent)\b.*\b(digest|summary|brief|recap|files)\b", re.I),
            re.compile(r"(ملخص|تقرير|موجز).*(يومي|النهارده|اليوم|شغل|ملفات|حديثه|مساحه العمل)"),
        ),
    ),
}


def list_recipes() -> list[dict[str, str]]:
    return [
        {
            "recipe_id": r.recipe_id,
            "title_en": r.title_en,
            "title_ar": r.title_ar,
            "description_en": r.description_en,
            "description_ar": r.description_ar,
            "example_en": r.example_en,
            "example_ar": r.example_ar,
        }
        for r in RECIPES.values()
    ]


def match_recipe(goal: str) -> RecipeMatch | None:
    if not isinstance(goal, str) or not goal.strip():
        return None
    norm = normalize(goal)
    lang = detect_language(goal)
    dry_run = bool(_DRY_RUN_RE.search(norm))

    for recipe_id, spec in RECIPES.items():
        if any(p.search(norm) or p.search(goal) for p in spec.patterns):
            params: dict[str, Any] = {"dry_run": dry_run}
            if recipe_id == "organize_folder":
                params["mode"] = "date" if re.search(r"\b(date|month|year)\b|(تاريخ|شهر|سنه)", norm) else "type"
                params["rel_dir"] = "."
            elif recipe_id == "find_duplicates":
                params["rel_dir"] = "."
            elif recipe_id == "research_webpage":
                m = _URL_RE.search(goal)
                if m:
                    params["url"] = m.group(0).rstrip(".,;:!?)]}>")
            elif recipe_id == "audit_repo":
                params["rel_dir"] = "."
                params["write_report"] = bool(re.search(r"\b(report|markdown|md|save)\b|(تقرير|احفظ|ملف)", norm))
            elif recipe_id == "adb_quick_action":
                if re.search(r"\b(screenshot|screencap)\b|(سكرين|اسكرين|لقطه|صور)", norm):
                    params["adb_op"] = "screencap"
                elif re.search(r"\b(open|launch)\b|(افتح|شغل)", norm):
                    params["adb_op"] = "launch_app"
                    for alias, pkg in _ADB_APP_ALIASES.items():
                        if alias in norm:
                            params["package"] = pkg
                            break
                else:
                    params["adb_op"] = "list_devices"
            elif recipe_id == "daily_digest":
                mh = _HOURS_RE.search(norm)
                params["hours"] = float(mh.group(1)) if mh else (168.0 if ("week" in norm or "اسبوع" in norm) else 24.0)
                params["write_report"] = True
            return RecipeMatch(recipe_id=recipe_id, confidence=0.95, params=params, language=lang)
    return None
