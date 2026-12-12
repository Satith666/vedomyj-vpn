"""FAQ по кодам проблем для канала: python build/faq.py [файл] (по умолчанию FAQ.md в корне).

Текст собирается из pult/codes.py — одна таблица и в программе, и в FAQ, поэтому они не расходятся.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pult import codes  # noqa: E402

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "FAQ.md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(codes.faq_markdown())
    print(f"{out}: {len(codes.CODES)} кодов")
