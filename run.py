# -*- coding: utf-8 -*-
"""바로 실행용 진입 스크립트 (python 실행.py)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from app.main import main  # noqa: E402

if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    sys.exit(main())
