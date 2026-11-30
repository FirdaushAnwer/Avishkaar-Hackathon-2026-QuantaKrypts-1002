from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from shared.llm import LLMError, chat_completion, get_llm_config


def main() -> int:
    try:
        cfg = get_llm_config()
        print(f"Provider: {cfg.provider}")
        print(f"Base URL: {cfg.base_url}")
        print(f"Model:    {cfg.model}")
        reply = chat_completion(
            messages=[
                {"role": "user", "content": "Say hello in one short sentence."}
            ],
            temperature=0.0,
            timeout=180.0,
            config=cfg,
        )
        print(f"Reply:    {reply.strip()}")
        return 0
    except LLMError as exc:
        print(f"Model check failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
