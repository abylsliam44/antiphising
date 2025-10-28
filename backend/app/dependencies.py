from __future__ import annotations

from app.services.rate_limit import rate_limiter

# Example dependencies
rl_scan = rate_limiter(limit=10, window_seconds=60)
rl_chat = rate_limiter(limit=5, window_seconds=60)
