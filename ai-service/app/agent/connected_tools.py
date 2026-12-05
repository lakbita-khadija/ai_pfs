"""Liste blanche web de l'agent réel. Gmail et Drive : ``app/integrations/`` (OAuth avec renouvellement)."""
import os
from urllib.parse import urlsplit


def web_allowed(url: str) -> bool:
    try:
        u = urlsplit(url)
        hosts = {h.strip().lower() for h in os.getenv("AGENT_WEB_HOSTS", "").split(",") if h.strip()}
        return bool(u.scheme == "https" and u.hostname in hosts and u.netloc == u.hostname
                    and not u.query and not u.fragment and not any(ord(c) < 33 for c in url))
    except ValueError:
        return False
