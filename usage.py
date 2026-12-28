# From okyssta/model-fingerprint b29baf4, MIT, see LICENSE.usage
def usage_of(resp):
    """Prompt-token count wherever this protocol puts it, or None if unreported."""
    j = resp.get("json") or {}
    u = j.get("usage") or {}
    for key in ("prompt_tokens", "input_tokens", "promptTokenCount"):
        if isinstance(u.get(key), int):
            return u[key]
    um = j.get("usageMetadata") or {}
    if isinstance(um.get("promptTokenCount"), int):
        return um["promptTokenCount"]
    return None


def reasoning_tokens(resp):
    """Reasoning/thinking tokens spent, when the stack reports them."""
    u = (resp.get("json") or {}).get("usage") or {}
    for key in ("completion_tokens_details", "output_tokens_details"):
        details = u.get(key) or {}
        if isinstance(details.get("reasoning_tokens"), int):
            return details["reasoning_tokens"]
    um = (resp.get("json") or {}).get("usageMetadata") or {}
    if isinstance(um.get("thoughtsTokenCount"), int):
        return um["thoughtsTokenCount"]
    return None
