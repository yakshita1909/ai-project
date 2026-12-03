"""Privacy and PII safeguards.

Provides email address local-part masking for list views while preserving
domain visibility for triage, and safe reveal capabilities for authorized review.
"""
import re
from typing import Tuple


def mask_email_address(email_str: str) -> str:
    """Mask the local-part of an email address for privacy in list views.

    Example:
        john.doe@example.com -> j***e@example.com
        alex@domain.org -> a***x@domain.org
        a@domain.com -> a***@domain.com
        "John Doe <john.doe@example.com>" -> "John Doe <j***e@example.com>"
    """
    if not email_str:
        return ""

    email_clean = email_str.strip()

    # Handle "Display Name <mailbox@domain>" format
    match_display = re.match(r"^(.*?)\s*<([^>]+)>$", email_clean)
    if match_display:
        display_name = match_display.group(1).strip()
        addr = match_display.group(2).strip()
        masked_addr = _mask_raw_address(addr)
        return f"{display_name} <{masked_addr}>" if display_name else f"<{masked_addr}>"

    return _mask_raw_address(email_clean)


def _mask_raw_address(addr: str) -> str:
    if "@" not in addr:
        if len(addr) <= 2:
            return addr + "***"
        return f"{addr[0]}***{addr[-1]}"

    local_part, domain = addr.split("@", 1)
    if not local_part:
        return f"***@{domain}"

    if len(local_part) == 1:
        masked_local = f"{local_part}***"
    elif len(local_part) == 2:
        masked_local = f"{local_part[0]}***"
    else:
        masked_local = f"{local_part[0]}***{local_part[-1]}"

    return f"{masked_local}@{domain}"
