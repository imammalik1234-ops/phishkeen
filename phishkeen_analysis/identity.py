"""Message-header consistency observations, never sender authentication."""
from email.utils import getaddresses
import re

from .urls import inspect_url


def inspect(headers):
    fields = {}
    for header in headers:
        fields.setdefault(header["name"].lower(), []).append(header["decoded_value"])
    rules, gaps = [], []
    senders = fields.get("from", [])
    if len(senders) != 1 or senders[0] is None:
        return [], ["sender_header_missing_or_ambiguous"]
    if any(c in senders[0] for c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"):
        rules.append("identity.bidi")
    try:
        addresses = getaddresses(senders, strict=True)
        if len(addresses) != 1 or addresses[0][1].count("@") != 1:
            return rules, ["sender_address_unsupported"]
        display, mailbox = addresses[0]
        sender_domain, _ = inspect_url("https://" + mailbox.rsplit("@", 1)[1])
        shown = re.findall(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+", display)
        if shown and any(value.casefold() != mailbox.casefold() for value in shown):
            rules.append("identity.display_address")
        reply = fields.get("reply-to", [])
        if reply:
            if len(reply) != 1 or reply[0] is None:
                gaps.append("reply_header_ambiguous")
            else:
                parsed = getaddresses(reply, strict=True)
                if len(parsed) != 1 or parsed[0][1].count("@") != 1:
                    gaps.append("reply_address_unsupported")
                else:
                    reply_domain, _ = inspect_url("https://" + parsed[0][1].rsplit("@", 1)[1])
                    if reply_domain != sender_domain:
                        rules.append("identity.reply_domain")
    except (ValueError, UnicodeError):
        gaps.append("address_domain_unsupported")
    return rules, gaps
