"""Lexical URL observations; no DNS, navigation, reputation or public-suffix claims."""
from html.parser import HTMLParser
import ipaddress
import re
from urllib.parse import urlsplit

import idna

URL = re.compile(r"https?://[^\s<>\"']{1,4096}", re.I)


def inspect_url(value):
    """Return normalized host and rule IDs. Reject ambiguity instead of guessing."""
    if not isinstance(value, str) or not 1 <= len(value) <= 4096 or any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError("URL_INVALID")
    if "\\" in value:
        raise ValueError("URL_AMBIGUOUS")
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
            raise ValueError("URL_UNSUPPORTED")
        port = parsed.port  # Validate brackets and ports even when not used.
        host = parsed.hostname.rstrip(".")
        if not host or "%" in host or port == 0:
            raise ValueError("URL_INVALID")
        rules = []
        if parsed.username is not None or parsed.password is not None:
            rules.append("url.userinfo")
        try:
            host = str(ipaddress.ip_address(host))
            rules.append("url.ip_literal")
        except ValueError:
            host = idna.encode(host, uts46=True, transitional=False, std3_rules=True).decode("ascii").lower()
            if any(label.startswith("xn--") for label in host.split(".")):
                rules.append("url.idn")
        if parsed.scheme.lower() == "http":
            rules.append("url.cleartext")
        return host, rules
    except (UnicodeError, idna.IDNAError, ValueError):
        raise ValueError("URL_INVALID") from None


class Links(HTMLParser):
    """Finite HTML tokenization; no rendering, URL resolution or resource loading."""
    def __init__(self, maximum=64):
        super().__init__(convert_charrefs=True)
        self.maximum, self.links, self.active, self.text, self.truncated = maximum, [], None, [], False

    def handle_starttag(self, tag, attrs):
        if tag not in {"a", "form"}:
            return
        if self.active is not None:
            self.handle_endtag("a")
        names = [v for k, v in attrs if k == ("href" if tag == "a" else "action")]
        if len(names) != 1 or names[0] is None:
            return
        if len(self.links) >= self.maximum:
            self.truncated = True
            return
        target = names[0].strip()
        if len(target) > 4096:
            self.truncated = True
            return
        self.links.append([target, ""])
        if tag == "a":
            self.active = len(self.links) - 1

    def handle_data(self, data):
        if self.active is not None:
            value = self.links[self.active][1]
            self.links[self.active][1] = (value + data)[:4096]

    def handle_endtag(self, tag):
        if tag == "a":
            self.active = None


def extract(text, *, html=False, maximum=64):
    links, truncated = [], False
    if html:
        parser = Links(maximum)
        parser.feed(text)
        parser.close()
        links, truncated = parser.links, parser.truncated
    seen = {value for value, _ in links}
    for match in URL.finditer(text):
        if len(match.group()) >= 4096:
            truncated = True
            continue
        value = match.group().rstrip(".,;!?)")
        if value in seen:
            continue
        if len(links) >= maximum:
            truncated = True
            break
        seen.add(value)
        links.append([value, ""])
    return links, truncated


def link_rules(target, display=""):
    if target.lower().startswith(("javascript:", "data:", "vbscript:")):
        return None, ["url.active_scheme"]
    host, rules = inspect_url(target)
    if display.strip().lower().startswith(("https://", "http://")):
        try:
            visible, _ = inspect_url(display.strip())
        except ValueError:
            pass
        else:
            if visible != host:
                rules.append("url.display_mismatch")
    return host, rules
