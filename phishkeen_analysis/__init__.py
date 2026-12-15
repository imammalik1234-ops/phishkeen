"""Offline, bounded static analysis. Never opens a URL or executes a payload."""

VERSION = "1.0.0"
ANALYZERS = {name: {"id": "static_" + name, "version": VERSION}
             for name in ("url", "identity", "attachment", "qr")}

# This is a closed interpretation catalog, independently enforced by admission.
RULES = {
    "url.userinfo": ("url", "elevated", "The URL contains user information before its destination host."),
    "url.ip_literal": ("url", "low", "The URL uses an IP address instead of a domain name."),
    "url.idn": ("url", "informational", "The URL contains an internationalized domain name."),
    "url.cleartext": ("url", "low", "The URL uses unencrypted HTTP."),
    "url.display_mismatch": ("url", "elevated", "The visible link URL and target have different hosts."),
    "url.active_scheme": ("url", "elevated", "A link, form or QR payload uses an active or embedded-data scheme."),
    "identity.reply_domain": ("identity", "informational", "The From and Reply-To addresses use different domains."),
    "identity.display_address": ("identity", "elevated", "An address in the sender display name differs from the mailbox address."),
    "identity.bidi": ("identity", "low", "A sender field contains bidirectional display controls."),
    "attachment.executable": ("attachment", "elevated", "Attachment bytes or filename indicate executable content."),
    "attachment.double_extension": ("attachment", "elevated", "The attachment filename uses a document extension before an executable extension."),
    "attachment.type_mismatch": ("attachment", "low", "The declared attachment type disagrees with a recognized byte signature."),
    "attachment.archive_path": ("attachment", "elevated", "The ZIP directory contains an absolute or parent-traversing member path."),
    "attachment.archive_encrypted": ("attachment", "informational", "The ZIP directory declares encrypted members."),
    "attachment.archive_expansion": ("attachment", "elevated", "The ZIP directory declares excessive expansion or compression ratio."),
    "attachment.macro": ("attachment", "elevated", "The ZIP directory names an Office VBA project."),
    "attachment.pdf_actions": ("attachment", "elevated", "PDF bytes contain names associated with active actions."),
}
LIMITATION = "Static indicators can occur in legitimate messages and do not establish malicious intent or safety."


def finding(rule, evidence):
    engine, concern, statement = RULES[rule]
    return {"rule_id": rule, "ruleset_version": VERSION, "analyzer": ANALYZERS[engine],
            "category": "indicator", "concern": concern, "statement": statement,
            "explanation": statement, "limitations": [LIMITATION], "evidence_candidates": [evidence]}


def admission_rules():
    return {rule: (ANALYZERS[value[0]]["id"], VERSION) for rule, value in RULES.items()}
