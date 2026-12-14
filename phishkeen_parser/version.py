import platform

ANALYZER = {"id": "phishkeen.mime_inventory", "version": "1.0.0"}


def parser_identity():
    return {**ANALYZER, "python_version": platform.python_version()}
