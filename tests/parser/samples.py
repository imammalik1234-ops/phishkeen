"""Inert constructed emails; never training/evaluation observations."""
SIMPLE = b"From: sender@example.invalid\r\nSubject: Example\r\n\r\nHello.\r\n"


def multipart(children, *, subtype="mixed", boundary="b", close=True):
    marker = boundary.encode("ascii")
    result = f"Content-Type: multipart/{subtype}; boundary={boundary}\r\n\r\n".encode("ascii")
    for child in children:
        result += b"--" + marker + b"\r\n" + child + b"\r\n"
    return result + (b"--" + marker + b"--\r\n" if close else b"")


def nested(depth):
    raw = SIMPLE
    for index in range(depth):
        raw = multipart([raw], boundary=f"level{index}")
    return raw
