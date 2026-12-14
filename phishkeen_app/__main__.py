"""Container entry point. HTTP is served only through the dedicated Unix socket."""
import os
from pathlib import Path
import socket
import stat

import uvicorn
from phishkeen_contracts.validation import require
from .application import create_app
from .config import Config


def main():
    os.umask(0o077)
    config = Config(Path("/state"), os.environ["PHISHKEEN_IMAGE"])
    app = create_app(config)
    path = Path(config.http_socket)
    if path.exists() or path.is_symlink():
        require(stat.S_ISSOCK(path.lstat().st_mode) and path.lstat().st_uid == os.getuid(), "HTTP_ENDPOINT")
        path.unlink()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(path))
        os.chown(path, -1, 20001)
        os.chmod(path, 0o660)
        sock.listen(64)
        configuration = uvicorn.Config(app, access_log=False, proxy_headers=False, server_header=False,
            date_header=False, log_level="critical", timeout_keep_alive=5, timeout_graceful_shutdown=45,
            limit_concurrency=16, h11_max_incomplete_event_size=16384)
        try: uvicorn.Server(configuration).run(sockets=[sock])
        finally: path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
