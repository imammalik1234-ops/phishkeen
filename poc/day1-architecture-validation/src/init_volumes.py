import os

for directory, gid in (("/http", 20001), ("/ipc", 20002), ("/state", 20002)):
    os.chown(directory, 10001, gid)
    os.chmod(directory, 0o750)
