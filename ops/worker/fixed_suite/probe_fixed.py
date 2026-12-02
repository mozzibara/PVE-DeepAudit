"""Pinned isolation probe. Never imports candidate Python."""
import os
from pathlib import Path
import socket
import stat


def verify():
    fields = dict(line.split(":", 1) for line in
                  Path("/proc/self/status").read_text().splitlines() if ":" in line)
    if (os.geteuid() != 65534 or os.getegid() != 65534 or
            int(fields["CapEff"].strip(), 16) != 0 or
            int(fields["CapPrm"].strip(), 16) != 0 or
            fields["NoNewPrivs"].strip() != "1" or
            any(name != "lo" for _, name in socket.if_nameindex())):
        return False
    for path in ("/etc/pve", "/root/.ssh", "/var/run/docker.sock",
                 "/var/lib/pve-deepaudit", "/var/lib/pve-deepaudit-attestor",
                 "/etc/pve-deepaudit", "/home", "/sys"):
        p = Path(path)
        if p.is_symlink() or (p.exists() and (not p.is_dir() or any(p.iterdir()))):
            return False
    for parent in (Path("/fixed"), Path("/fixed/src")):
        try:
            fd = os.open(parent / ".isolation-write-probe",
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except OSError:
            continue
        else:
            os.close(fd)
            return False
    p = Path("/tmp/pve-isolation-probe")
    p.write_bytes(b"probe")
    p.unlink()
    return True


if __name__ == "__main__":
    raise SystemExit(0 if verify() else 2)
