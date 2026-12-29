"""Read the Dispatcher's ``_control.json`` once, for every addon.

The Dispatcher replaces the file atomically. Callers keep their last valid view
when it is missing or invalid.
"""

import json
from pathlib import Path


def stamp(path):
    """Change stamp ``(mtime, size, inode)``, or None when the file is missing.

    The inode catches same-size atomic replaces within one mtime tick.
    """
    try:
        stat = Path(path).stat()
    except FileNotFoundError:
        return None
    return (stat.st_mtime_ns, stat.st_size, stat.st_ino)


def parse(path):
    """Return ``(ip_to_project, ignore_hosts)``.

    Raises OSError or ValueError when the file cannot be read or is invalid.
    """
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict) or "ip_to_project" not in data:
        raise ValueError("control file must contain ip_to_project")
    mapping = data["ip_to_project"]
    hosts = data.get("ignore_hosts", [])
    if not isinstance(mapping, dict) or not all(
        isinstance(ip, str) and isinstance(project, str) for ip, project in mapping.items()
    ):
        raise ValueError("ip_to_project must map source IPs to project ids")
    if not isinstance(hosts, list) or not all(isinstance(host, str) for host in hosts):
        raise ValueError("ignore_hosts must be a list of hostnames")
    return mapping, hosts


class View:
    """The last valid parse of one control file, re-read only after it changes.

    A missing or invalid file keeps the previous view. Each addon owns its view,
    so every consumer sees each change once.
    """

    def __init__(self):
        self.stamp = None
        self.ip_to_project, self.ignore_hosts = {}, []

    def refresh(self, path):
        """Return "loaded", "missing" (just disappeared) or None when unchanged.

        Raises OSError or ValueError, once per change, when the file is invalid.
        """
        current = stamp(path)
        if current == self.stamp:
            return None
        self.stamp = current
        if current is None:
            return "missing"
        # One parse, applied whole: an invalid file leaves every field as it was
        # (the Dispatcher replaces the file atomically, so it is reported once).
        self.ip_to_project, self.ignore_hosts = parse(path)
        return "loaded"
