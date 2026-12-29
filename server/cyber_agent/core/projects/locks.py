"""In-process serialization for the single Server control plane.

MySQL row locks enforce relational invariants; these bounded striped locks also
serialize each Project's external-store commit and lifecycle operations. They
are not a distributed lock and never justify running multiple Ladybug writers.
"""

import hashlib
from threading import RLock


class ProjectLocks:
    def __init__(self):
        self._locks = tuple(RLock() for _ in range(128))

    def for_project(self, project_id: str):
        key = int.from_bytes(hashlib.sha256(project_id.encode()).digest()[:4], "big")
        return self._locks[key % len(self._locks)]
