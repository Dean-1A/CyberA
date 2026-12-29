"""Shared sqlite shims for scenario unit tests.

MySQL's ON DUPLICATE KEY UPDATE cannot render on sqlite; the upserts under
test only need "first write wins" semantics, so conflict-do-nothing is
equivalent for the mirror databases used here.
"""

from sqlalchemy.dialects.mysql.dml import OnDuplicateClause
from sqlalchemy.ext.compiler import compiles


@compiles(OnDuplicateClause, "sqlite")
def _on_duplicate_sqlite(element, compiler, **kw):
    return "ON CONFLICT DO NOTHING"
