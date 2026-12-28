"""Reads the rights of the app account on a table from the database's own lists."""

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

# A right given to everyone (grantee 0) also counts, because the app account has it too.
_RIGHTS = text(
    """
    WITH granted AS (
        SELECT NULL AS column_name, access.*
        FROM pg_class, aclexplode(relacl) AS access
        WHERE oid = to_regclass(:table_name)
        UNION ALL
        SELECT attname, access.*
        FROM pg_attribute, aclexplode(attacl) AS access
        WHERE attrelid = to_regclass(:table_name)
    )
    SELECT privilege_type || coalesce(' (' || column_name || ')', '')
        || CASE WHEN is_grantable THEN ' WITH GRANT OPTION' ELSE '' END
    FROM granted
    WHERE grantee IN (0, 'knowledge_app'::regrole)
    """
)


async def app_rights(connection: AsyncConnection, table_name: str) -> set[str]:
    """Return every right on the table, such as "SELECT" or, for one column, "INSERT (title)"."""
    return set(await connection.scalars(_RIGHTS, {"table_name": table_name}))
