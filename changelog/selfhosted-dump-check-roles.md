### Fixed

- `nullify selfhosted upgrade`, `backup --quiesce` and `backup verify` accept a dump of an external PostgreSQL such as Aurora, where the owner role is not a superuser. Before, they said `role pg_database_owner owns objects of the dump, and <owner> cannot act as it` for a dump that restores, so `upgrade` stopped after its backup. The check now asks the database for the rights that a restore uses. It also refuses a dump that only seemed to fit: one with tables of a role that the owner has `WITH SET FALSE` or `WITH INHERIT FALSE`.
