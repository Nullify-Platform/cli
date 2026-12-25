### Fixed

- `selfhosted upgrade --resume` refuses `--no-backup`, `--backup-skip-databases`, `--backup-include-vuln-database`, `--backup-skip-vuln-database`, `--backup-recipient` and `--skip-verify`. Before, it ignored them without a message, because it uses the choices of the first run.
- After `Ctrl-C`, `selfhosted restore`, `selfhosted rollback` and `selfhosted backup --quiesce` do not start their next step. A step that fails is in the maintenance journal at once.
