### Breaking

- `nullify api dast get-download` and `nullify pentest get-download` are removed. Their route admits only Nullify staff, so a customer call gets 403. To read the report of a pentest scan, use `nullify pentest get-report <scanId>` or `nullify api dast get-report <scanId>`.
- `nullify api admin list-support-access`, `create-support-access`, `delete-support-access` and `create-access-token` are removed. Their routes admit only Nullify staff or Nullify services, so a customer call gets 403. No other command replaces them.
- Remove these commands from scripts. A script that still calls one of the `nullify api` commands does not fail: the CLI prints the help of the command group and exits with 0.
