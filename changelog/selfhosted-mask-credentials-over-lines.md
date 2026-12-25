### Fixed

- `nullify selfhosted logs`, and the Job logs and crash causes that other commands print, mask credentials that span several lines. `support-bundle` and `diagnose` also mask one whose first line is not in the log. Before, some of these lines were printed.
