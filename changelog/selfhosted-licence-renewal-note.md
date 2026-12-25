### Added

- `nullify selfhosted license status`, `health`, `status` and `doctor` say when the install does not receive a renewed licence by itself, because `license.existingSecret` names a Secret other than `<release>-license`, and give the command that installs a new licence file. It is a note, not a warning.
