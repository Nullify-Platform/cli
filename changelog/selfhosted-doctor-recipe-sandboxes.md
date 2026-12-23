### Fixed

- `nullify selfhosted doctor` no longer suggests a RuntimeClass for recipe sandboxes, which a self-hosted installation does not support. It says nothing when `advanced.sandbox.recipe.runtimeClassName` is empty, and warns when it is set. Before, it warned about the empty value and checked the class that you set.
