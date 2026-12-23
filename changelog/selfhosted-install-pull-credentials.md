### Fixed

- `nullify selfhosted install --license` turns on the pull credentials of the Nullify registry (`advanced.images.pullCredentials`) and writes the image pull Secret, as `setup` does. Before, an install with a values file, such as one that `config init` wrote, made a release whose Pods could not pull their images, and no check said why. A values file that sets the pull credentials, its own pull Secrets or another registry keeps its choice. The preview names the Secret that the install writes.
