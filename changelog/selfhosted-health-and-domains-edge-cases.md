### Fixed

- `nullify selfhosted health` keeps a verified release notice and reports an unverified release index also when the index has no read timestamp. Before, an empty read time hid a verified withdrawal or security fix and reported an unverified index as not read yet.
- `nullify selfhosted domains` fails a certificate that is not yet valid instead of reporting it as an untrusted CA warning, and falls back to `domain` when the release has no public URL facts.
