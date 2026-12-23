### Fixed

- `nullify selfhosted images mirror` no longer fails on immutable tags, or moves the tag of an older image, when the project of a third-party image rebuilt it under the same tag. The older image keeps the tag and the new one gets `pinned-<the first 12 hex digits of its digest>`.
