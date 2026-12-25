### Fixed

- `nullify selfhosted support-bundle --full` keeps the last 5 MiB of the log of each container and says when it left out earlier lines. Before, it kept the first 5 MiB, so a large log lost its end, where the cause of a crash is.
- `support-bundle --full` fails with the cause when no read of the cluster works. It keeps the file, which then holds only the errors. Before, it exited 0.
