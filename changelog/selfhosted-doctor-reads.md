### Changed

- `nullify selfhosted doctor` and `health` read the cluster themselves, in place of one `kubectl` process for each read. The sign-in program of your kubeconfig now runs one time for all of these reads, and again only when its credential expires. Before, it ran for each of them, which took much of the time of these commands. Your kubeconfig, its proxy, its CA and its impersonation work as before. What the sign-in program writes to its error output now goes straight to your terminal. The commands still use `kubectl` for everything except `kubectl get`.
- The program is about 40 MB larger (about 10 MB larger to download), because it now holds the code that reads the cluster.
