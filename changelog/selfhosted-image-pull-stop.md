### Fixed

- The checks before `nullify selfhosted setup`, `install`, `upgrade` and `config set` stop at the first image that the nodes cannot pull. When the registry has no address or no route, refuses the login or lacks the image, they stop in about 30 seconds and say what to check. Before, each check started its own Pod and waited 5 minutes for the same image. After one Pod started, the other cloud identity checks run at the same time, and all of these checks end after 20 minutes.
- A slow first pull of a large image gets 10 more minutes in these checks. Before, they stopped after 5 minutes.
- Ctrl-C during the checks of `nullify selfhosted config set` deletes the Pod of the check. Before, the Pod could stay.
