### Fixed

- The checks before `nullify selfhosted setup`, `install`, `upgrade` and `config set` stop at the first image that the nodes cannot pull. When the registry has no address or no route, refuses the login or lacks the image, they stop after 1 minute (2 minutes for the DNS and the network, which a new node can need) and say what to check. Before, each check started its own Pod and waited 5 minutes for the same image. After one Pod started, the other cloud identity checks run at the same time, and all of these checks end after 20 minutes. An identity check whose image cannot be pulled is a `FAIL` now; before, it was `NOT CHECKED` and the command went on.
- A slow first pull of a large image gets 10 more minutes in these checks. Before, they stopped after 5 minutes.
- Ctrl-C during the checks of `nullify selfhosted config set` deletes the Pod of the check. Before, the Pod could stay.
