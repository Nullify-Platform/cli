### Fixed

- `nullify settings set ai-usage` keeps the daily and monthly AI limits of the organization. Before, on a server that stores limits in dollars, each change removed both limits.
- `nullify usage`, `nullify usage defaults`, `nullify usage users`, `/budget` and the chat show AI use and limits in dollars when the server reports dollars. Before, they said that the installation does not measure AI use per person, or showed nothing.
- The same commands say `unavailable` when the server cannot give amounts in credits.
