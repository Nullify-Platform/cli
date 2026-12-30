### Added

- A person who may use a session in a sandbox can open their own shells in its working directory, and list, search, read and edit its files, while the agent works. A shell needs no take-over, and it stops with the session. A laptop or a server does not offer shells or files, and refuses them.
- An agent in a sandbox has a browser: it opens pages, reads them, clicks and types. The live browser view shows this same browser, so a person sees what the agent does and can take over. While a person controls the session, the agent cannot act in the browser.

### Fixed

- A web page that hangs no longer holds up the other live views and commands of a session while a person clicks or types in it.
- An agent host in a sandbox runs one session only. Before, a command in the sandbox could start a second session, and that ended the live view of the first.
- A browser session opens its first page at once on a Linux machine whose login keyring is locked. Before, the page stayed blank for about 25 seconds.
- What a person types into a terminal in the first moment after it opens is no longer lost.
- When a session or the agent host stops, it waits until every process that the session started has ended.
