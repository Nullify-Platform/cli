### Fixed

- `selfhosted release download --bundle` uses a bundle that is there already and has the right SHA-256. Before, a second run downloaded the whole bundle again. The `.sha256` and `.sig` files now come first, so a finished bundle always has them.
- A crash during an update check cannot leave a cached release index without its signature. The CLI moves `index.json` and `index.json.sig` of its release cache into one file, `signed-index.json`, at the next use. An earlier CLI does not read that file: when you must use one with the same cache on a machine without internet access, run `nullify selfhosted bundle import` with it again.
- In `nullify mcp serve`, an apply of a restore or a rollback does not read the whole backup before it starts, and a plan stays when its check stops early. Before, a call that timed out used up the plan. The command itself still checks each file of the backup before it changes anything.
