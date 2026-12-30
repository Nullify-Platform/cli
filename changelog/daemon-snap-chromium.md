### Fixed

- Linux daemons can find Snap Chromium when the service search path omits `/snap/bin`. Each session uses a separate temporary profile that both Chromium and the daemon can access.
