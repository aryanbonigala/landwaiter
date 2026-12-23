#!/bin/sh
# Finds the landwaiter binary and hands it the hook event. Without the binary
# the plugin cannot protect anything, so it says so and blocks (exit 2) instead
# of letting downloads through unnoticed.
for bin in "$(command -v landwaiter 2>/dev/null)" "$HOME/.local/bin/landwaiter" "$HOME/go/bin/landwaiter" /opt/homebrew/bin/landwaiter /usr/local/bin/landwaiter; do
	if [ -n "$bin" ] && [ -x "$bin" ]; then
		exec "$bin" hook claude
	fi
done
echo "landwaiter is not installed, so its plugin cannot inspect downloads. Install it (see https://github.com/aryanbonigala/landwaiter#install) or disable the plugin." >&2
exit 2
