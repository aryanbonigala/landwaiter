module github.com/aryanbonigala/landwaiter

go 1.27.5

require mvdan.cc/sh/v3 v3.15.0

// Never released. On macOS, git saved the proxy label in the keychain.
retract [v0.1.0, v0.1.1]
