module github.com/aryanbonigala/landwaiter

go 1.27.5

require mvdan.cc/sh/v3 v3.15.0

// Blocks every setuptools wheel, which breaks most Python installs from source.
retract v0.1.3

// Never released. npm could run install scripts that were not inspected.
retract [v0.1.0, v0.1.2]
