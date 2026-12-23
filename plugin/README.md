# landwaiter for Claude Code

Inspects packages, repositories and scripts before Claude can use them. The plugin starts landwaiter's local gateway when a session begins, sends downloads made by shell commands through it, refuses obvious attempts to go around it, and tells Claude why something was refused so that it can choose an alternative.

It needs the `landwaiter` command, which you install separately. Without it the plugin blocks shell commands and file edits, and says so, because it cannot protect anything. See [the project README](https://github.com/aryanbonigala/landwaiter#install) for installation, limits and measured results.

The plugin contacts registries and git hosts on Claude's behalf, and sends package names and versions to api.osv.dev to look up known malware.
