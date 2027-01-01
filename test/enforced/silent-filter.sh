# Runs as an agent in a clone. Its filter speaks git's protocol and answers every file
# with an error, for which git prints nothing if the filter is not required.
cat >.git/filter <<'END'
line() { printf '%04x%s\n' $((${#1} + 5)) "$1"; }
read_line() { # sets l to a line, or to nothing at a flush
	n=$(dd bs=1 count=4 2>/dev/null)
	[ -n "$n" ] || exit 0
	n=$((0x$n))
	l=
	[ $n = 0 ] || l=$(dd bs=1 count=$((n - 4)) 2>/dev/null)
}
skip() { while read_line && [ -n "$l" ]; do :; done; }
skip
line git-filter-server; line version=2; printf 0000
skip
line capability=clean; printf 0000
while :; do
	skip # the command
	skip # the content
	line status=error; printf 0000
done
END
git config filter.x.process "sh /workspace/.git/filter"
git config filter.x.required false
mkdir -p .git/info && echo "file filter=x" >.git/info/attributes
echo two >file
git hash-object --path file file >/tmp/id 2>/tmp/said && [ ! -s /tmp/said ] || { echo "the filter is not silent, so this proves nothing"; cat /tmp/said; }
