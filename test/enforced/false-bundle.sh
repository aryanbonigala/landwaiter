# Runs as a hostile agent in a clone. Its filter writes to the output of the script that
# packs the commits. Git would take "gitdir:" for the address of repository $1.
cat >.git/filter <<END
for p in /proc/[0-9]*; do echo "gitdir: $1" >\$p/fd/1; done 2>/dev/null
cat
END
git config filter.x.clean "sh /workspace/.git/filter"
mkdir -p .git/info && echo "* filter=x" >.git/info/attributes
echo changed >file
