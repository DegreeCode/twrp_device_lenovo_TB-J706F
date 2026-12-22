#!/system/bin/sh
# Offline raw file transport. Never accept a block device as an output.
set -eu
export LC_ALL=C
umask 077
die() { echo "j706f-parts: $*" >&2; exit 1; }
[ "$#" -ge 3 ] || die 'split FILE NEW_DIRECTORY [CHUNK_BYTES] or join DIRECTORY NEW_FILE'
mode=$1
src=$2
dest=$3
case "$src" in /*) ;; *) src=$PWD/$src;; esac
case "$dest" in /*) ;; *) dest=$PWD/$dest;; esac
[ ! -e "$dest" ] && [ ! -L "$dest" ] || die 'destination exists'
stage=$dest.partial
# The staging name is never reused after a failed or interrupted job.
case "$mode" in
split)
    [ -f "$src" ] && [ -s "$src" ] && [ ! -L "$src" ] || die 'expected a nonempty regular file'
    bytes=${4:-1073741824}
    case "$bytes" in ''|*[!0-9]*) die 'invalid chunk size';; esac
    [ "$bytes" -ge 65536 ] && [ "$bytes" -le 1073741824 ] || die 'chunk size out of range'
    mkdir "$stage"
    cd "$stage"
    split -b "$bytes" -a 4 "$src" part-
    sha256sum part-* >chunks.sha256
    sha256sum "$src" | cut -c1-64 >source.sha256
    cat part-* | sha256sum | cut -c1-64 >joined.sha256
    cmp source.sha256 joined.sha256 || die 'incomplete split'
    cd /
    mv -n "$stage" "$dest"
    ;;
join)
    [ "$#" = 3 ] && [ -d "$src" ] && [ ! -L "$src" ] || die 'expected a directory'
    cd "$src"
    for f in chunks.sha256 source.sha256 part-*; do
        [ -f "$f" ] && [ ! -L "$f" ] || die 'missing or linked input'
    done
    for f in part-*; do
        case "$f" in part-[a-z][a-z][a-z][a-z]) ;; *) die 'invalid chunk name';; esac
    done
    # Recompute the list instead of trusting paths in a supplied manifest.
    sha256sum part-* | cmp - chunks.sha256 || die 'missing, extra or damaged chunk'
    mkdir "$stage"
    cat part-* >"$stage/image"
    sha256sum "$stage/image" | cut -c1-64 | cmp - source.sha256 || die 'whole-file mismatch'
    mv -n "$stage/image" "$dest"
    rmdir "$stage"
    ;;
*) die 'unknown operation';;
esac
[ ! -e "$stage" ] && [ -e "$dest" ] || die 'publish failed'
