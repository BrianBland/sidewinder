#!/bin/sh
for word do
    case $word in metadata=*) word=metadata=sidewinder ;; esac
    set -- "$@" "$word"
    shift
done
exec "$@"
