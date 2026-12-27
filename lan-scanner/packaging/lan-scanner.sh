#!/bin/sh
dir=$(dirname "$(readlink -f "$0")")
exec "$dir/runtime/bin/java" -jar "$dir/lanscanner.jar" "$@"
