#!/bin/sh

# Run app replacing current shell (to preserve signal handling) and forward cmd arguments
exec /usr/local/bin/raxupf "$@"
