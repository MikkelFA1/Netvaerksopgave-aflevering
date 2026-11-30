#!/usr/bin/env bash
exec bash "$(dirname "$(realpath "$0")")/run.sh" 3.7 "$@"
