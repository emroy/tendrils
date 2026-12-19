#!/bin/zsh
# Runs Tendril for the home network (port 3002).
cd "$(dirname "$0")"
export PATH=$HOME/Server/runtime/node/bin:/usr/local/bin:$PATH
export HOST=0.0.0.0 PORT=3002
exec node server/index.js
