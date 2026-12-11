#!/bin/sh
set -e; cd "$(dirname "$0")"; npm install --silent
for a in agent_aa17 agent_aa26 agent_attobj; do npx frida-compile $a.js -o $a.bundle.js -c; done
cp agent_certs.js agent_certs.bundle.js
