FROM node:22-bookworm-slim

WORKDIR /app

# Zero npm dependencies: copy the repository and run the bundled demo directly.
COPY . /app

RUN chmod +x /app/bin/revenant.js /app/scripts/demo.sh

ENV NO_COLOR=1

# The demo lab binds 127.0.0.1 only and needs no network access at runtime.
CMD ["node", "bin/revenant.js", "demo"]
