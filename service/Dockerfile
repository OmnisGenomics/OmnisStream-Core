FROM rust:1-bookworm AS builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release --locked -p omnisstreamd \
    && cargo vendor --locked /tmp/vendor >/dev/null \
    && python3 tools/release_notices.py --vendor /tmp/vendor --output /notices/THIRD_PARTY_NOTICES.txt \
    && cp LICENSE NOTICE /notices/

FROM debian:bookworm-slim
RUN useradd -m -u 10001 omnisstream
COPY --from=builder /src/target/release/omnisstreamd /usr/local/bin/omnisstreamd
COPY --from=builder /notices/ /usr/local/share/omnisstream/
USER omnisstream
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/omnisstreamd", "serve"]
