# syntax=docker/dockerfile:1.7

# The image used for building
FROM debian:bookworm as build_prover_service
ARG TARGETARCH

# copy the entire cargo workspace into the image
COPY --link . .

# Install deps for building prover service
RUN ./scripts/task.sh prover-service install-deps

# Build prover service
RUN /root/.cargo/bin/cargo build --release -p prover-service \
 && cp target/release/prover-service /prover-service-bin

# Download trusted setup and witness gen binaries
ENV RESOURCES_DIR=/resources
RUN ./scripts/task.sh setup download-ceremonies-for-releases --witness-gen-type c circuit-v1.0.1

# The image that is actually deployed
FROM debian:bookworm

# need libyaml, gmp, and openssl dylibs to run prover service; tini handles SIGTERM forwarding
RUN apt-get update \
 && apt-get install -y libyaml-dev libgmp-dev libssl-dev curl tini

# copy prover service binary
COPY --link --from=build_prover_service ./prover-service-bin ./prover-service-bin
# copy oneTBB dylib
COPY --link --from=build_prover_service ./rust-rapidsnark/rapidsnark/build/subprojects/oneTBB-2022.0.0 ./rapidsnark-libdir
# copy trusted setup and witness generation binaries
COPY --link --from=build_prover_service ./resources ./resources
# copy prover service config file
COPY --link ./prover-service/config.yml ./config.yml

EXPOSE 8080

# Use Tini to make sure the binaries receive proper SIGTERM signals when Docker is shut down
# TODO remove this after confirming with prod-eng that it is not necessary anymore
ENTRYPOINT ["/usr/bin/tini", "--"]

ENV LD_LIBRARY_PATH="./rapidsnark-libdir"
CMD ["./prover-service-bin"]
