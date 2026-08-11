# Must be >= the workspace MSRV (rust-version in daemon/Cargo.toml), or the
# build fails with "rustc X is not supported by the following packages".
FROM rust:1.88-bullseye

RUN rustup target add armv7-unknown-linux-musleabihf
