# Experiments

## Installation

Run these commands from the repository root on an Ubuntu/Debian host as a
non-root user. Install the system dependencies:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-dev build-essential \
  pkg-config curl ca-certificates bubblewrap fuse3 libfuse2 util-linux \
  libssl-dev libcurl4-openssl-dev libreadline-dev zlib1g-dev libicu-dev bison flex
```

Create the virtual environment and install Python dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -e '.[postgres]'
```

Install Rust using [rustup](https://rustup.rs/) if Cargo is unavailable, then
build Cedar-Agent and patched PostgreSQL with its authorization extension:

```bash
cargo build --release --manifest-path cedar-agent/Cargo.toml
env -C postgres-cedar-auth ./configure --prefix="$PWD/.local/pg-install"
make -C postgres-cedar-auth -j4
make -C postgres-cedar-auth install
make -C postgres-cedar-auth/contrib/pg_authorization
make -C postgres-cedar-auth/contrib/pg_authorization install
```

Set the binary paths for the current shell, adjusting them if needed:

```bash
export ABAC_TEST_CEDAR_BINARY="$PWD/cedar-agent/target/release/cedar-agent"
export ABAC_TEST_POSTGRES_BIN="$PWD/.local/pg-install/bin"
```

Protected workloads also require accessible `/dev/fuse` and working namespaces.

## Run an experiment

- [Authorization demo](authorization_demo/README.md): deterministic researcher/writer workloads.
- [Benchmarks](benchmarks/README.md): latency measurements and raw baselines.
- [Library example](library_example/README.md): interactive LangChain application.
- [Demo](demo/README.md): two interactive agents with opposite file/table and weather permissions.
