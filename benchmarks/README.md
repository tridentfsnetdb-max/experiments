# Run benchmarks

Test machine used: Intel Core i5-12500 (6 physical cores, 12 logical CPUs),
8 GiB RAM, Linux Mint 22.3, Linux kernel `7.0.0-30-generic`.

Run every command from the repository root (Trident), on an Ubuntu/Debian host, as a non-root user.


```bash
export ABAC_TEST_POSTGRES_BIN="$PWD/.local/pg-install/bin"
export ABAC_TEST_CEDAR_BINARY="$PWD/cedar-agent/target/release/cedar-agent"
bash experiments/benchmarks/run_all.sh
```

The evaluation pinned the run cpus using `taskset -c 4-11`.

