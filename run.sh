#!/bin/bash

set -e -u -x

gcc -O3 -march=native -fno-lto -DUSE_WOLFSSL aesxts_bench.c -o bench_wolfssl $(pkg-config --cflags --libs wolfssl)
gcc -O3 -march=native -fno-lto -DUSE_OPENSSL aesxts_bench.c -o bench_openssl $(pkg-config --cflags --libs openssl)

iterations=2000000

./bench_wolfssl $iterations
./bench_openssl $iterations

