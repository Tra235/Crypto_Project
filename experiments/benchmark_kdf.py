import csv
import hashlib
import os
import time

from pwmanager.crypto import derive_key

PASSWORD = "benchmark-password"
SALT = os.urandom(16)
RUNS = 3


def average_seconds(fn) -> float:
    fn()  # warm-up run, not timed
    times = []
    for _ in range(RUNS):
        start = time.perf_counter()
        fn()
        times.append(time.perf_counter() - start)
    return sum(times) / len(times)


def main():
    rows = []

    print("Argon2id (parallelism=4)")
    print(f"{'time_cost':>9} {'memory':>10} {'sec/guess':>10} {'guesses/sec':>12}")
    for time_cost, memory_kib in [(1, 8192), (2, 16384), (3, 65536), (3, 131072), (4, 262144)]:
        secs = average_seconds(lambda: derive_key(PASSWORD, SALT, time_cost, memory_kib, 4))
        label = f"{memory_kib // 1024} MiB"
        print(f"{time_cost:>9} {label:>10} {secs:>10.4f} {1 / secs:>12.1f}")
        rows.append(["argon2id", f"t={time_cost}, m={label}", round(secs, 4), round(1 / secs, 1)])

    print("\nPBKDF2-HMAC-SHA256")
    print(f"{'iterations':>10} {'sec/guess':>10} {'guesses/sec':>12}")
    for iterations in [1_000, 10_000, 100_000, 600_000, 1_000_000]:
        secs = average_seconds(
            lambda: hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), SALT, iterations, 32)
        )
        print(f"{iterations:>10} {secs:>10.4f} {1 / secs:>12.1f}")
        rows.append(["pbkdf2", f"iterations={iterations}", round(secs, 4), round(1 / secs, 1)])

    os.makedirs("docs", exist_ok=True)
    with open("docs/benchmark_results.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["kdf", "settings", "seconds_per_guess", "guesses_per_second"])
        writer.writerows(rows)
    print("\nSaved to docs/benchmark_results.csv")


if __name__ == "__main__":
    main()