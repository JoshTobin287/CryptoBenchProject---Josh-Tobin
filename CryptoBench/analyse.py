import csv
import statistics
import sys
from pathlib import Path
import matplotlib.pyplot as plt

def calculate_statistics(values):
    """
    Calculate the median and interquartile range.
    """

    median = statistics.median(values)

    quartiles = statistics.quantiles(
        values,
        n=4
    )

    q1 = quartiles[0]
    q3 = quartiles[2]

    iqr = q3 - q1

    return median, iqr

def load_results(csv_path):

    results = {}

    with open(csv_path, "r", newline="", encoding="utf-8") as file:

        reader = csv.DictReader(file)

        for row in reader:

            #Ignore run 0 (warm-up).
            if int(row["run"]) == 0:
                continue

            part = row["part"]
            algorithm = row["algorithm"]
            operation = row["operation"]
            message_bytes = int(row["message_bytes"])
            nanoseconds = int(row["nanoseconds"])

            key = (
                part,
                algorithm,
                operation,
                message_bytes
            )

            if key not in results:
                results[key] = []

            results[key].append(nanoseconds)

    return results

def display_results(results):

    print("\nCRYPTOBENCH RESULTS")
    print("=" * 90)

    print(
        f"{'Part':<12}"
        f"{'Algorithm':<25}"
        f"{'Operation':<15}"
        f"{'Message (B)':<15}"
        f"{'Median (ms)':<15}"
        f"{'IQR (ms)':<15}"
    )

    print("-" * 90)

    for key, values in results.items():

        part, algorithm, operation, message_bytes = key

        median, iqr = calculate_statistics(values)

        #Convert nanoseconds to milliseconds.
        median_ms = median / 1_000_000
        iqr_ms = iqr / 1_000_000

        print(
            f"{part:<12}"
            f"{algorithm:<25}"
            f"{operation:<15}"
            f"{message_bytes:<15}"
            f"{median_ms:<15.3g}"
            f"{iqr_ms:<15.3g}"
        )

def main():

    if len(sys.argv) != 2:

        print("Usage: python analyse.py path/to/raw.csv")
        return

    csv_path = Path(sys.argv[1])

    if not csv_path.exists():

        print(f"Error: File not found: {csv_path}")
        return

    results = load_results(csv_path)

    if not results:

        print("No benchmark results found.")
        return

    display_results(results)

    output_dir = csv_path.parent

    plot_key_establishment(results, output_dir)

    plot_digital_signatures(results, output_dir)

    plot_aead(results, output_dir)

def plot_key_establishment(results, output_dir):

    algorithms = []

    for key in results:
        part, algorithm, operation, message_bytes = key

        if part == "kem" and algorithm not in algorithms:
            algorithms.append(algorithm)

    operations = ["keygen", "encapsulate", "decapsulate"]

    x_positions = list(range(len(algorithms)))
    bar_width = 0.25

    plt.figure(figsize=(14, 7))

    for index, operation in enumerate(operations):

        values = []

        for algorithm in algorithms:

            key = ("kem", algorithm, operation, 0)

            if key in results:
                median, iqr = calculate_statistics(results[key])
                values.append(median / 1_000_000)
            else:
                values.append(0)

        positions = [
            x + (index - 1) * bar_width
            for x in x_positions
        ]

        plt.bar(
            positions,
            values,
            bar_width,
            label=operation
        )

    plt.xlabel("Key Establishment Algorithm")
    plt.ylabel("Median Time (ms)")
    plt.title("Key Establishment Performance")
    plt.xticks(x_positions, algorithms, rotation=35, ha="right")
    plt.yscale("log")
    plt.legend()
    plt.grid(axis="y", alpha=0.3)
    plt.tight_layout()

    output_path = output_dir / "key_establishment.png"

    plt.savefig(output_path, dpi=300)
    plt.close()

    print(f"Key establishment graph saved to: {output_path}")



def plot_digital_signatures(results, output_dir):

    algorithms = []

    for key in results:
        part, algorithm, operation, message_bytes = key

        if part == "signature" and algorithm not in algorithms:
            algorithms.append(algorithm)

    operations = ["keygen", "sign", "verify"]

    x_positions = list(range(len(algorithms)))
    bar_width = 0.25

    plt.figure(figsize=(14, 7))

    for index, operation in enumerate(operations):

        values = []

        for algorithm in algorithms:

            key = ("signature", algorithm, operation, 0)

            if key in results:
                median, iqr = calculate_statistics(results[key])
                values.append(median / 1_000_000)
            else:
                values.append(0)

        positions = [
            x + (index - 1) * bar_width
            for x in x_positions
        ]

        plt.bar(
            positions,
            values,
            bar_width,
            label=operation
        )

    plt.xlabel("Digital Signature Algorithm")
    plt.ylabel("Median Time (ms)")
    plt.title("Digital Signature Performance")
    plt.xticks(x_positions, algorithms, rotation=35, ha="right")
    plt.yscale("log")
    plt.legend()
    plt.grid(axis="y", alpha=0.3)
    plt.tight_layout()

    output_path = output_dir / "digital_signatures.png"

    plt.savefig(output_path, dpi=300)
    plt.close()

    print(f"Digital signatures graph saved to: {output_path}")

def plot_aead(results, output_dir):

    algorithms = [
        "AES-128-GCM",
        "AES-256-GCM",
        "ChaCha20-Poly1305",
        "AES-256-GCM-SIV"
    ]

    message_sizes = [64, 1024, 16384, 1048576]

    plt.figure(figsize=(10, 7))

    for algorithm in algorithms:

        medians = []

        for message_size in message_sizes:

            key = (
                "aead",
                algorithm,
                "encrypt",
                message_size
            )

            if key in results:
                median, iqr = calculate_statistics(results[key])
                medians.append(median / 1_000_000)
            else:
                medians.append(None)

        valid_sizes = [
            size for size, median in zip(message_sizes, medians)
            if median is not None
        ]

        valid_medians = [
            median for median in medians
            if median is not None
        ]

        plt.plot(
            valid_sizes,
            valid_medians,
            marker="o",
            label=algorithm
        )

    plt.xlabel("Message Size (bytes)")
    plt.ylabel("Median Encryption Time (ms)")
    plt.title("AEAD Encryption Performance")
    plt.xscale("log")
    plt.yscale("log")
    plt.legend()
    plt.grid(True, which="both", alpha=0.3)
    plt.tight_layout()

    output_path = output_dir / "aead_performance.png"

    plt.savefig(output_path, dpi=300)
    plt.close()

    print(f"AEAD graph saved to: {output_path}")

if __name__ == "__main__":
    main()

