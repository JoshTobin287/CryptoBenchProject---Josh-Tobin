import argparse
import csv
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    mldsa,
    mlkem,
    padding,
    rsa,
    x25519,
)

from cryptography.hazmat.primitives.ciphers.aead import(
    AESGCM,
    AESGCMSIV,
    ChaCha20Poly1305,
)


#Number of measurements required for the cryptoBench Projetc
NORMAL_RUNS = 101
RSA_KEYGEN_RUNS = 21


def measure(writer, algorithm, operation, function, runs, part="kem"):
    """Time an operation and write every result to CSV."""

    for run in range(runs):
        start = time.perf_counter_ns()
        function()
        end = time.perf_counter_ns()

        elapsed = end - start

        writer.writerow([
            part,
            algorithm,
            operation,
            0,
            run,
            elapsed
        ])

    print(f"  Completed: {algorithm} - {operation}")


def create_oaep():
    """Create the OAEP padding configuration."""

    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )


def encapsulate_rsa(public_key, oaep):
    """Generate 32 random bytes and encrypt them."""

    secret = os.urandom(32)
    ciphertext = public_key.encrypt(secret, oaep)

    return ciphertext, secret


def encapsulate_ecdh(public_key, curve):
    """Generate an ephemeral ECDH key and exchange a secret."""

    ephemeral_private = ec.generate_private_key(curve)

    secret = ephemeral_private.exchange(
        ec.ECDH(),
        public_key
    )

    ciphertext = ephemeral_private.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    )

    return ciphertext, secret


def decapsulate_ecdh(private_key, curve, ciphertext):
    """Load the ephemeral public key and recover the shared secret."""

    ephemeral_public = ec.EllipticCurvePublicKey.from_encoded_point(
        curve,
        ciphertext
    )

    return private_key.exchange(
        ec.ECDH(),
        ephemeral_public
    )


def encapsulate_x25519(public_key):
    """Generate an ephemeral X25519 key and exchange a secret."""

    ephemeral_private = x25519.X25519PrivateKey.generate()

    secret = ephemeral_private.exchange(public_key)

    ciphertext = ephemeral_private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )

    return ciphertext, secret


def encapsulate_mlkem(public_key):
    """Use ML-KEM to generate a shared secret and ciphertext."""

    secret, ciphertext = public_key.encapsulate()

    return ciphertext, secret


def run_algorithm(writer, name, keygen, encapsulate,
                  decapsulate, quick=False, rsa_keygen=False):

    print(f"\nStarting {name}...")

    #Use fewer runs for development tests only.
    if quick:
        operation_runs = 3
        keygen_runs = 3
    else:
        operation_runs = NORMAL_RUNS
        keygen_runs = RSA_KEYGEN_RUNS if rsa_keygen else NORMAL_RUNS

    #Benchmark key generation.
    measure(
        writer,
        name,
        "keygen",
        keygen,
        keygen_runs
    )

    #Generate one key pair outside the timing for other operations.
    private_key = keygen()
    public_key = private_key.public_key()

    #Prepare the ciphertext and expected shared secret outside timing.
    ciphertext, expected_secret = encapsulate(public_key)

    #heck that decapsulation produces the correct shared secret.
    recovered_secret = decapsulate(private_key, ciphertext)

    if recovered_secret != expected_secret:
        raise RuntimeError(f"Shared secret mismatch for {name}")

    print("  Shared secret verification successful.")

    #Benchmark encapsulation.
    measure(
        writer,
        name,
        "encapsulate",
        lambda: encapsulate(public_key),
        operation_runs
    )

    #Benchmark decapsulation using the same ciphertext each time.
    measure(
        writer,
        name,
        "decapsulate",
        lambda: decapsulate(private_key, ciphertext),
        operation_runs
    )


def run_kem(writer, quick=False, selected_algorithm=None):

    algorithms = []

    #RSA-OAEP-3072
    oaep_3072 = create_oaep()

    algorithms.append((
        "RSA-OAEP-3072",
        lambda: rsa.generate_private_key(
            public_exponent=65537,
            key_size=3072
        ),
        lambda public: encapsulate_rsa(public, oaep_3072),
        lambda private, ciphertext: private.decrypt(
            ciphertext, oaep_3072
        ),
        True
    ))

    #RSA-OAEP-7680
    oaep_7680 = create_oaep()

    algorithms.append((
        "RSA-OAEP-7680",
        lambda: rsa.generate_private_key(
            public_exponent=65537,
            key_size=7680
        ),
        lambda public: encapsulate_rsa(public, oaep_7680),
        lambda private, ciphertext: private.decrypt(
            ciphertext, oaep_7680
        ),
        True
    ))

    #ECDH curves
    curves = [
        ("ECDH-P-256", ec.SECP256R1()),
        ("ECDH-P-384", ec.SECP384R1()),
        ("ECDH-P-521", ec.SECP521R1()),
    ]

    for name, curve in curves:
        algorithms.append((
            name,
            lambda curve=curve: ec.generate_private_key(curve),
            lambda public, curve=curve: encapsulate_ecdh(public, curve),
            lambda private, ciphertext, curve=curve:
                decapsulate_ecdh(private, curve, ciphertext),
            False
        ))

    #X25519
    algorithms.append((
        "X25519",
        x25519.X25519PrivateKey.generate,
        encapsulate_x25519,
        lambda private, ciphertext:
            private.exchange(
                x25519.X25519PublicKey.from_public_bytes(ciphertext)
            ),
        False
    ))

    #ML-KEM-768
    algorithms.append((
        "ML-KEM-768",
        mlkem.MLKEM768PrivateKey.generate,
        encapsulate_mlkem,
        lambda private, ciphertext: private.decapsulate(ciphertext),
        False
    ))

    #ML-KEM-1024
    algorithms.append((
        "ML-KEM-1024",
        mlkem.MLKEM1024PrivateKey.generate,
        encapsulate_mlkem,
        lambda private, ciphertext: private.decapsulate(ciphertext),
        False
    ))

    for name, keygen, encapsulate, decapsulate, is_rsa in algorithms:

        if selected_algorithm and name != selected_algorithm:
            continue

        run_algorithm(
            writer,
            name,
            keygen,
            encapsulate,
            decapsulate,
            quick,
            is_rsa
        )

def run_signatures(writer, quick=False):

    message = os.urandom(1024)

    if quick:
        operation_runs = 3
        normal_keygen_runs = 3
    else:
        operation_runs = NORMAL_RUNS
        normal_keygen_runs = NORMAL_RUNS

    algorithms = []

    #RSA-PSS-3072
    algorithms.append((
        "RSA-PSS-3072",
        lambda: rsa.generate_private_key(
            public_exponent=65537,
            key_size=3072
        ),
        hashes.SHA256(),
        True
    ))

    #RSA-PSS-7680
    algorithms.append((
        "RSA-PSS-7680",
        lambda: rsa.generate_private_key(
            public_exponent=65537,
            key_size=7680
        ),
        hashes.SHA256(),
        True
    ))

    #ECDSA
    curves = [
        ("ECDSA-P-256", ec.SECP256R1(), hashes.SHA256()),
        ("ECDSA-P-384", ec.SECP384R1(), hashes.SHA384()),
        ("ECDSA-P-521", ec.SECP521R1(), hashes.SHA512()),
    ]

    for name, curve, algorithm_hash in curves:
        algorithms.append((
            name,
            lambda curve=curve: ec.generate_private_key(curve),
            algorithm_hash,
            False
        ))

    #Ed25519
    algorithms.append((
        "Ed25519",
        ed25519.Ed25519PrivateKey.generate,
        None,
        False
    ))

    #ML-DSA
    algorithms.append((
        "ML-DSA-44",
        mldsa.MLDSA44PrivateKey.generate,
        None,
        False
    ))

    algorithms.append((
        "ML-DSA-65",
        mldsa.MLDSA65PrivateKey.generate,
        None,
        False
    ))

    algorithms.append((
        "ML-DSA-87",
        mldsa.MLDSA87PrivateKey.generate,
        None,
        False
    ))

    for name, keygen, algorithm_hash, is_rsa in algorithms:

        print(f"\nStarting {name}...")

        keygen_runs = (
            3 if quick else RSA_KEYGEN_RUNS
        ) if is_rsa else normal_keygen_runs

        #Benchmark key generation.
        measure(
            writer,
            name,
            "keygen",
            keygen,
            keygen_runs,
            part="signature"
        )

        #Generate one key pair outside the timing.
        private_key = keygen()
        public_key = private_key.public_key()

        #Define signing and verification operations.
        if name.startswith("RSA-PSS"):

            signature_padding = padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=hashes.SHA256().digest_size
            )

            sign_operation = lambda: private_key.sign(
                message,
                signature_padding,
                hashes.SHA256()
            )

            signature = sign_operation()

            verify_operation = lambda: public_key.verify(
                signature,
                message,
                signature_padding,
                hashes.SHA256()
            )

        elif name.startswith("ECDSA"):

            sign_operation = lambda: private_key.sign(
                message,
                ec.ECDSA(algorithm_hash)
            )

            signature = sign_operation()

            verify_operation = lambda: public_key.verify(
                signature,
                message,
                ec.ECDSA(algorithm_hash)
            )

        else:

            sign_operation = lambda: private_key.sign(message)

            signature = sign_operation()

            verify_operation = lambda: public_key.verify(
                signature,
                message
            )

        #Check that the signature is valid.
        verify_operation()
        print("  Signature verification successful.")

        #Benchmark signing.
        measure(
            writer,
            name,
            "sign",
            sign_operation,
            operation_runs,
            part="signature"
        )

        #Benchmark verification using the same signature.
        measure(
            writer,
            name,
            "verify",
            verify_operation,
            operation_runs,
            part="signature"
        )

def run_aead(writer, quick=False):

    if quick:
        runs = 3
    else:
        runs = NORMAL_RUNS

    message_sizes = [
        64,
        1024,
        16384,
        1048576
    ]

    algorithms = [
        ("AES-128-GCM", AESGCM, 16),
        ("AES-256-GCM", AESGCM, 32),
        ("ChaCha20-Poly1305", ChaCha20Poly1305, 32),
        ("AES-256-GCM-SIV", AESGCMSIV, 32),
    ]

    for name, algorithm_class, key_size in algorithms:

        print(f"\nStarting {name}...")

        for message_size in message_sizes:

            print(f"  Testing message size: {message_size} bytes")

            #Generate one random key for this algorithm and message size.
            key = os.urandom(key_size)
            cipher = algorithm_class(key)

            #Generate the message before timing.
            message = os.urandom(message_size)

            #Prepare a valid ciphertext for the decryption test.
            test_nonce = os.urandom(12)
            test_ciphertext = cipher.encrypt(
                test_nonce,
                message,
                None
            )

            #Check that decryption works.
            recovered_message = cipher.decrypt(
                test_nonce,
                test_ciphertext,
                None
            )

            if recovered_message != message:
                raise RuntimeError(
                    f"Decryption failed for {name}"
                )

            print("  Encryption/decryption check successful.")

            #Benchmark encryption.
            for run in range(runs):

                #Generate a fresh nonce outside the timer.
                nonce = os.urandom(12)

                start = time.perf_counter_ns()

                ciphertext = cipher.encrypt(
                    nonce,
                    message,
                    None
                )

                end = time.perf_counter_ns()

                writer.writerow([
                    "aead",
                    name,
                    "encrypt",
                    message_size,
                    run,
                    end - start
                ])

            print("  Encryption benchmark completed.")

            #Benchmark decryption using the same prepared ciphertext.
            for run in range(runs):

                start = time.perf_counter_ns()

                cipher.decrypt(
                    test_nonce,
                    test_ciphertext,
                    None
                )

                end = time.perf_counter_ns()

                writer.writerow([
                    "aead",
                    name,
                    "decrypt",
                    message_size,
                    run,
                    end - start
                ])

            print("  Decryption benchmark completed.")


def main():

    parser = argparse.ArgumentParser(
        description="CryptoBench cryptographic benchmarking program"
    )

    parser.add_argument(
        "output_dir",
        help="Directory where raw.csv will be saved"
    )

    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run a short development test, not final measurements"
    )

    parser.add_argument(
        "--algorithm",
        help="Run one selected key-establishment algorithm"
    )

    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    csv_path = output_dir / "raw.csv"

    with csv_path.open("w", newline="", encoding="utf-8") as file:

        writer = csv.writer(file)

        writer.writerow([
            "part",
            "algorithm",
            "operation",
            "message_bytes",
            "run",
            "nanoseconds"
        ])

        #Run key-establishment benchmarks.
        run_kem(
            writer,
            quick=args.quick,
            selected_algorithm=args.algorithm
        )

        #Run digital-signature benchmarks.
        if not args.algorithm:
            run_signatures(
                writer,
                quick=args.quick
            )

        # un AEAD benchmarks.
        if not args.algorithm:
            run_aead(
                writer,
                quick=args.quick
            )

    print("\nCryptoBench benchmarks finished.")
    print(f"Results saved to: {csv_path}")


if __name__ == "__main__":
    main()
