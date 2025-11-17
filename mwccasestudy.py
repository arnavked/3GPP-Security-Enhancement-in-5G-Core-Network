import sys
from Cryptodome.PublicKey import ECC
from Cryptodome.Cipher import ChaCha20_Poly1305
from Cryptodome.Hash import SHA256
from Cryptodome.Random import get_random_bytes
from Cryptodome.Protocol.KDF import HKDF
import matplotlib.pyplot as plt
import time

# Custom ECIES implementation to replace the missing Cryptodome.Cipher.ECIES
# This class mimics the expected API for ECIES encryption and decryption.
class ECIES:
    def __init__(self, key, is_encrypting=True, ephemeral_key_pub=None, nonce=None):
        self._key = key # This will be the recipient's public key for encrypt, or own private key for decrypt
        self._is_encrypting = is_encrypting
        self._ephemeral_key_pub = ephemeral_key_pub
        self._nonce = nonce
        self.ephemeral_key = None # Public part of ephemeral key generated during encryption

        if self._is_encrypting:
            # Generate ephemeral key pair for encryption
            self._ephemeral_private_key = ECC.generate(curve='P-256')
            self.ephemeral_key = self._ephemeral_private_key.public_key()
            # Shared secret for encryption: Recipient's public key point * UE's ephemeral private scalar
            shared_secret_point = self._key.pointQ * self._ephemeral_private_key.d
            self._shared_secret = shared_secret_point.x.to_bytes(32, 'big') # Use x-coordinate as shared secret
            self._nonce = get_random_bytes(12) # Standard for ChaCha20-Poly1305

        else: # Decrypting
            # Shared secret for decryption: Sender's ephemeral public key point * Recipient's private scalar
            shared_secret_point = self._ephemeral_key_pub.pointQ * self._key.d
            self._shared_secret = shared_secret_point.x.to_bytes(32, 'big') # Use x-coordinate as shared secret
            if self._nonce is None:
                raise ValueError("Nonce must be provided for decryption.")

        # Derive symmetric key from shared secret using KDF
        # Using SHA256 as PRF and a 32-byte (256-bit) key
        self._symmetric_key = HKDF(self._shared_secret, 32, salt=b'', hashmod=SHA256, num_keys=1)
        self._cipher = ChaCha20_Poly1305.new(key=self._symmetric_key, nonce=self._nonce)

    @classmethod
    def new(cls, public_key_or_private_key, symmetric_algo_name, ephemeral_key=None, nonce=None):
        if symmetric_algo_name != 'ChaCha20-Poly1305':
            raise ValueError("Only 'ChaCha20-Poly1305' is supported for now.")

        if isinstance(public_key_or_private_key, ECC.EccKey):
            if public_key_or_private_key.has_private():
                # Decryption path: public_key_or_private_key is the recipient's private key
                if ephemeral_key is None or nonce is None:
                    raise ValueError("Ephemeral key (ECC public key) and nonce are required for decryption.")
                # ephemeral_key here is the public key of the ephemeral key pair
                return cls(public_key_or_private_key, is_encrypting=False, ephemeral_key_pub=ephemeral_key, nonce=nonce)
            else:
                # Encryption path: public_key_or_private_key is the recipient's public key
                if ephemeral_key is not None or nonce is not None:
                    raise ValueError("Ephemeral key and nonce are not used directly as input for ECIES encryption. They are generated internally.")
                return cls(public_key_or_private_key, is_encrypting=True)
        else:
            raise TypeError("Key must be an ECC.EccKey object.")

    def encrypt_and_digest(self, plaintext):
        if not self._is_encrypting:
            raise RuntimeError("Cannot encrypt with a decryption cipher object. Create a new ECIES instance for encryption.")
        ciphertext, tag = self._cipher.encrypt_and_digest(plaintext)
        return ciphertext, tag

    def decrypt_and_verify(self, ciphertext, tag):
        if self._is_encrypting:
            raise RuntimeError("Cannot decrypt with an encryption cipher object. Create a new ECIES instance for decryption.")
        plaintext = self._cipher.decrypt_and_verify(ciphertext, tag)
        return plaintext

    @property
    def nonce(self):
        return self._nonce

def demonstrate_4g_imsi_vulnerability():
    """
    Simulates the 4G "IMSI Catcher" vulnerability.
    The IMSI (SUPI) is sent in clear text.
    """
    print("--- 1. 4G-EPC ATTACH SIMULATION ---")

    # The subscriber's permanent identity
    imsi = "imsi-001010001234567"
    print(f"[UE]   Subscriber Identity (IMSI): {imsi}")

    # The UE sends its identity over the air
    print(f"[UE]   Sending Attach Request with identity: {imsi}")

    # An attacker intercepts the message
    print("---------------------------------")
    print("[ATTACKER] Eavesdropping on radio traffic...")
    intercepted_message = imsi
    print(f"[ATTACKER] Intercepted Identity: {intercepted_message}")
    print("[ATTACKER] Vulnerability confirmed. Subscriber can be tracked.")
    print("---------------------------------\n")
    # Return a dictionary of results for the summary table
    return {
        "network": "4G-EPC",
        "identity_sent": "IMSI (Clear Text)",
        "attacker_can_read": "Yes",
        "processing_overhead_ms": 0
    }

def demonstrate_5g_suci_solution():
    """
    Simulates the 5G Core SUCI solution.
    The SUPI is encrypted using the Home Network's public key.
    """
    print("--- 2. 5G-CORE REGISTRATION SIMULATION ---")

    # --- Home Network Side (UDM/SIDF) ---
    # The home network (e.g., Jio, Airtel) generates a public/private key pair.
    # The private key is kept secret on the SIDF (Subscription Identifier De-concealing Function).
    # The public key is provisioned onto the UE's USIM.
    print("[Network] Generating Home Network key pair (ECC P-256)...")
    start_time = time.perf_counter()
    home_network_private_key = ECC.generate(curve='P-256')
    home_network_public_key = home_network_private_key.public_key()
    key_gen_time = (time.perf_counter() - start_time) * 1000 # in ms
    print(f"[Network] Key generation complete. ({key_gen_time:.2f} ms)")

    # --- UE Side ---
    # The subscriber's permanent identity
    supi = "imsi-001010001234567".encode('utf-8')
    print(f"[UE]   Subscriber Identity (SUPI): {supi.decode()}")
    print("[UE]   Loading Home Network Public Key from USIM.")

    # The UE encrypts the SUPI using the public key to create a SUCI.
    print("[UE]   Encrypting SUPI into SUCI using ECIES...")

    start_time = time.perf_counter()
    # 1. UE creates a new cipher object with the H-Network's Public Key
    #    The ECIES implementation handles generating an ephemeral key pair.
    cipher = ECIES.new(home_network_public_key, 'ChaCha20-Poly1305')

    # 2. UE encrypts the SUPI. This generates the ciphertext AND
    #    the necessary parameters (ephemeral key, nonce, tag) to be sent.
    suci_ciphertext, tag = cipher.encrypt_and_digest(supi)
    encrypt_time = (time.perf_counter() - start_time) * 1000 # in ms

    # 3. These parameters *are* the SUCI payload, which are sent.
    #    (ephemeral_key, nonce, ciphertext, tag)
    #    We get them from the cipher object *after* encrypting.
    ue_ephemeral_key = cipher.ephemeral_key
    ue_nonce = cipher.nonce

    print(f"[UE]   Sending Registration Request with SUCI payload: ({encrypt_time:.2f} ms to encrypt)")
    print(f"       - Ephemeral Key: {ue_ephemeral_key.export_key(format='SEC1').hex()[:30]}...")
    print(f"       - Nonce:         {ue_nonce.hex()}")
    print(f"       - Ciphertext:    {suci_ciphertext.hex()}")
    print(f"       - Tag:           {tag.hex()}")


    # --- Attacker Side ---
    print("---------------------------------")
    print("[ATTACKER] Eavesdropping on radio traffic...")
    print(f"[ATTACKER] Intercepted SUCI Ciphertext: {suci_ciphertext.hex()}")
    print("[ATTACKER] This is encrypted. I cannot read the SUPI. Attack failed.")
    print("---------------------------------\n")

    # --- Network Side (AMF -> UDM/SIDF) ---
    print(f"[AMF]  Receives SUCI payload, cannot decrypt. Forwarding to UDM/SIDF...")
    print(f"[SIDF] Received SUCI. Loading Home Network Private Key...")

    # The SIDF uses its private key and the parameters from the UE
    # to reconstruct the cipher and decrypt the message.
    start_time = time.perf_counter()
    try:
        decrypt_cipher = ECIES.new(
            home_network_private_key,
            'ChaCha20-Poly1305',
            ephemeral_key=ue_ephemeral_key,
            nonce=ue_nonce
        )

        # SIDF decrypts the ciphertext using the tag to verify integrity
        decrypted_supi = decrypt_cipher.decrypt_and_verify(suci_ciphertext, tag)
        decrypt_time = (time.perf_counter() - start_time) * 1000 # in ms

        print(f"[SIDF] Decryption successful. ({decrypt_time:.2f} ms)")
        print(f"[SIDF] De-concealed SUPI: {decrypted_supi.decode()}")
        print("[SIDF] Subscriber authenticated. Proceeding with 5G-AKA.")

        # Return results for the summary table and plot
        return {
            "network": "5G-Core",
            "identity_sent": "SUCI (Encrypted)",
            "attacker_can_read": "No",
            "processing_overhead_ms": encrypt_time + decrypt_time,
            "timings": (key_gen_time, encrypt_time, decrypt_time)
        }

    except (ValueError, KeyError) as e:
        print(f"[SIDF] Decryption FAILED. Authentication rejected. Error: {e}")
        return {
            "network": "5G-Core",
            "identity_sent": "SUCI (Encrypted)",
            "attacker_can_read": "No",
            "processing_overhead_ms": "N/A (Decryption Failed)",
            "timings": (0, 0, 0)
        }

def print_summary_table(results_4g, results_5g):
    """
    Generates a clean, text-based summary table for the case study.
    This is the "something else" you asked for.
    """
    print("\n\n**********************************************")
    print("      Case Study Summary: 4G vs 5G         ")
    print("**********************************************")

    # Calculate total 5G overhead
    overhead_5g = results_5g['processing_overhead_ms']
    if isinstance(overhead_5g, float):
        overhead_5g_str = f"{overhead_5g:.2f} ms"
    else:
        overhead_5g_str = "N/A"

    # Data for the table
    data = [
        ("Feature", "4G-EPC (Legacy)", "5G-Core (Enhanced)"),
        ("Identity Protection", "None (Clear Text IMSI)", "ECIES Encryption (SUCI)"),
        ("Vulnerable to IMSI Catcher?", results_4g['attacker_can_read'], results_5g['attacker_can_read']),
        ("Crypto Overhead (UE + Network)", f"{results_4g['processing_overhead_ms']} ms", overhead_5g_str)
    ]

    # Calculate column widths
    col_widths = [max(len(str(item)) for item in col) for col in zip(*data)]

    # Print the table
    # Print Header
    print(f"| {data[0][0]:<{col_widths[0]}} | {data[0][1]:<{col_widths[1]}} | {data[0][2]:<{col_widths[2]}} |")
    # Print Separator
    print(f"|{'-' * (col_widths[0] + 2)}|{'-' * (col_widths[1] + 2)}|{'-' * (col_widths[2] + 2)}|")
    # Print Rows
    for row in data[1:]:
        print(f"| {row[0]:<{col_widths[0]}} | {row[1]:<{col_widths[1]}} | {row[2]:<{col_widths[2]}} |")

    print("\n**********************************************")


def plot_processing_overhead(timings):
    """
    Generates a new, more professional bar chart showing the
    processing latency (overhead) of the 5G security functions.
    """
    print("\nGenerating processing overhead plot...")

    try:
        categories = ['Key Gen (Network)', 'Encrypt (UE)', 'Decrypt (SIDF)']
        times_ms = list(timings) # (key_gen_time, encrypt_time, decrypt_time)

        colors = ['#FF9999', '#66B3FF', '#99FF99']

        plt.figure(figsize=(10, 6))
        bars = plt.bar(categories, times_ms, color=colors, edgecolor='black')

        plt.ylabel('Processing Time (milliseconds)', fontsize=12)
        plt.title('5G (ECIES) Cryptographic Processing Overhead', fontsize=14, fontweight='bold')
        plt.grid(axis='y', linestyle='--', alpha=0.7)

        # Add labels to bars
        for bar in bars:
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width() / 2, height,
                     f'{height:.2f} ms',
                     ha='center', va='bottom',
                     fontsize=11)

        print("Plot generated. Close the plot window to exit.")
        #
        plt.show()

    except ImportError:
        print("\n[PLOT FAILED] Could not generate plot. Matplotlib library not found.")
        print("Please run: !pip install matplotlib")

if __name__ == "__main__":
    print("****************************************")
    print("  4G vs 5G Subscriber Identity Analysis ")
    print("****************************************\n")

    results_4g = demonstrate_4g_imsi_vulnerability()
    print("****************************************\n")
    results_5g = demonstrate_5g_suci_solution()

    # Generate the text-based summary table
    print_summary_table(results_4g, results_5g)

    # Generate the new, quantitative bar chart
    if results_5g and "timings" in results_5g:
        plot_processing_overhead(results_5g['timings'])
