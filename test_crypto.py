from utils import _20221310106_generate_keys, _20221310106_sign_message, _20221310106_verify_message

def test_flow():
    print("1. Generating Keys...")
    priv, pub = _20221310106_generate_keys()
    print("   Keys generated.")

    msg = "Test Message"
    print(f"2. Signing Message: '{msg}'")
    try:
        signature, msg_hash = _20221310106_sign_message(priv, msg)
        print(f"   Signature generated. Hash: {msg_hash}")
    except Exception as e:
        print(f"   FAIL: Signing error: {e}")
        return

    print("3. Verifying (Correct Message)...")
    valid = _20221310106_verify_message(pub, msg, signature)
    if valid:
        print("   PASS: Signature Verified.")
    else:
        print("   FAIL: Signature Verification Failed.")

    print("4. Verifying (Tampered Message)...")
    tampered_msg = "Test Message Modified"
    valid_tampered = _20221310106_verify_message(pub, tampered_msg, signature)
    if not valid_tampered:
        print("   PASS: Tampered Message Rejected.")
    else:
        print("   FAIL: Tampered Message Accepted (Security Issue).")

if __name__ == "__main__":
    test_flow()
