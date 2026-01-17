import qrcode
from io import BytesIO
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import base64

def _20221310106_generate_keys():
    """
    Generates a 2048-bit RSA key pair.
    Returns:
        private_key (bytes): PEM encoded private key
        public_key (bytes): PEM encoded public key
    """
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return private_key, public_key

def _20221310106_sign_message(private_key_pem, message):
    """
    Signs a message using the private key.
    Args:
        private_key_pem (bytes): PEM encoded private key
        message (str): The message to sign
    Returns:
        signature_b64 (str): Base64 encoded signature
        message_hash (str): Hex representation of valid SHA256 hash
    """
    key = RSA.import_key(private_key_pem)
    h = SHA256.new(message.encode('utf-8'))
    signature = pkcs1_15.new(key).sign(h)
    return base64.b64encode(signature).decode('utf-8'), h.hexdigest()

def _20221310106_verify_message(public_key_pem, message, signature_b64):
    """
    Verifies a message signature using the public key.
    Args:
        public_key_pem (bytes): PEM encoded public key
        message (str): The original message
        signature_b64 (str): Base64 encoded signature
    Returns:
        bool: True if valid, False otherwise
    """
    try:
        key = RSA.import_key(public_key_pem)
        h = SHA256.new(message.encode('utf-8'))
        signature = base64.b64decode(signature_b64)
        pkcs1_15.new(key).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False

def _20221310106_generate_qr(data):
    """
    Generates a QR code from string data.
    Args:
        data (str): Data to encode in QR
    Returns:
        BytesIO: Image buffer containing the QR code
    """
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(data)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    
    # Save to BytesIO to return as image
    img_buffer = BytesIO()
    img.save(img_buffer, format="PNG")
    img_buffer.seek(0)
    return img_buffer
