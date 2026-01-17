import streamlit as st
import cv2
import numpy as np
import base64
from PIL import Image
from utils import (
    _20221310106_generate_keys,
    _20221310106_sign_message,
    _20221310106_verify_message,
    _20221310106_generate_qr
)

st.set_page_config(page_title="RSA Digital Signature & QRIS", layout="wide")

st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        color: #4B0082;
        text-align: center;
        margin-bottom: 1rem;
    }
    .sub-header {
        font-size: 1.5rem;
        color: #333;
        margin-top: 1rem;
        margin-bottom: 0.5rem;
    }
    .stButton>button {
        background-color: #4B0082;
        color: white;
        border-radius: 8px;
    }
    .success-box {
        padding: 1rem;
        background-color: #d4edda;
        color: #155724;
        border-radius: 5px;
        margin-top: 1rem;
    }
    .error-box {
        padding: 1rem;
        background-color: #f8d7da;
        color: #721c24;
        border-radius: 5px;
        margin-top: 1rem;
    }
</style>
""", unsafe_allow_html=True)

st.markdown('<div class="main-header"> Digital Signature & QRIS Verification (RSA)</div>', unsafe_allow_html=True)
st.markdown("---")

# Session State for Keys
if 'private_key' not in st.session_state:
    st.session_state['private_key'] = None
if 'public_key' not in st.session_state:
    st.session_state['public_key'] = None

# Tabs for Sender and Receiver
tab_sender, tab_receiver = st.tabs([" Pengirim (Sender)", " Penerima (Receiver)"])

# --- SENDER SECTION ---
with tab_sender:
    st.markdown('<div class="sub-header">1. Key Generation</div>', unsafe_allow_html=True)
    
    col1, col2 = st.columns([1, 2])
    with col1:
        if st.button("Generate RSA Key Pair"):
            priv, pub = _20221310106_generate_keys()
            st.session_state['private_key'] = priv
            st.session_state['public_key'] = pub
            st.success("Keys Generated Successfully!")
    
    if st.session_state['public_key']:
        with st.expander("View Keys (Copy Public Key for Receiver)"):
            st.text_area("Public Key (Share this)", st.session_state['public_key'].decode('utf-8'), height=150)
            st.text_area("Private Key (Keep Secret)", st.session_state['private_key'].decode('utf-8'), height=150)

    st.markdown("---")
    st.markdown('<div class="sub-header">2. Sign Message</div>', unsafe_allow_html=True)
    
    message_input = st.text_area("Enter Message:", height=100)
    
    if st.button("Sign Message"):
        if not st.session_state['private_key']:
            st.error("Please generate keys first.")
        elif not message_input:
            st.error("Please enter a message.")
        else:
            # Sign the message
            signature, msg_hash = _20221310106_sign_message(st.session_state['private_key'], message_input)
            
            col_res1, col_res2 = st.columns(2)
            
            with col_res1:
                st.info(f"**SHA-256 Hash:**\n{msg_hash}")
                st.success("**Digital Signature Generated!**")
                st.text_area("Signature (Base64)", signature, height=100)
            
            with col_res2:
                st.markdown("**QRIS (Signature QR Code)**")
                # Generate QR
                qr_img = _20221310106_generate_qr(signature)
                st.image(qr_img, caption="Scan or Save this QR Code", width=250)
                
                # Download Button
                st.download_button(
                    label="Download QR Code",
                    data=qr_img,
                    file_name="signature_qr.png",
                    mime="image/png"
                )

# --- RECEIVER SECTION ---
with tab_receiver:
    st.markdown('<div class="sub-header">Verify Message</div>', unsafe_allow_html=True)
    
    rec_public_key = st.text_area("1. Enter Sender's Public Key", height=150)
    rec_message = st.text_area("2. Enter Received Message", height=100)
    
    st.markdown("### 3. Upload Signature (QRIS)")
    uploaded_file = st.file_uploader("Upload QR Code Image containing Signature", type=['png', 'jpg', 'jpeg'])
    
    signature_to_verify = None
    
    if uploaded_file is not None:
        # Decode QR
        file_bytes = np.asarray(bytearray(uploaded_file.read()), dtype=np.uint8)
        opencv_image = cv2.imdecode(file_bytes, 1)
        
        detector = cv2.QRCodeDetector()
        data, bbox, straight_qrcode = detector.detectAndDecode(opencv_image)
        
        if data:
            st.success("QR Code Decoded Successfully!")
            signature_to_verify = data
            with st.expander("View Decoded Signature"):
                st.code(signature_to_verify)
        else:
            st.error("Could not decode QR code. Please ensure the image is clear.")
            
    st.markdown("**OR Enter Signature Manually**")
    manual_signature = st.text_input("Paste Signature HERE (if not using QR)")
    if manual_signature:
        signature_to_verify = manual_signature

    if st.button("Verify Signature"):
        if not rec_public_key:
            st.warning("Public Key is required.")
        elif not rec_message:
            st.warning("Message is required.")
        elif not signature_to_verify:
            st.warning("Signature is required (Upload QR or paste text).")
        else:
            # Verify
            is_valid = _20221310106_verify_message(
                rec_public_key.encode('utf-8') if isinstance(rec_public_key, str) else rec_public_key, 
                rec_message, 
                signature_to_verify
            )
            
            if is_valid:
                st.markdown('<div class="success-box">✅ <b>VERIFIED:</b> The signature is VALID and the message is authentic.</div>', unsafe_allow_html=True)
                st.markdown(f"**Original Message:** {rec_message}")
            else:
                st.markdown('<div class="error-box">❌ <b>INVALID:</b> The signature does NOT match the message or key.</div>', unsafe_allow_html=True)
