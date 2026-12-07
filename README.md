# AES Text Encryption for Windows

[English](README.md) | [中文](README_CN.md)

Encrypt and decrypt text offline on Windows with AES-256-GCM and a passphrase, or open legacy AES-ECB ciphertext in Base64 or hex.

## Encrypt and Decrypt Text

1. Download the [English Windows executable](https://github.com/SanJerry007/AES-ECB-Minimal-Windows/raw/refs/heads/master/EN/AES-ECB-Tool.exe) and run it. The window opens in **ECB** mode. Select **GCM** for new text.
2. Enter your text and a passphrase, choose `base64` or `hex`, then click **Encrypt**. Copy the full encrypted output and keep the passphrase separately. A lost passphrase cannot be recovered.
3. To decrypt, paste that output into the input field, select **GCM** and the same format, enter the same passphrase, and click **Decrypt**. GCM checks that the ciphertext is intact before returning the text.

GCM derives the key with scrypt and uses a fresh salt and nonce for each encryption. In a run with the bundled Python sources, the English version encrypted `AcmeCorp` into 72 Base64 characters or 104 hex characters. The Chinese version recovered the original text in both cases.

## Open Legacy ECB Text

Select **ECB** and match the original key, padding and ciphertext format. For a 128-, 192- or 256-bit key, enter 16, 24 or 32 ASCII characters respectively. The padding options are `ZeroPadding`, `PKCS7`, `AnsiX923`, `ISO10126` and `ISO97971`. ECB reveals repeated plaintext blocks and cannot detect tampering.

Earlier ECB-only interface:

![Earlier ECB-only Windows interface](imgs/example-en.png)

## Compare Encryption Tools

| Tool | When to Use It |
| --- | --- |
| AES-ECB-Minimal-Windows | Paste a line of text into a Windows app and copy the ciphertext, or match the padding of an older ECB message. |
| CyberChef | Build a recipe that combines AES with operations such as Base64 decoding. The recipe runs in your browser. [CyberChef README](https://github.com/gchq/CyberChef#how-it-works) |
| AES Crypt | Encrypt one or more whole files from Windows File Explorer. Each encrypted copy has an `.aes` extension. [AES Crypt Windows Guide](https://www.aescrypt.com/windows_aes_crypt.html) |

## Run from Python

From the repository root, use Python with Tkinter and install PyCryptodome.

```powershell
python -m pip install pycryptodome
python .\EN\AES-ECB-Tool.py
```

These commands rebuild the executable in `dist`.

```powershell
python -m pip install pyinstaller
python -m PyInstaller --onefile --windowed .\EN\AES-ECB-Tool.py
```
