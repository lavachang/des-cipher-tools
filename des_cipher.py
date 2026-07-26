import base64
import os
import tempfile
from typing import Optional

import gradio as gr
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad


def validate_key(key: str) -> str:
    if not isinstance(key, str):
        raise ValueError("金鑰格式錯誤，請輸入 8 個英文字元。")
    if len(key) != 8 or not all(ch.isascii() and ch.isalpha() for ch in key):
        raise ValueError("金鑰必須是 8 個英文字元，例如 security")
    return key


def _pad_bytes(data: bytes) -> bytes:
    return pad(data, DES.block_size)


def _unpad_bytes(data: bytes) -> bytes:
    return unpad(data, DES.block_size)


def encrypt_text(plaintext: str, key: str, mode: str) -> tuple[str, str, str]:
    key_value = validate_key(key)
    if not plaintext:
        raise ValueError("請輸入要加密的文字。")

    data = plaintext.encode("utf-8")
    if mode == "ECB":
        cipher = DES.new(key_value.encode("utf-8"), DES.MODE_ECB)
        ciphertext = cipher.encrypt(_pad_bytes(data))
        return base64.b64encode(ciphertext).decode("ascii"), "加密成功", ""

    iv = os.urandom(DES.block_size)
    cipher = DES.new(key_value.encode("utf-8"), DES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(_pad_bytes(data))
    return (
        base64.b64encode(ciphertext).decode("ascii"),
        "加密成功",
        base64.b64encode(iv).decode("ascii"),
    )


def decrypt_text(ciphertext_b64: str, key: str, mode: str, iv_b64: str = "") -> tuple[str, str, str]:
    key_value = validate_key(key)
    if not ciphertext_b64:
        raise ValueError("請輸入要解密的密文。")

    try:
        ciphertext = base64.b64decode(ciphertext_b64)
    except Exception as exc:
        raise ValueError("密文不是有效的 Base64 格式。") from exc

    if mode == "CBC":
        if not iv_b64:
            raise ValueError("CBC 模式下請輸入 IV。")
        try:
            iv = base64.b64decode(iv_b64)
        except Exception as exc:
            raise ValueError("IV 不是有效的 Base64 格式。") from exc
        if len(iv) != DES.block_size:
            raise ValueError("IV 長度必須是 8 bytes。")
        cipher = DES.new(key_value.encode("utf-8"), DES.MODE_CBC, iv)
        plaintext_bytes = _unpad_bytes(cipher.decrypt(ciphertext))
        return plaintext_bytes.decode("utf-8"), "解密成功", ""

    cipher = DES.new(key_value.encode("utf-8"), DES.MODE_ECB)
    plaintext_bytes = _unpad_bytes(cipher.decrypt(ciphertext))
    return plaintext_bytes.decode("utf-8"), "解密成功", ""


"""
def _write_temp_file(data: bytes, suffix: str) -> str:
    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=suffix, prefix="des_", dir=".")
    temp_file.write(data)
    temp_file.close()
    return temp_file.name
"""
def _write_temp_file(data: bytes, suffix: str) -> str:
    # 確保 suffix 包含句點，例如 .pdf 或 .enc.pdf
    if not suffix.startswith("."):
        suffix = "." + suffix
    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=suffix, prefix="des_", dir=".")
    temp_file.write(data)
    temp_file.close()
    return temp_file.name


"""
def _read_file_bytes(file_obj) -> bytes:
    if file_obj is None:
        raise ValueError("請先上傳檔案。")
    if isinstance(file_obj, (bytes, bytearray)):
        return bytes(file_obj)
    if isinstance(file_obj, str):
        with open(file_obj, "rb") as file_data:
            return file_data.read()
    if hasattr(file_obj, "__fspath__"):
        path = os.fspath(file_obj)
        with open(path, "rb") as file_data:
            return file_data.read()
    if hasattr(file_obj, "read"):
        data = file_obj.read()
        if isinstance(data, str):
            data = data.encode("utf-8")
        return bytes(data)
    if hasattr(file_obj, "name") and isinstance(file_obj.name, str):
        with open(file_obj.name, "rb") as file_data:
            return file_data.read()
    raise ValueError("不支援的檔案上傳型態。請使用二進位檔案上傳。")
    """

def _read_file_bytes(file_obj) -> bytes:
    if file_obj is None:
        raise ValueError("請先上傳檔案。")
        
    # 如果直接是二進位資料
    if isinstance(file_obj, (bytes, bytearray)):
        return bytes(file_obj)
        
    # 如果有 .name 屬性（Gradio 檔案物件常見情況）
    if hasattr(file_obj, "name") and isinstance(file_obj.name, str):
        with open(file_obj.name, "rb") as file_data:
            return file_data.read()
            
    # 如果是字串或 NamedString（代表暫存路徑）
    if isinstance(file_obj, str) or hasattr(file_obj, "__fspath__"):
        path = os.fspath(file_obj) if hasattr(file_obj, "__fspath__") else str(file_obj)
        with open(path, "rb") as file_data:
            return file_data.read()
            
    # 最後嘗試看它是不是檔案流
    if hasattr(file_obj, "read"):
        data = file_obj.read()
        if isinstance(data, str):
            data = data.encode("utf-8")
        return bytes(data)
        
    raise ValueError("不支援的檔案上傳型態。")


"""
def encrypt_file(file_obj, key: str, mode: str) -> tuple[Optional[str], str, str]:
    key_value = validate_key(key)
    data = _read_file_bytes(file_obj)
    if not data:
        raise ValueError("上傳的檔案內容為空。")

    if mode == "ECB":
        cipher = DES.new(key_value.encode("utf-8"), DES.MODE_ECB)
        encrypted = cipher.encrypt(_pad_bytes(data))
        output_path = _write_temp_file(encrypted, ".enc")
        return output_path, "加密成功，已產生下載檔案。", ""

    iv = os.urandom(DES.block_size)
    cipher = DES.new(key_value.encode("utf-8"), DES.MODE_CBC, iv)
    encrypted = cipher.encrypt(_pad_bytes(data))
    payload = iv + encrypted
    output_path = _write_temp_file(payload, ".enc")
    return output_path, "加密成功，CBC 版本已附帶隨機 IV。", ""
"""
def encrypt_file(file_obj, key: str, mode: str) -> tuple[Optional[str], str, str]:
    key_value = validate_key(key)
    data = _read_file_bytes(file_obj)
    if not data:
        raise ValueError("上傳的檔案內容為空。")

    # 🔑 核心修改：獲取上傳檔案的原始檔名
    orig_name = os.path.basename(file_obj.name if hasattr(file_obj, "name") else str(file_obj))
    suffix = f"_{orig_name}.enc"  # 產生如 des_xxxx_report.pdf.enc 的暫存檔

    if mode == "ECB":
        cipher = DES.new(key_value.encode("utf-8"), DES.MODE_ECB)
        encrypted = cipher.encrypt(_pad_bytes(data))
        output_path = _write_temp_file(encrypted, suffix)
        return output_path, "加密成功，已產生加密檔案。", ""

    iv = os.urandom(DES.block_size)
    cipher = DES.new(key_value.encode("utf-8"), DES.MODE_CBC, iv)
    encrypted = cipher.encrypt(_pad_bytes(data))
    payload = iv + encrypted
    output_path = _write_temp_file(payload, suffix)
    return output_path, "加密成功，CBC 版本已附帶隨機 IV。", ""


"""
def decrypt_file(file_obj, key: str, mode: str) -> tuple[Optional[str], str, str]:
    key_value = validate_key(key)
    data = _read_file_bytes(file_obj)
    if not data:
        raise ValueError("上傳的檔案內容為空。")

    if mode == "CBC":
        if len(data) < DES.block_size:
            raise ValueError("CBC 加密檔案格式不正確，缺少 IV。")
        iv = data[:DES.block_size]
        ciphertext = data[DES.block_size:]
        cipher = DES.new(key_value.encode("utf-8"), DES.MODE_CBC, iv)
        plaintext = _unpad_bytes(cipher.decrypt(ciphertext))
    else:
        cipher = DES.new(key_value.encode("utf-8"), DES.MODE_ECB)
        plaintext = _unpad_bytes(cipher.decrypt(data))

    output_path = _write_temp_file(plaintext, ".bin")
    return output_path, "解密成功，已還原檔案。", ""
"""

def decrypt_file(file_obj, key: str, mode: str) -> tuple[Optional[str], str, str]:
    key_value = validate_key(key)
    data = _read_file_bytes(file_obj)
    if not data:
        raise ValueError("上傳的檔案內容為空。")

    # 🔑 核心修改：判斷並還原原本的副檔名
    orig_name = os.path.basename(file_obj.name if hasattr(file_obj, "name") else str(file_obj))
    if orig_name.endswith(".enc"):
        # 如果是 report.pdf.enc，去除後方的 .enc 變成 report.pdf
        restored_name = orig_name.rstrip(".enc")
        # 處理個別情況若剩餘字串內含多點
        if "_" in restored_name and restored_name.startswith("des_"):
            suffix = "_" + restored_name.split("_", 2)[-1]
        else:
            suffix = "_" + restored_name
    else:
        suffix = "_decrypted.pdf"  # 預設防禦副檔名

    if mode == "CBC":
        if len(data) < DES.block_size:
            raise ValueError("CBC 加密檔案格式不正確，缺少 IV。")
        iv = data[:DES.block_size]
        ciphertext = data[DES.block_size:]
        cipher = DES.new(key_value.encode("utf-8"), DES.MODE_CBC, iv)
        plaintext = _unpad_bytes(cipher.decrypt(ciphertext))
    else:
        cipher = DES.new(key_value.encode("utf-8"), DES.MODE_ECB)
        plaintext = _unpad_bytes(cipher.decrypt(data))

    output_path = _write_temp_file(plaintext, suffix)
    return output_path, "解密成功，已還原原始檔案格式。", ""


def handle_text_action(operation, mode, key, plaintext, ciphertext_b64, iv_b64):
    try:
        if operation == "加密":
            result, status, iv_out = encrypt_text(plaintext, key, mode)
            return result, iv_out, status
        result, status, _ = decrypt_text(ciphertext_b64, key, mode, iv_b64)
        return result, "", status
    except ValueError as exc:
        return "", "", str(exc)
    except Exception as exc:  # pragma: no cover - defensive guard for UI stability
        return "", "", f"發生未知錯誤：{exc}"


def handle_file_action(operation, mode, key, uploaded_file):
    try:
        if operation == "加密":
            output_path, status, _ = encrypt_file(uploaded_file, key, mode)
            return output_path, status
        output_path, status, _ = decrypt_file(uploaded_file, key, mode)
        return output_path, status
    except ValueError as exc:
        return None, str(exc)
    except Exception as exc:  # pragma: no cover - defensive guard for UI stability
        return None, f"發生未知錯誤：{exc}"


with gr.Blocks(title="DES 加解密工具") as demo:
    gr.Markdown("# DES 加解密工具\n使用 PyCryptodome 實作 DES，支援 ECB/CBC，並提供中文操作介面。")

    with gr.Tab("文字加解密"):
        with gr.Row():
            operation = gr.Radio(["加密", "解密"], value="加密", label="操作")
            mode = gr.Radio(["ECB", "CBC"], value="ECB", label="模式")
            key = gr.Textbox(value="security", label="DES 金鑰（8 個英文字元）")

        with gr.Row():
            plaintext = gr.Textbox(lines=5, label="明文")
            ciphertext = gr.Textbox(lines=5, label="密文（Base64）")

        iv_input = gr.Textbox(label="IV（CBC 模式，Base64）")
        result_text = gr.Textbox(label="結果", lines=5)
        status_text = gr.Textbox(label="狀態訊息", interactive=False)
        iv_output = gr.Textbox(label="生成的 IV（Base64）", interactive=False)

        text_button = gr.Button("執行")
        text_button.click(
            fn=handle_text_action,
            inputs=[operation, mode, key, plaintext, ciphertext, iv_input],
            outputs=[result_text, iv_output, status_text],
        )

    with gr.Tab("檔案加解密"):
        with gr.Row():
            file_operation = gr.Radio(["加密", "解密"], value="加密", label="檔案操作")
            file_mode = gr.Radio(["ECB", "CBC"], value="ECB", label="模式")
            file_key = gr.Textbox(value="security", label="DES 金鑰（8 個英文字元）")

        #uploaded_file = gr.File(label="上傳檔案", type="binary")
        uploaded_file = gr.File(label="上傳檔案")
        file_output = gr.File(label="下載檔案")
        file_status = gr.Textbox(label="狀態訊息", interactive=False)

        file_button = gr.Button("執行檔案操作")
        file_button.click(
            fn=handle_file_action,
            inputs=[file_operation, file_mode, file_key, uploaded_file],
            outputs=[file_output, file_status],
        )


if __name__ == "__main__":
    demo.launch(server_name="0.0.0.0", server_port=7861, share=False)
