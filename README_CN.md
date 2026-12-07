# Windows 版 AES 文本加密工具

[English](README.md) | [中文](README_CN.md)

在 Windows 上离线加解密文本。新文本可以用口令和 AES-256-GCM 加密，也可以用这个工具解开 Base64 或十六进制格式的旧 AES-ECB 密文。

## 加密和解密文本

1. 下载并运行[中文版 Windows 程序](https://github.com/SanJerry007/AES-ECB-Minimal-Windows/raw/refs/heads/master/CN/AES-ECB加密解密工具.exe)。打开时默认选中 **ECB**，加密新文本时先切换到 **GCM**。
2. 输入原文和口令，选择 `base64` 或 `hex`，点击「加密」。复制完整的加密结果，另行保管口令。口令丢失后无法找回。
3. 解密时，把密文粘贴到「输入文本」，选中 **GCM** 和加密时的密文格式，输入同一口令，再点「解密」。GCM 会先校验密文的完整性，校验通过后才会显示原文。

GCM 用 scrypt 从口令派生密钥，每次加密都会重新生成随机盐和 nonce。用仓库里的 Python 源码实测，英文版加密 `AcmeCorp` 得到 72 个 Base64 字符或 104 个十六进制字符。两种密文都能用中文版解回原文。

## 解密旧版 ECB 文本

选择 **ECB**，使用原来的密钥、填充方式和密文格式。128、192、256 位密钥分别对应 16、24、32 个 ASCII 字符。可选的填充方式有 `ZeroPadding`、`PKCS7`、`AnsiX923`、`ISO10126` 和 `ISO97971`。ECB 会暴露原文中重复的数据块，也无法检测密文是否被篡改。

早期版本只支持 ECB，界面如下。

![早期 ECB 界面](imgs/example-cn.png)

## 加密工具对比

| 工具 | 适用场景 |
| --- | --- |
| AES-ECB-Minimal-Windows | 在 Windows 窗口里粘贴一行文本，加密后复制密文，也可以按旧 ECB 消息的填充方式解密。 |
| CyberChef | 在浏览器里把 Base64 解码、AES 解密等操作串成可重复使用的流程。[CyberChef 项目说明](https://github.com/gchq/CyberChef#how-it-works) |
| AES Crypt | 在 Windows 文件资源管理器里选中一个或多个文件，逐个加密，每份加密副本的扩展名都是 `.aes`。[AES Crypt 的 Windows 使用指南](https://www.aescrypt.com/windows_aes_crypt.html) |

## 从 Python 源码运行

使用带 Tkinter 的 Python，在仓库根目录安装 PyCryptodome 并启动中文版。

```powershell
python -m pip install pycryptodome
python .\CN\AES-ECB加密解密工具.py
```

如需重新打包，在仓库根目录运行以下命令，生成的程序位于 `dist` 目录。

```powershell
python -m pip install pyinstaller
python -m PyInstaller --onefile --windowed .\CN\AES-ECB加密解密工具.py
```
