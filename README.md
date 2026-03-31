# JS_Tools v1.1

**作者：** Li Feng  
**支持平台：** Windows / macOS  
**Python 版本：** 3.8+  
**用途：** 仅限授权渗透测试环境使用，禁止非法用途

---

## 项目文件说明

```
JS_Tools/
├── js_tools.py        # 主程序
├── requirements.txt   # Python 依赖列表
└── README.md          # 使用说明（本文件）
```

> 请将以上所有文件放在**同一个文件夹**内再运行。

---

## 功能概览

| 功能模块 | 说明 | 参考工具 |
|---------|------|---------|
| JS 文件收集 | 爬取目标网站所有 JS 文件，保留原始文件名 | — |
| 混淆检测与还原 | 自动检测混淆 JS，使用 jsbeautifier 格式化还原 | jsbeautifier |
| Source Map 还原 | 检测 .map 文件（内联/外部），还原前端源文件 | reverse-sourcemap, mapperplus |
| Webpack 提取 | 检测 webpack bundle，提取独立模块 | Packer-Fuzzer, Webpack_extract |
| 敏感信息提取 | 35+ 条正则规则，覆盖 API Key、Token、密码、数据库连接等 | js-key-hunter, RegHex, DumpsterDriver, API_Sword |
| 接口信息提取 | 提取 API 路径、HTTP 请求方法、请求参数 | relative-url-extractor, JSFinder, ParamX, LinkFinder |
| 本地文件夹扫描 | 支持直接扫描本地 JS 文件夹，无需联网 | — |

---

## 第一步：安装 Python

### Windows
前往 https://www.python.org/downloads/ 下载安装包。  
安装时**必须勾选 "Add Python to PATH"**，否则命令行无法识别 python 命令。

安装完成后，打开命令提示符验证：
```cmd
python --version
```
看到版本号（如 `Python 3.10.10`）即为成功。

### macOS
macOS 自带 Python 3，打开终端验证：
```bash
python3 --version
```
若版本低于 3.8，通过 Homebrew 安装新版本：
```bash
brew install python@3.11
```

---

## 第二步：打开终端并进入项目文件夹

### Windows
**方法一（推荐）：** 在文件资源管理器中打开 JS_Tools 文件夹，点击顶部地址栏，输入 `cmd`，按回车，命令提示符会自动定位到该目录。

**方法二：** 按 `Win + R`，输入 `cmd`，回车后手动切换：
```cmd
cd C:\Users\admin\Desktop\JS_Tools
```

### macOS
打开终端（聚焦搜索 → 输入 Terminal），切换到项目目录：
```bash
cd ~/Desktop/JS_Tools
```

---

## 第三步：安装依赖（仅需执行一次）

### Windows
```cmd
pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
```
若清华镜像无法访问，改用官方源：
```cmd
pip install -r requirements.txt
```

安装完成后验证：
```cmd
python -c "import requests, bs4, jsbeautifier; print('OK')"
```
输出 `OK` 即表示依赖安装成功。

### macOS
```bash
pip3 install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
```
若清华镜像无法访问：
```bash
pip3 install -r requirements.txt
```

安装完成后验证：
```bash
python3 -c "import requests, bs4, jsbeautifier; print('OK')"
```

---

## 第四步：运行工具

> Windows 使用 `python`，macOS 使用 `python3`，以下示例统一用 `python3`，Windows 用户替换即可。

### 网络模式（扫描目标网站）

```bash
# 基本用法，传入域名
python3 js_tools.py example.com

# 传入完整 URL
python3 js_tools.py https://example.com

# 配合 Burp Suite 代理抓包
python3 js_tools.py example.com -p http://127.0.0.1:8080

# 指定输出目录
python3 js_tools.py example.com -o ./results/example

# 降低并发，防止被目标网站风控封禁（推荐敏感目标使用）
python3 js_tools.py example.com --threads 2 --delay 2.0

# 组合所有参数（macOS 多行写法）
python3 js_tools.py https://example.com \
    --threads 2 \
    --delay 1.5 \
    -p http://127.0.0.1:8080 \
    -o ./results/example

# 组合所有参数（Windows 单行写法）
python js_tools.py https://example.com --threads 2 --delay 1.5 -p http://127.0.0.1:8080 -o ./results/example
```

### 本地模式（扫描本地 JS 文件夹）

直接传入文件夹路径即可，程序会自动识别为本地模式，无需额外参数。

```bash
# macOS — 传入本地文件夹路径
python3 js_tools.py ~/Downloads/js_files

# macOS — 显式指定本地模式并自定义输出目录
python3 js_tools.py ./dist --local -o ./results/local_scan

# Windows — 传入本地文件夹路径
python js_tools.py C:\Users\admin\Downloads\js_files

# Windows — 显式指定本地模式
python js_tools.py D:\project\dist --local -o D:\results
```

---

## 所有参数说明

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `target` | 必填 | 目标域名、URL 或本地文件夹路径 |
| `--local` | 自动检测 | 强制使用本地模式 |
| `-o` / `--output` | `./output/<名称>_<时间>` | 指定输出目录 |
| `-p` / `--proxy` | 无 | HTTP 代理地址（仅网络模式有效） |
| `--threads` | 3 | 并发线程数（最大 5） |
| `--delay` | 1.2 | 每次请求间隔秒数 |

---

## 输出目录结构

```
output/
└── example.com_20240101_120000/
    ├── js_files/                   原始 JS 文件（混淆的已还原）
    ├── sourcemap_files/            Source Map 还原的源文件
    ├── webpack_modules/            Webpack 拆解的模块文件
    ├── sensitive_info/
    │   ├── all_sensitive.txt       所有敏感信息汇总（标注来源 JS 文件）
    │   └── <文件名>_sensitive.txt  每个 JS 文件对应的单独报告
    ├── endpoints_detail.txt        接口路径 + 请求方法 + 参数 + 来源文件
    ├── endpoints_clean.txt         纯净接口路径列表，每行一条
    └── js_tools.log                完整运行日志
```

### endpoints_clean.txt 示例
```
/api/v1/login
/api/v1/user/info
/assets/upload
/admin/config
```

### all_sensitive.txt 示例
```
==============================================================
[Source File] https://example.com/static/js/app.chunk.js
==============================================================

  [AWS_Access_Key_ID]
    AKIAIOSFODNN7EXAMPLE

  [API_Key_Assignment]
    sk-xxxxxxxxxxxxxxxxxxxxxxxx
```

---

## 常见问题

| 问题 | 原因 | 解决方法 |
|------|------|---------|
| `python not found` | Python 未加入 PATH | 重新安装 Python，安装时勾选 "Add Python to PATH" |
| `No module named requests` | 依赖未安装 | 重新执行第三步的 pip install 命令 |
| 扫描被 403 / 429 拦截 | 触发目标网站风控 | 加上 `--threads 1 --delay 3.0` 降低请求速率 |
| 输出的 .txt 文件显示乱码 | 编辑器未使用 UTF-8 | 用支持 UTF-8 的编辑器打开，如 VS Code |
| 本地文件夹扫描无结果 | 文件夹路径错误或无 JS 文件 | 检查路径是否正确，文件夹内需包含 .js 文件 |

---

## 免责声明

本工具仅供**授权渗透测试**使用，严禁用于未经授权的系统。  
使用者需自行承担一切法律责任，作者不承担任何连带责任。
