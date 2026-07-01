# 🛡️ WebGuard Scanner

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-blue.svg?style=for-the-badge&logo=python)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-Web_UI-black.svg?style=for-the-badge&logo=flask)](https://flask.palletsprojects.com/)
[![SQLite](https://img.shields.io/badge/SQLite-Database-003B57.svg?style=for-the-badge&logo=sqlite)](https://sqlite.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)

An advanced, modular, and high-performance Web Vulnerability Scanner built from the ground up using **Python 3.11+**. It features a comprehensive terminal-based command-line interface (CLI) and a sleek, responsive dark-themed dashboard (Flask Web Application) for vulnerability audit lifecycle management.

أداة فحص أمنية متقدمة، نموذجية، وعالية الأداء تم تطويرها بالكامل باستخدام لغة **بايثون 3.11+**. تتميز الأداة بوجود واجهة سطر أوامر تفاعلية (CLI) وواجهة مستخدم ويب حديثة (Flask) لمتابعة وإدارة دورة حياة الفحص واكتشاف الثغرات الأمنية بشكل فوري.

---

## 📖 Table of Contents / جدول المحتويات
* [Project Description / وصف المشروع](#project-description--وصف-المشروع)
* [Responsible Use / الاستخدام المسؤول والتعهد القانوني](#responsible-use--الاستخدام-المسؤول-والتعهد-القانوني)
* [Features & Modules / المميزات والوحدات](#features--modules--المميزات-والوحدات)
* [Tech Stack / التقنيات المستخدمة](#tech-stack--التقنيات-المستخدمة)
* [Project Tree / شجرة المجلدات](#project-tree--شجرة-المجلدات)
* [Installation / التثبيت والتهيئة](#installation--التثبيت-والتهيئة)
* [CLI Usage / الاستخدام عبر سطر الأوامر](#cli-usage--الاستخدام-عبر-سطر-الأوامر)
* [Web App Usage / الاستخدام عبر واجهة الويب](#web-app-usage--الاستخدام-عبر-واجهة-الويب)
* [Docker Containerization / التشغيل عبر Docker](#docker-containerization--التشغيل-عبر-docker)
* [Lessons Learned / الدروس المستفادة](#lessons-learned--الدروس-المستفادة)
* [License / الترخيص المعتمد](#license--الترخيص-المعتمد)

---

## 📝 Project Description / وصف المشروع

**WebGuard Scanner** is developed to showcase professional software design principles applied to cybersecurity tools. It leverages standard asynchronous workflows, database ORM models, clean templates, and modular design patterns. It helps developers and engineers audit their target applications for top security vulnerabilities under OWASP categories.

تم تطوير **WebGuard Scanner** ليكون نموذجًا برمجيًا احترافيًا يبرز كيفية تصميم البرمجيات وهندسة الأدوات الأمنية. يعتمد المشروع على أساليب البرمجة المتزامنة (Asynchronous Execution)، ونموذج طبقة البيانات (ORM) الحديث، وفصل الكود البرمجي بمرونة نموذجية لتسهيل الصيانة والتطوير. يتيح لك فحص تطبيقات الويب الخاصة بك واكتشاف أهم الثغرات الموصى بها في معايير OWASP العالمية.

---

## ⚠️ Responsible Use / الاستخدام المسؤول والتعهد القانوني

> [!WARNING]
> **ENGLISH:** This software is designed strictly for **educational purposes** and **authorized penetration testing** of assets you own or have explicit written permission to test. Unauthorized scanning of third-party websites is illegal under international computer misuse acts. The developers assume no liability for misuse.
>
> **عربي:** تم تصميم هذا البرنامج حصرياً للأغراض **التعليمية** وفحوصات **الاختراق المصرح بها** للأنظمة التي تملكها أو تمتلك إذناً كتابياً صريحاً بفحصها. إن إجراء الفحوصات دون تصريح يعد مخالفاً للقوانين والجرائم المعلوماتية المحلية والدولية. ولا يتحمل المطور أي مسؤولية عن سوء الاستخدام.

---

## ✨ Features & Modules / المميزات والوحدات

The pipeline coordinates the audit execution sequentially:
التسلسل البرمجي لتنفيذ عمليات الفحص يتبع الترتيب الآتي:
$$\text{Crawler} \longrightarrow \text{HTTP Headers} \longrightarrow \text{XSS Scanner} \longrightarrow \text{SQL Injection} \longrightarrow \text{Port Scanner} \longrightarrow \text{Database} \longrightarrow \text{HTML Report}$$

1. **Web Crawler & Form Discovered**: Uses standard Breadth-First Search (BFS) to map domain pages and discover all inputs and form fields.
2. **HTTP Headers Auditor**: Inspects headers compliance (flags missing `Content-Security-Policy`, `X-Frame-Options`, `Strict-Transport-Security`, etc.) and grades severity.
3. **Reflected XSS Scanner**: Safe injection checks on discovered input parameters using unique detection markers and validation signatures.
4. **Error-based SQL Injection**: Non-destructive database audit checks looking for SQL syntax engine errors (supports MySQL, PostgreSQL, Oracle, SQLite, MSSQL).
5. **Open Ports Scanner**: Uses `python-nmap` wrapping the industry-standard **Nmap** tool to audit services, open TCP ports, and version names.
6. **SQLite Persistence**: Saves scan logs, duration times, state changes, and findings securely using SQLAlchemy ORM.
7. **HTML Report Builder**: Uses Jinja2 templates to compile detailed responsive visual report documents stored under `reports/output/`.

---

## 🛠️ Tech Stack / التقنيات المستخدمة

- **Core Logic**: Python 3.11+, Socket programming, SSL libraries, Beautiful Soup 4, Requests.
- **Database (ORM)**: SQLAlchemy 2.0+ (Declarative Base, Scoped Sessions).
- **Web App UI**: Flask (Blueprints, Request Contexts, Threading).
- **Styling**: Vanilla CSS, Bootstrap 5 (Responsive Dark UI Layouts).
- **System Integration**: Python-Nmap, WeasyPrint PDF conversion.
- **Testing Suite**: Pytest (100% test coverage target with over **390+ passing unit tests**).
- **Containerization**: Docker (minimal Debian slim footprint).

---

## 📁 Project Tree / شجرة المجلدات

```text
webguard-scanner/
├── core/                   # Security scanner modules
│   ├── __init__.py
│   ├── crawler.py          # BFS Crawler and form parser
│   ├── sql_injection.py    # Error-based SQLi scanner
│   ├── xss_scanner.py      # Reflected XSS scanner
│   ├── header_checker.py   # Security headers compliance checker
│   ├── port_scanner.py     # python-nmap targeted port scanner
│   ├── ssl_checker.py      # SSL/TLS validation & fallback parser
│   └── orchestrator.py     # Sequential pipeline coordinator
├── database/               # Database persistence layer
│   ├── __init__.py
│   ├── db.py               # Engine connection & scoped session context
│   └── models.py           # Scan and Finding ORM models
├── reports/                # Visual report generation
│   ├── __init__.py
│   ├── templates/          # Jinja2 HTML design template
│   │   └── report.html
│   └── report_generator.py # HTML to disk builder & PDF stub
├── web/                    # Dashboard Web Interface
│   ├── app.py              # Flask app factory, blueprints & background threads
│   ├── templates/          # Layout views (scan, results, history, error)
│   │   ├── base.html
│   │   ├── scan.html
│   │   ├── results.html
│   │   ├── history.html
│   │   └── error.html
│   └── static/             # Assets (CSS styles, JS polling scripts)
├── tests/                  # Standard testing directory (390+ test cases)
├── Dockerfile              # Production deployment image settings
├── requirements.txt        # PIP dependencies
├── .gitignore              # Git ignored configurations
└── main.py                 # CLI client entrypoint
```

---

## 📥 Installation / التثبيت والتهيئة

### Prerequisites / المتطلبات الأساسية
* Python 3.11 or higher.
* Nmap binary installed on your local operating system PATH.
  * *Windows:* Install Nmap from [nmap.org](https://nmap.org/download.html) and add it to your system PATH environment variable.
  * *Linux:* `sudo apt-get install nmap`

### Step-by-Step Setup / خطوات التهيئة
```bash
# Clone the repository / استنساخ المستودع
git clone https://github.com/your-username/webguard-scanner.git
cd webguard-scanner

# Create and activate virtual environment / إنشاء وتفعيل البيئة الافتراضية
python -m venv .venv
# On Windows / لنظام ويندوز
.venv\Scripts\activate
# On Linux & macOS / لنظام لينكس وماك
source .venv/bin/activate

# Install dependencies / تثبيت المكتبات المطلوبة
pip install -r requirements.txt
```

---

## 💻 CLI Usage / الاستخدام عبر سطر الأوامر

Run standard audits from the terminal using the `main.py` entrypoint.
قم بتشغيل الفحص التفاعلي مباشرة من شاشة الـ Terminal:

```bash
# Standard run with default parameters (depth=2, output=html)
python main.py --target https://example.com

# Custom crawler depth and verbose logging (DEBUG output)
python main.py --target https://example.com --depth 3 --verbose

# Change output report format to json
python main.py --target https://example.com --output json
```

---

## 🌐 Web App Usage / الاستخدام عبر واجهة الويب

Start the Flask dashboard server locally:
ابدأ تشغيل لوحة التحكم وواجهة المستخدم للويب محلياً:

```bash
# Start Flask server
python web/app.py
```
* Navigate your browser to: **`http://localhost:5000`**
* **New Scan**: Enter target URL, select modules, and launch.
* **Results View**: Updates automatically in real time using client-side JavaScript polling.
* **Scan History**: Review past audits and download final HTML reports directly.

---

## 🐳 Docker Containerization / التشغيل عبر Docker

No system dependencies required. Nmap is pre-packaged within the Docker container.
لا يتطلب هذا الخيار تثبيت أي أدوات في جهازك، حيث يتم تشغيل Nmap تلقائياً بداخل بيئة الحاوية:

```bash
# 1. Build Docker image / بناء الصورة
docker build -t webguard-scanner .

# 2. Run Container mapping Flask port 5000 / تشغيل الحاوية
docker run -d -p 5000:5000 --name webguard-running webguard-scanner
```
Visit `http://localhost:5000` to start scanning instantly.

---

## 🧪 Testing Coverage / تشغيل الاختبارات
Run the comprehensive test suite to verify application logic:
```bash
python -m pytest tests/ -v
```

---

## 💡 Lessons Learned / الدروس المستفادة

1. **Fallback Logic in C-extensions**: While auditing SSL/TLS endpoints, untrusted/self-signed certificates fail standard Python handshakes. Implementing fallback DER bytes extraction using the internal C-extension `_ssl` ensures diagnostic checkers extract info even under verification failures.
2. **Scoped Transactions in Multi-threading**: Background scanner threads in Flask can leak DB handles if not isolated. Implementing SQLAlchemy scoped context manager `get_session` guarantees database commits/rollbacks clean up handles safely.
3. **Graceful Nmap Validation**: Since Nmap runs as an external OS binary, the wrapper checks system PATH availability beforehand, falling back gracefully with informational warnings instead of crashing.

---

## 📄 License / الترخيص المعتمد

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
جميع الأكواد تخضع لترخيص MIT المفتوح المصدر.
