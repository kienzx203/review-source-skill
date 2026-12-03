# Thư viện cũ dính CVE — cách lấy phiên bản & đối chiếu

Mục tiêu: liệt kê mọi dependency có **phiên bản cố định dính CVE đã biết**, kèm
số CVE và phiên bản vá. Đây là OWASP A06 (Vulnerable & Outdated Components).

## Bước 1 — Lấy danh sách dependency + phiên bản

Đọc (không chỉ grep) các manifest/lockfile theo hệ sinh thái:

| Hệ | File |
|---|---|
| Python | `requirements*.txt`, `Pipfile.lock`, `poetry.lock`, `pyproject.toml`, `setup.py` |
| Node | `package.json` + `package-lock.json` / `yarn.lock` / `pnpm-lock.yaml` |
| Java | `pom.xml`, `build.gradle`, `gradle.lockfile` |
| Go | `go.mod`, `go.sum` |
| Ruby | `Gemfile`, `Gemfile.lock` |
| PHP | `composer.json`, `composer.lock` |
| .NET | `*.csproj`, `packages.config` |
| Rust | `Cargo.toml`, `Cargo.lock` |

Ưu tiên **lockfile** vì nó khoá phiên bản thực tế (phiên bản transitive cũng có
CVE). Ghi lại `tên == phiên bản` cho từng gói.

```
rg -n -e "^[A-Za-z0-9_.-]+==|\"version\"|<version>|require |^\s+[a-z].*\d+\.\d+"
```

## Bước 2 — Đối chiếu CVE

Ưu tiên công cụ tra cứu offline/chính thống nếu có trong môi trường:

- `pip-audit` (Python), `npm audit --json` / `osv-scanner` (đa ngôn ngữ),
  `govulncheck` (Go), `bundler-audit` (Ruby), `osv-scanner -r <repo>` (chung).
- Nếu có skill `semgrep`, dùng bổ trợ nhưng CVE dependency thì osv-scanner/npm
  audit chuẩn hơn.

Nếu KHÔNG có công cụ và KHÔNG được phép gọi mạng: ghi phiên bản từng gói, đánh
dấu các gói có phiên bản cũ đáng ngờ là **"nghi ngờ — cần tra CVE"** thay vì bịa
số CVE. Chỉ ghi `đã xác nhận` khi có nguồn tra cứu (công cụ, OSV, NVD, advisory)
xác nhận đúng dải phiên bản.

> Không bao giờ bịa số CVE hoặc phiên bản vá. Không chắc → ghi "nghi ngờ".

## Bước 3 — Ghi finding

Mỗi gói dính CVE là một finding (có thể gộp vào file `dependency-cve{n}.md`):

- **Vị trí**: file lockfile:line nơi khai báo phiên bản.
- **Bằng chứng**: trích nguyên văn dòng khai báo `gói == phiên bản`.
- **Mô tả**: tên gói, phiên bản hiện tại, **PURL** (`pkg:<type>/<name>@<version>`),
  (các) CVE, loại lỗ (RCE/DoS/...), điểm CVSS.
- **Ưu tiên (bắt buộc đưa vào nếu tra được)**: **EPSS** (xác suất bị khai thác,
  epss.cyentia.com / FIRST API) + **CISA KEV** (có nằm trong danh mục đang bị
  khai thác thực tế không — kev.cisa.gov). KEV = true hoặc EPSS cao → đẩy ưu
  tiên lên bất kể CVSS.
- **Tác động**: lỗ hổng của gói có **đi vào đường dẫn code thực sự dùng** không?
  (Ưu tiên cao hơn nếu gói được gọi ở code xử lý input người dùng — trace tới
  nơi `import`/gọi hàm dễ tổn thương.) Nếu chỉ là dev-dependency không chạy
  production thì hạ mức độ và nói rõ.
- **Khắc phục**: nâng lên phiên bản vá cụ thể.
