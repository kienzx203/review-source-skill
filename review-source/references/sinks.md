# Bảng pattern grep theo sink

Dùng ở Phase 2 bước "lấy toàn bộ sink". Mục tiêu: lấy **toàn bộ** ứng viên rồi
mới trace, nên pattern thiên về "bắt rộng" — chấp nhận false positive ở bước
grep, lọc ở bước trace. Dùng `rg` (ripgrep): `rg -n --no-heading -e '<pattern>'`.

Điều chỉnh theo ngôn ngữ thực tế của repo (Phase 1 đã xác định). Các pattern
dưới gom theo họ lỗ hổng.

## Mục lục
1. Injection (SQL/NoSQL/ORM)
2. Command / Code Injection
3. Path Traversal / File Read-Write
4. SSRF / Open Redirect
5. Insecure Deserialization
6. Broken Access Control / IDOR
7. Authentication / Crypto
8. XSS / Template Injection
9. File Upload / XXE / SSTI
10. Secrets / Sensitive Data / Misconfig

---

## 1. Injection (SQL/NoSQL/ORM)
```
# SQL dựng chuỗi
rg -n -e "execute\(|executemany\(|cursor\.execute|raw\(|\.query\(" 
rg -n -e "SELECT .*\+|INSERT .*\+|UPDATE .*\+|DELETE .*\+"            # nối chuỗi
rg -n -e "f\"SELECT|f'SELECT|format\(.*SELECT|%s.*%\s*\("            # python f-string/%
rg -n -e "Statement|createStatement|prepareStatement"               # java
rg -n -e "db\.query\(|sequelize\.query|knex\.raw|\$where"           # node/mongo
```
Chốt an toàn cần tìm: tham số hóa (`?`, `:name`, prepared statement), ORM
parameterized. Nếu input nối thẳng vào chuỗi SQL → ứng viên SQLi.

## 2. Command / Code Injection
```
rg -n -e "os\.system|subprocess\.(call|run|Popen)|popen|commands\."
rg -n -e "shell=True"
rg -n -e "eval\(|exec\(|compile\(|pickle\.loads"
rg -n -e "Runtime\.getRuntime\(\)\.exec|ProcessBuilder"              # java
rg -n -e "child_process|execSync|execFile|spawn\(|\bvm\."            # node
rg -n -e "`.*\$\{|system\(|passthru|proc_open|shell_exec"           # php/shell
```
Chốt an toàn: dùng argv dạng list (không `shell=True`), allowlist lệnh.

## 3. Path Traversal / File Read-Write
```
rg -n -e "open\(|read_file|write_file|readFile|writeFile|sendFile"
rg -n -e "os\.path\.join|Paths\.get|File\(|new FileInputStream"
rg -n -e "send_file|send_from_directory|static_file|serveFile"
rg -n -e "\.\./|normalize\(|realpath|canonicalPath"
```
Chốt an toàn: `realpath` + kiểm tra prefix thư mục gốc, loại `..`. Nếu tên
file/đường dẫn lấy từ request ghép vào path → ứng viên traversal.

## 4. SSRF / Open Redirect
```
rg -n -e "requests\.(get|post)|urllib|urlopen|httpx|http\.client"
rg -n -e "fetch\(|axios\.|HttpURLConnection|URL\(|WebClient|RestTemplate"
rg -n -e "redirect\(|sendRedirect|Location:|res\.redirect"
```
Chốt an toàn: allowlist host/scheme cho SSRF; validate đích cho redirect.

## 5. Insecure Deserialization
```
rg -n -e "pickle\.|yaml\.load\(|marshal\.|shelve|jsonpickle"
rg -n -e "ObjectInputStream|readObject|XMLDecoder|readUnshared"      # java
rg -n -e "unserialize\(|__wakeup|__destruct"                         # php
rg -n -e "JSON\.parse.*reviver|node-serialize|funcster"             # node
```
Chốt an toàn: `yaml.safe_load`, không deserialize dữ liệu người dùng.

## 6. Broken Access Control / IDOR
```
rg -n -e "request\.(args|params|query|form|body)\b"                  # input lấy id
rg -n -e "findById|get_object|\.filter\(.*id=|where.*id"
rg -n -e "@login_required|@permission|@PreAuthorize|authorize|is_admin|role"
rg -n -e "req\.user|current_user|session\["
```
Cách tìm: với mỗi endpoint thao tác theo id, kiểm tra có so khớp chủ sở hữu
(`resource.owner == current_user`) hay chỉ query theo id từ request → IDOR.

## 7. Authentication / Crypto
```
rg -n -e "jwt\.(decode|verify)|verify=False|algorithms=\[|alg.*none"
rg -n -e "md5|sha1\(|DES|ECB|Random\(\)|math\.random|mt_rand"
rg -n -e "password|secret|token|compare\(|==.*password"              # so sánh không hằng-thời-gian
rg -n -e "verify=False|InsecureRequestWarning|CERT_NONE|rejectUnauthorized"
```
Chốt an toàn: bcrypt/argon2, so sánh hằng thời gian, verify chữ ký JWT đúng alg.

## 8. XSS / Template Injection
```
rg -n -e "innerHTML|dangerouslySetInnerHTML|document\.write|\.html\("
rg -n -e "\|safe|\{\{.*\|.*safe|mark_safe|autoescape.*[Ff]alse"       # template
rg -n -e "render_template_string|Template\(|Jinja|Handlebars"
rg -n -e "res\.send\(|res\.write\(.*req\."
```
Chốt an toàn: output encoding mặc định, không tắt autoescape, không render
template từ input.

## 9. File Upload / XXE / SSTI
```
rg -n -e "request\.files|MultipartFile|multer|formidable|save\(|upload"
rg -n -e "filename|content_type|mimetype"                            # kiểm tra có validate không
rg -n -e "etree|lxml|SAXParser|DocumentBuilder|XMLReader|simplexml"  # XXE
rg -n -e "resolve_entity|DTD|external.*entity"
```
Chốt an toàn upload: allowlist extension + lưu ngoài webroot + rename. XXE: tắt
external entity / DTD.

## 10. Secrets / Sensitive Data / Misconfig
```
rg -n -e "api[_-]?key|secret|passwd|password\s*=|token\s*=|BEGIN.*PRIVATE KEY"
rg -n -e "AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}"                    # AWS/Google key
rg -n -e "DEBUG\s*=\s*True|app\.run\(.*debug=True|CORS\(.*\*|Access-Control-Allow-Origin.*\*"
rg -n -e "0\.0\.0\.0|ALLOWED_HOSTS\s*=\s*\[\s*'\*'"
```
Dùng kèm: quét file `.env`, `config`, lịch sử build, Dockerfile, CI yaml.

---

## Payload/bypass theo lớp (để dựng PoC & kiểm tra qua filter)

Dùng khi đánh giá "control trên path có bị vượt không" và khi viết PoC. Chọn
payload hợp ngữ cảnh, đừng rải bừa.

- **SQLi**: `' OR 1=1-- -`, `" OR "1"="1`, UNION-based, boolean/time-blind
  (`' AND SLEEP(5)-- -`), bypass lọc bằng comment `/**/`, case `SeLeCt`, encode.
- **XSS**: `<script>`, `"><img src=x onerror=alert(1)>`, `javascript:`, event
  handler, bypass qua thuộc tính/`svg`/`<` encode, DOM sink (`innerHTML`).
- **Path traversal**: `../`, `..%2f`, `..%252f` (double-encode), `....//`,
  null byte `%00`, absolute path, symlink.
- **Command injection**: `;`, `|`, `&&`, `$(...)`, backtick, newline `%0a`,
  `${IFS}` thay space.
- **SSRF**: `http://127.0.0.1`, `http://169.254.169.254/` (metadata),
  `http://[::1]`, decimal/octal IP, redirect về internal, DNS rebinding.
- **LFI/RFI**: `/etc/passwd`, `php://filter/convert.base64-encode/resource=`,
  `data://`, log poisoning.
- **Deserialize**: ysoserial (Java), pickle `__reduce__` (Python),
  `node-serialize` IIFE (Node).
- **Auth/JWT**: `alg:none`, ký lại bằng key yếu/public key, `kid` injection,
  token không hết hạn, trùng lặp claim.
- **Upload**: đổi đuôi kép `.php.jpg`, magic byte giả, `.htaccess`,
  content-type spoof, SVG chứa script.
