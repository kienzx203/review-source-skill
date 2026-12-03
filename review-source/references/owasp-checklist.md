# Checklist OWASP — kiểm tra độ phủ (Phase 3)

Dùng để Phase 3 xác nhận không bỏ sót họ lỗ hổng. Với mỗi mục: đánh dấu
`đã quét / có finding / không áp dụng`. Nếu một mục "chưa quét" mà repo có bề
mặt tương ứng → kích hoạt lại Phase 1 cho phần đó.

## OWASP Top 10 (2021)

- **A01 Broken Access Control** — IDOR, thiếu kiểm tra authz ở endpoint, path
  truy cập trực tiếp, force browsing, nâng quyền ngang/dọc.
- **A02 Cryptographic Failures** — hash yếu (md5/sha1), ECB/DES, RNG không an
  toàn, secret hardcode, dữ liệu nhạy cảm truyền/lưu không mã hóa, TLS tắt verify.
- **A03 Injection** — SQLi, NoSQLi, LDAP, OS command, code injection, XSS, SSTI,
  header/log injection, ORM raw.
- **A04 Insecure Design** — thiếu rate limit, thiếu luồng khôi phục an toàn,
  thiếu giới hạn nghiệp vụ (logic flaw).
- **A05 Security Misconfiguration** — DEBUG=True, CORS `*`, cổng/binding mở, lỗi
  verbose lộ stacktrace, header bảo mật thiếu, default credential.
- **A06 Vulnerable & Outdated Components** — dependency trong manifest/lockfile
  có CVE đã biết; framework cũ.
- **A07 Identification & Authentication Failures** — auth bypass, JWT alg=none/
  không verify, session cố định, so sánh mật khẩu không hằng thời gian, brute
  force không chặn.
- **A08 Software & Data Integrity Failures** — insecure deserialization, cập
  nhật/CI không ký, phụ thuộc từ nguồn không tin cậy.
- **A09 Security Logging & Monitoring Failures** — log lộ dữ liệu nhạy cảm,
  thiếu log sự kiện bảo mật (cân nhắc, thường severity thấp).
- **A10 Server-Side Request Forgery (SSRF)** — fetch URL từ input không allowlist.

## Lớp bổ sung ngoài Top 10 (vẫn kiểm)

- Path Traversal / LFI / Arbitrary File Read-Write (nhánh của A01/A03).
- File Upload không an toàn (extension, content-type, lưu trong webroot).
- XXE (nhánh A05/A03).
- Open Redirect.
- Mass Assignment / over-posting.
- Race condition / TOCTOU ở thao tác nhạy cảm.
- **Pwnable / memory-corruption** (khi có mã native/binary): stack/heap overflow,
  UAF, double-free, off-by-one, format string, integer/OOB, type confusion →
  `references/pwnable-binary.md`. Bắt buộc có đơn vị trong ledger nếu target có
  mã C/C++/binary/CTF pwn.

## Lớp hiện đại (áp dụng từ Strix — thường bị checklist cũ bỏ sót)

Thêm đơn vị ledger khi source/stack cho thấy bề mặt tương ứng:

- **Semantic confusion** — khác biệt parser/normalize/representation giữa hai
  component (vd WAF parse khác backend) → bypass.
- **HTTP request smuggling / header injection** — CL.TE/TE.CL, CRLF vào header/log.
- **Prototype pollution** (JS/Node) — `__proto__`/`constructor.prototype` từ input.
- **Mass assignment** — bind cả body vào model (xem thêm `logic-flaws.md`).
- **Argument injection** — chèn option/argv vào lệnh (`--output=`, `-o`).
- **Subdomain takeover** — CNAME trỏ tới dịch vụ đã huỷ.
- **Race conditions / TOCTOU** — double-spend/double-approve (xem `logic-flaws.md`).
- **SSTI / XXE / insecure deserialization** — template/XML/object từ input.
- **Agentic / MCP security** — tool/effective-authority, confused-deputy của agent.
- **LLM app (OWASP LLM01–LLM10)** — prompt injection (direct/indirect/multimodal),
  rò rỉ system prompt, tool-result injection, memory poisoning. Khi target là
  app LLM/RAG/agent → **gọi skill `llm-security`** để phủ lớp này.

## 3 lớp "hay bị bỏ sót" (áp dụng từ Cloudflare)

Grep sink thường trượt các lớp này — phải chủ động soi:

### Wildcard — "không ai giao category, tự đi săn cái lạ"
- Đoạn code lạ nhất, tính năng dở dang/thử nghiệm, biến tên `temp`/`hack`/
  `legacy` → đọc kỹ.
- Dùng API theo cách frontend không bao giờ gọi; endpoint/param ẩn.
- Trộn tính năng (feature mixing), second-order (lưu rồi dùng lại ở nơi khác).

### Obvious — checklist grep hiển nhiên "ai cũng tưởng người khác đã kiểm"
```
rg -n -e "password|secret|apikey|token|Bearer|-----BEGIN"     # secret hardcode
rg -n -e "TODO|FIXME|HACK|XXX"                                 # ghi chú bảo mật
rg -n -e "eval\(|exec\(|child_process|Function\(|vm\.runIn"    # thực thi động
rg -n -e "DEBUG|debug=true|printStackTrace|console\.log"       # debug bật ở prod
rg -n -e "/debug|/admin|/metrics|/env|/\.env|/config"          # endpoint hở
rg -n -e "Access-Control-Allow-Origin.*\*|Allow-Credentials"   # CORS
```
Kèm: kiểm cookie flags (HttpOnly/Secure/SameSite), ép TLS, open redirect param
(`redirect|return|next|url|goto|continue`), file `.env`/`*.pem`/`*.key` đã commit,
`.gitignore` có phủ không, dependency pinning/CVE. **Một "flag" chưa phải finding
— phải trace tác động trước khi báo.**

### Git-history (nếu là git repo)
- Fix bảo mật bị revert, dòng auth bị comment, secret commit rồi xoá
  (`git log -p`, `git log --all -S<secret>`).

## Quy tắc kết thúc Phase 3

1. Mọi finding trong báo cáo đều là `confirmed` (qua cổng candidate gate) hoặc
   được tách rõ sang `NEEDS-VALIDATION.md` / `REJECTED.md`.
2. Mỗi mục ở trên (Top 10 + 3 lớp bổ sung) có trạng thái rõ trong coverage
   ledger, không để trống.
3. Bảng console khớp với số file `confirmed` đã sinh; coverage ledger đã phủ hết
   (hoặc khai báo coverage một phần + lý do).
