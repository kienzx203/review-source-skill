# SAST tooling — Semgrep (+CodeQL) bổ trợ cho review thủ công

SAST **KHÔNG thay** việc đọc/trace. Nó là máy sinh ứng viên nhanh và máy **quét
biến thể** deterministic. Mọi finding từ SAST vẫn phải qua trace thủ công +
battery 6 cổng trước khi vào báo cáo (`verification-and-coverage.md`).

Dùng skill `semgrep` nếu có. Dưới đây là cách gắn vào quy trình 3 phase.

## 1. Sinh ứng viên nhanh (đầu Phase 2)

```bash
semgrep --config p/security-audit --config p/owasp-top-ten \
        --config p/cwe-top-25 --config p/trailofbits \
        --sarif -o /tmp/sast.sarif .
```
Mỗi match = một **ứng viên** (chưa phải finding). Nạp vào coverage ledger để
đảm bảo mỗi match có người trace. "Semgrep không thấy gì" KHÔNG nghĩa là sạch
(pattern-based, không bắt được luồng phức tạp liên hàm).

## 2. Taint-mode custom rule (độ chính xác cho injection)

Khi grep/pattern không phân biệt được `eval(user_input)` vs `eval("literal")`,
viết rule taint với **source/sink/sanitizer** của chính dự án:
```yaml
rules:
  - id: proj-cmd-injection
    languages: [python]
    mode: taint
    message: User input -> command execution
    severity: ERROR
    pattern-sources: [{pattern: request.args.get(...)}, {pattern: request.form[...]}]
    pattern-sinks:   [{pattern: os.system(...)}, {pattern: subprocess.call($C, shell=True, ...)}]
    pattern-sanitizers: [{pattern: shlex.quote(...)}]
```
Lấy luồng chính xác để điền ký hiệu taint-flow trong báo cáo:
```bash
semgrep --dataflow-traces -f rule.yaml <file>
```

## 3. Variant analysis — biến một confirmed thành độ phủ cả lớp

Sau khi **xác nhận một root cause**, viết một Semgrep rule bắt đúng pattern đó
rồi quét toàn repo để tìm **mọi biến thể** (ToB variant-analysis). Mỗi match
mới thành đơn vị `planned` trong ledger, trace độc lập (đừng giả định "giống chỗ
kia nên cũng dính"). Đây là cách rẻ nhất để không bỏ sót các bản sao của cùng
một lỗi.

## 4. Diff/PR mode — quét theo baseline

```bash
semgrep ci --baseline-commit <base_sha>      # chỉ báo cái MỚI so với base
```
Hợp với chế độ diff/PR review: tập trung vào thay đổi, không ngập trong nợ cũ.

## 5. Quy tắc trung thực (bắt buộc)

- Match của SAST = ứng viên, **không tự động là finding**; phải trace + PoC.
- Phân biệt "không có finding" với "quét lỗi / bị skip / thiếu rule" — skip/empty
  KHÔNG tính là `covered`.
- Test rule trước khi tin: có ca `ruleid:` (dính) và `ok:` (an toàn) đều đúng.
- CodeQL (nếu có) mạnh cho phân tích liên thủ tục/đồ thị gọi — dùng cho luồng sâu;
  vẫn chỉ là máy sinh ứng viên.
