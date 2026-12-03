# review-source — Skill audit bảo mật source code cho Claude

Skill cho [Claude Code](https://claude.com/claude-code) giúp **review source code
theo hướng AppSec/Pentest thực chiến**: chỉ báo lỗ hổng **khai thác được** (có
code trích nguyên văn + PoC dựng được), quét theo **OWASP**, phủ cả **lỗ hổng
logic nghiệp vụ** và **thư viện cũ dính CVE**, rồi xuất **báo cáo pentest tiếng
Việt** chuẩn 4 phần.

Skill chạy theo kiến trúc **multi-agent 3 phase** (Planning → Execution →
Validation) với kỷ luật chống bịa mượn từ Cloudflare `security-audit-skill`:
mô hình **3 verdict** (`confirmed` / `needs_validation` / `rejected`),
**adversarial validation** (agent xác minh ≠ agent tìm), và **coverage ledger**
để độ phủ đếm được chứ không phải "đã xem qua".

---

## Tính năng chính

- **Bắt buộc đọc từng file, từng endpoint** — grep chỉ để định vị, không thay cho đọc.
- **Cổng "boundary + result"** — thiếu best practice / defense-in-depth ≠ lỗ hổng.
- **3 verdict**: `confirmed` (đủ PoC) / `needs_validation` (bị chặn bởi sự thật ngoài source) / `rejected` (bị source bác, vẫn lưu lại).
- **Logic nghiệp vụ**: IDOR, luồng tiền, đổi trạng thái, mass assignment, race/TOCTOU, bỏ bước xác thực, số âm, replay.
- **Dependency/CVE**: đọc manifest/lockfile, đối chiếu CVE, nêu phiên bản vá.
- **Pwnable / khai thác nhị phân (mức chuyên gia)**: khi target có mã native
  C/C++/binary/CTF pwn — stack/heap overflow, UAF, double-free, off-by-one,
  format string, integer/OOB, type confusion, heap exploitation (tcache/fastbin/
  house-of), ROP→RCE; PoC bằng pwntools.
- **Báo cáo** theo 4 phần Description / Impact / Solution / Reproduce (tương thích skill [`pentest-report`](https://github.com/trongngk/pentest-report-skill)).
- Console chỉ in bảng tóm tắt: `| Lỗ hổng | File:dòng | Engine | Loại | Mức độ | Confidence |`.

---

## Cài đặt

Skill là thư mục `review-source/` (chứa `SKILL.md` + `references/`). Chỉ cần đặt
thư mục này vào nơi Claude Code quét skill.

### Cách 1 — Cài toàn cục (dùng cho mọi project)

**Linux / macOS / WSL:**
```bash
git clone https://github.com/kienzx203/review-source-skill.git
mkdir -p ~/.claude/skills
cp -r review-source-skill/review-source ~/.claude/skills/review-source
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/kienzx203/review-source-skill.git
$dest = "$env:USERPROFILE\.claude\skills\review-source"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Recurse -Force review-source-skill\review-source\* $dest
```

### Cách 2 — Cài cho một project (chỉ repo đó)

Đặt skill vào `.claude/skills/` trong thư mục project:
```bash
mkdir -p <project>/.claude/skills
cp -r review-source-skill/review-source <project>/.claude/skills/review-source
```

### Kiểm tra đã nhận skill

Mở Claude Code tại thư mục tương ứng rồi gõ:
```
/review-source
```
Nếu skill hiện ra trong danh sách là đã cài đúng.

> **Nên cài kèm** skill [`pentest-report`](https://github.com/trongngk/pentest-report-skill)
> để Claude viết báo cáo đúng chuẩn 4 phần. Skill vẫn chạy nếu thiếu, nhưng phần
> báo cáo sẽ kém chuẩn hơn.

---

## Cách dùng

Skill có **ba chế độ**:

- **Tư vấn (mặc định)**: hỏi nhanh, review một phần — không tự sinh file báo cáo.
- **Audit đầy đủ**: chạy full 3 phase + sinh báo cáo, khi bạn yêu cầu rõ.
- **Diff/PR review**: review một commit/PR/diff, đào sâu theo kích thước thay
  đổi (DEEP/FOCUSED/SURGICAL), bắt check bảo mật bị gỡ & regress fix cũ.
  Ví dụ: *"Review bảo mật diff của PR #42"* / *"soi commit cuối có hở gì không"*.

### Gọi trực tiếp
```
/review-source /đường/dẫn/tới/repo
```

### Gọi bằng ngôn ngữ tự nhiên (tự kích hoạt)
```
Audit toàn diện repo C:\path\to\project, tìm hết lỗ hổng theo OWASP và viết báo cáo.
```
```
Review source tìm lỗ hổng trong ./backend, chú ý IDOR và SQLi.
```

### Tham số

| Tham số | Ý nghĩa | Mặc định |
|---|---|---|
| `TARGET` | đường dẫn repo cần review | lấy từ prompt |
| `OUTPUT_ROOT` | thư mục báo cáo | `<TARGET>/report_<DDMM>/` |

### Kết quả ra đâu

```
<OUTPUT_ROOT>/
├── coverage-ledger.md          # bản đồ độ phủ (đơn vị + trạng thái)
├── <loại-lỗ-hổng>/
│   └── <loại>{n}_tínhnăng.md   # mỗi finding "confirmed" một file (4 phần)
├── NEEDS-VALIDATION.md         # lead bị chặn bởi sự thật ngoài source
└── REJECTED.md                 # claim đã bị source bác (để không raise lại)
```
Console chỉ in bảng tóm tắt các finding `confirmed` + dòng tổng kết độ phủ.

---

## Cấu trúc skill

```
review-source/
├── SKILL.md                              # quy trình 3 phase + nguyên tắc
└── references/
    ├── verification-and-coverage.md      # 3 verdict, boundary gate, coverage ledger, adversarial
    ├── sinks.md                          # pattern grep theo 10 họ sink
    ├── owasp-checklist.md                # OWASP Top 10 + Wildcard/Obvious/Git-history
    ├── logic-flaws.md                    # lỗ hổng logic nghiệp vụ
    ├── pwnable-binary.md                 # khai thác nhị phân & memory-corruption (chuyên gia)
    └── dependency-cve.md                 # quét thư viện cũ dính CVE
```

---

## Phạm vi sử dụng

Skill dành cho **review bảo mật có thẩm quyền**: pentest được uỷ quyền, audit mã
nguồn của chính bạn/tổ chức, CTF, nghiên cứu phòng thủ. Chỉ đọc/grep source,
**không chạy code từ target**. Dùng cho mục đích hợp pháp.

## Credits & License

Phương pháp luận tổng hợp từ các dự án mã nguồn mở hàng đầu về review bảo mật:

- [Cloudflare `security-audit-skill`](https://github.com/cloudflare/security-audit-skill) (MIT) — 3 verdict, adversarial validation, coverage ledger, boundary gate.
- [Trail of Bits `skills`](https://github.com/trailofbits/skills) — battery 6 cổng fp-check, 7 brocards, differential/PR review, audit-context dossier, taint-honesty.
- [ProtectAI `vulnhuntr`](https://github.com/protectai/vulnhuntr) — truy hồi call-chain lặp, confidence 0–10 + reachability cap, priming bề mặt tấn công.
- [`usestrix/strix`](https://github.com/usestrix/strix) — profile quick/standard/deep, companion pack theo stack, ingest OpenAPI/Postman, kế hoạch xác minh động + OOB, patch-and-verify, các lớp lỗ hổng hiện đại (semantic confusion, request smuggling, prototype pollution, LLM/agentic).
- [Semgrep](https://semgrep.dev) — máy sinh ứng viên SAST + taint mode + variant analysis.
- [`github/awesome-copilot`](https://github.com/github/awesome-copilot) & [`getsentry/skills`](https://github.com/getsentry/skills) — ký hiệu taint-flow, EPSS/KEV, quy tắc không-báo-LOW.
- Định dạng báo cáo tương thích [`pentest-report-skill`](https://github.com/trongngk/pentest-report-skill) của trongngk.

Phát hành theo giấy phép [MIT](LICENSE).
