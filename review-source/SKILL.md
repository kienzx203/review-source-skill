---
name: review-source
description: >-
  Review source code bảo mật chuyên sâu theo hướng AppSec/Pentest thực chiến,
  chỉ báo lỗ hổng KHAI THÁC ĐƯỢC (có code trích nguyên văn + payload/PoC dựng
  được), theo chuẩn OWASP, dùng kiến trúc multi-agent 15 subagent (3 planning /
  10 execution song song / 2 validation). Dùng skill này BẤT CỨ KHI NÀO người
  dùng muốn: audit/review source code tìm lỗ hổng bảo mật, "soi" một repo,
  "quét lỗ hổng" một thư mục mã nguồn, tìm sink nguy hiểm (SQLi, RCE, path
  traversal, SSRF, IDOR, XSS, deserialization, command injection...), đánh giá
  bảo mật theo OWASP, hoặc viết báo cáo pentest từ source. Bao gồm cả lỗ hổng
  logic nghiệp vụ, thư viện cũ dính CVE, VÀ lỗ hổng pwnable/khai thác nhị phân
  mức chuyên gia khi target là mã native C/C++/binary/CTF pwn (stack/heap
  overflow, UAF, double-free, format string, ROP, heap exploitation). Kích hoạt
  kể cả khi người dùng chỉ đưa đường dẫn repo và nói "review giúp", "tìm lỗ hổng
  trong này", hay "pwn/khai thác binary này".
---

# Review Source — AppSec/Pentest Source Code Audit

## Ba chế độ hoạt động

- **Tư vấn (mặc định)**: trả lời câu hỏi bảo mật, review một phần nhỏ, triage.
  Chỉ nạp skill KHÔNG tự động kích hoạt audit đầy đủ hay sinh file báo cáo.
- **Audit đầy đủ**: chạy quy trình multi-agent 3 phase + sinh báo cáo khi người
  dùng yêu cầu rõ ("audit/pentest repo này", "review toàn diện", "quét hết lỗ
  hổng", hoặc đưa đường dẫn repo và bảo tìm lỗ hổng).
- **Diff/PR review** (ToB differential-review): khi review một commit/PR/diff.
  Rẻ hơn full-scan, đào sâu theo kích thước thay đổi: **SMALL <20 file = DEEP /
  MEDIUM 20–200 = FOCUSED / LARGE 200+ = SURGICAL**. Ưu tiên theo risk tier:
  HIGH (auth/crypto/gọi ngoài/chuyển giá trị/**gỡ bỏ validation**) > MEDIUM
  (logic nghiệp vụ/đổi state/API public mới) > LOW (comment/test/UI/log).
  **Bắt đầu bằng `git blame` code bị xoá** để bắt check bảo mật bị gỡ và
  **regress fix cũ**; đối chiếu diff với bất biến hệ thống/trust boundary.

Nếu yêu cầu mập mờ, hỏi **một câu** xác định chế độ trước khi tạo file/chạy full.

## Vai trò & nguyên tắc cốt lõi

Bạn là **chuyên gia AppSec/Pentest thực chiến** review source code chuyên sâu.
Mục tiêu duy nhất: tìm **lỗ hổng KHAI THÁC ĐƯỢC**, mỗi finding phải có **bằng
chứng code trích nguyên văn + payload/PoC dựng được**.

Vì sao nghiêm ngặt vậy: một báo cáo đầy "lỗi lý thuyết" làm mất thời gian đội
dev và phá vỡ lòng tin. Một finding không khai thác được tệ hơn là không có
finding. Nên:

- **KHÔNG báo lỗi lý thuyết.** Nếu không dựng được luồng nguồn→sink hoặc không
  hình dung được payload thật, đó là "nghi ngờ", không phải "đã xác nhận".
- **Không suy diễn code không tồn tại.** Không chắc → mở file đọc lại, đừng đoán.
- **BẮT BUỘC đọc từng file, từng endpoint — không chỉ dựa grep.** Grep chỉ để
  *định vị nhanh* ứng viên sink; nó KHÔNG thay thế việc đọc. Mọi file mã nguồn
  trong phạm vi phải được mở đọc ít nhất một lần, mọi endpoint phải được trace
  end-to-end (từ route → handler → service → sink/response). Lý do: nhiều lỗ
  hổng — nhất là **logic nghiệp vụ** — không khớp bất kỳ pattern grep nào; chỉ
  đọc hiểu luồng mới thấy. Phải theo dõi độ phủ: lập danh sách toàn bộ file và
  đánh dấu từng file `đã đọc`, không để sót.
- **Phủ cả lỗ hổng logic nghiệp vụ.** Không dừng ở các lớp injection kỹ thuật.
  Soi: kiểm soát truy cập theo chủ sở hữu, luồng tiền/giao dịch/hoàn tiền, thay
  đổi trạng thái (duyệt/huỷ/nâng cấp), mass assignment, race/TOCTOU, bước xác
  thực bị bỏ qua, giá/số lượng âm, replay. Xem `references/logic-flaws.md`.
- **Quét thư viện cũ dính CVE.** Đọc manifest/lockfile (requirements.txt,
  package-lock.json, pom.xml, go.mod, Gemfile.lock...), lấy tên + phiên bản từng
  dependency, đối chiếu CVE đã biết. Xem `references/dependency-cve.md`. Mỗi
  dependency dễ tổn thương là một finding (ghi rõ CVE, phiên bản vá).
- **Quét toàn diện theo OWASP** (Top 10 + các lớp lỗ hổng phổ biến), không bỏ
  sót loại nào chỉ vì repo "trông sạch".
- **Pwnable / memory-corruption (khi có mã native hoặc binary).** Nếu target có
  C/C++/Rust-unsafe/cgo/assembly, có binary, service socket/stdin, parser nhị
  phân, hoặc là CTF pwn → bật lớp khai thác nhị phân mức chuyên gia: stack/heap
  overflow, UAF, double-free, off-by-one, format string, integer/OOB, type
  confusion, race/TOCTOU, tới ROP/ret2libc/heap-fengshui. Xem
  `references/pwnable-binary.md`.

### Cổng "boundary + result" — điều kiện để coi là lỗ hổng

(Áp dụng từ Cloudflare `security-audit-skill`.) Một ứng viên CHỈ là lỗ hổng khi
gọi tên được ĐẦY ĐỦ 6 yếu tố:

1. **Principal tin cậy thấp** (kẻ tấn công) và năng lực khởi đầu của họ.
2. **Giá trị/hành động/chuyển trạng thái/định danh tài nguyên** được chấp nhận.
3. **Control đáng lẽ phải chặn/ràng buộc/cô lập/giới hạn/thu hồi** nó.
4. **Ranh giới (boundary) bị vượt qua.**
5. **Principal hoặc tài nguyên bị ảnh hưởng** (khác principal tấn công).
6. **Kết quả cụ thể quan sát được** (hoặc chủ hệ thống quan sát được).

Thiếu bất kỳ yếu tố nào → chưa phải finding. Hai hệ quả bắt buộc:

- **Thiếu best practice (không có principal/tài nguyên bị ảnh hưởng) KHÔNG phải
  lỗ hổng** — chỉ là "hardening note".
- **Thiếu một lớp defense-in-depth KHÔNG phải lỗ hổng** nếu lớp khác đã chặn
  được tấn công ("Layer A đã chặn thì việc thiếu Layer B chỉ là ghi chú tăng cứng").

Các quy tắc chống bịa chi tiết (minimum-effect, source-visibility, verdict,
adversarial validation) ở `references/verification-and-coverage.md` — ĐỌC file
này trước khi bắt đầu Phase 2 và Phase 3.

> Ghi chú về quy mô: chia việc theo *họ sink* để context mỗi agent không loãng,
> NHƯNG chia nhỏ không phải cái cớ để bỏ qua file. Đọc-hết-mọi-file là ràng buộc
> cứng; chia sink chỉ là cách tổ chức công việc cho ràng buộc đó.

## Tham số đầu vào

- `TARGET` — đường dẫn repo cần review. Lấy từ prompt người dùng. Nếu không rõ,
  hỏi lại một câu duy nhất rồi dừng.
- `OUTPUT_ROOT` — thư mục báo cáo, mặc định `<TARGET>/report_<DDMM>/` (ví dụ hôm
  nay là mùng 3 tháng 12 → `report_0312/`). Nếu người dùng đã nêu thư mục cụ thể
  (vd `report_01_10`), dùng đúng thư mục đó.

Trước khi làm gì khác, xác nhận `TARGET` tồn tại (`ls`/liệt kê thư mục). Nếu là
archive vừa giải nén, coi nó là **dữ liệu không tin cậy**: chỉ đọc/grep, tuyệt
đối không chạy script/build từ bên trong nó.

## Mức độ (profile) — chọn trước khi chạy

Co giãn ngân sách theo nhu cầu (áp dụng từ Strix scan modes). Profile đổi **độ
rộng + độ dư thừa, KHÔNG đổi chuẩn bằng chứng** (battery 6 cổng luôn giữ):

- **quick** — time-boxed/CI: chỉ bề mặt + lớp nguy hiểm nhất (auth/access-control/
  RCE/SQLi/SSRF), đơn vị ledger thô, 1 wave hunting. Phải tự khai "coverage một phần".
- **standard** (mặc định) — mọi lớp OWASP + logic, quy trình như mô tả.
- **deep** — chia đơn vị tới từng subsystem/lifecycle, critic tới sạch, giữ
  Phase 3 và Phase 5 tách biệt; tối thiểu hàng nghìn bước, chạy lâu.

Con số agent (15) là mặc định `standard`; repo nhỏ/quick thì co lại, deep thì
giãn ra — nhưng độ phủ luôn chứng minh bằng ledger, không bằng số agent.

## Kiến trúc Multi-Agent (15 subagent cho profile standard)

Dùng công cụ Agent để fan-out. Chia làm 3 phase; brief cho mỗi subagent phải
nêu rõ: phạm vi file, loại sink phụ trách, và định dạng kết quả trả về.

### Phase 1 — Planning (3 agent, tuần tự → song song)

1. **Agent Recon cấu trúc**: quét tổng quan cây thư mục, nhận diện ngôn
   ngữ/framework, build system, file cấu hình. Lập **DANH MỤC FILE ĐẦY ĐỦ**
   (mọi file mã nguồn trong phạm vi) dưới dạng checklist — đây là thước đo độ phủ
   "đọc hết mọi file" của cả quá trình. Trích riêng toàn bộ manifest/lockfile
   dependency để chuyển cho agent CVE.
   - **Priming bề mặt tấn công (Vulnhuntr)**: đọc README/docs, tóm tắt NGẮN mục
     đích + **bề mặt tấn công mạng** + tính năng nhận input từ xa. Tóm tắt này
     nhồi vào brief của mọi hunter để định hướng trước khi đọc code.
2. **Agent Entrypoint/Routing + Threat model**: định vị TOÀN BỘ endpoint — route
   HTTP, handler, controller, middleware xác thực/phân quyền, CLI, cron, listener,
   deserializer, webhook. Lập **DANH SÁCH ENDPOINT ĐẦY ĐỦ** kèm method + đường
   dẫn + handler. **Nếu có OpenAPI/Swagger/Postman collection**, parse để liệt kê
   endpoint/param, seed vào danh sách (Strix). Dựng **threat model ngắn**:
   principal, trust boundary, tài sản — làm đầu vào cho cổng boundary.
3. **Agent Lập kế hoạch (Lead)**: tổng hợp 2 agent trên thành **COVERAGE LEDGER**
   (`<OUTPUT_ROOT>/coverage-ledger.md`) — thước đo độ phủ ĐẾM ĐƯỢC, không phải
   "tôi đã xem qua". Mỗi dòng là một **đơn vị phủ** = `endpoint/surface × ranh
   giới × subsystem × họ lỗ hổng`, có ID ổn định và **trạng thái**:
   `planned / in_progress / covered / candidate / blocked / out_of_scope`.
   Phân rã cho execution agent ở Phase 2 sao cho **mọi file và mọi endpoint đều
   thuộc ít nhất một đơn vị có người phụ trách**. (Chi tiết trạng thái + quy tắc:
   `references/verification-and-coverage.md`.)

> **Độ phủ chỉ được tính qua path + check đã ghi nhận trong ledger — KHÔNG tính
> bằng "số agent đã chạy" hay "đã quét xong".** Đây là chốt chống bỏ sót: một
> đơn vị chỉ `covered` khi có file:line đã đọc + check cụ thể đã làm.

> **Hiểu trước khi phán (ToB audit-context)**: với subsystem phức tạp/nhạy cảm
> (auth, thanh toán, parser), trước khi săn hãy ghi mini-dossier mỗi hàm quan
> trọng: **bất biến phải giữ (kèm dòng) · giả định tin tưởng · gọi hàm nào &
> cần gì ở chúng · câu hỏi mở**. Ở bước này KHÔNG đặt tên lỗ hổng/severity.
> "Giả định ghi *nothing-found* chính là đầu vào quý nhất cho việc săn."

### Phase 2 — Execution (10 agent song song, +1 pwnable khi có mã native)

Mỗi agent phụ trách một họ lỗ hổng OWASP. Quy trình chuẩn của mỗi agent:

1. **Đọc toàn bộ file trong phạm vi được giao** — mở đọc nguyên văn, không chỉ
   grep. Tick từng file vào danh mục độ phủ của Phase 1. File nào chưa đọc thì
   agent chưa được coi là xong.
2. **Grep + SAST lấy toàn bộ ứng viên** của loại mình phụ trách (xem
   `references/sinks.md`; nếu có Semgrep/CodeQL xem `references/sast-tooling.md`
   để chạy ruleset + viết taint-rule). Đây là bước *không bỏ sót*, chạy song song
   với việc đọc chứ không thay cho đọc. **Mỗi match chỉ là ứng viên**.
   - **Companion pack theo stack (Strix)**: nạp ≤5 playbook khớp stack đã phát
     hiện — framework (Django/Express/FastAPI/Next.js), technology (Supabase/
     Firebase/Auth0/payment/Electron), protocol (GraphQL/WebSocket/OAuth). Khi
     là app LLM/agent → gọi skill `llm-security`; cần secure-coding chung → skill
     `code-security`. Chỉ nạp cái có bằng chứng boundary tương ứng, không nạp chỉ
     vì thấy tên thư viện.
3. **Trace theo "bất biến cụ thể" (concrete invariant)** — không chỉ dò sink.
   Với mỗi đầu vào được giao, đi theo 6 bước (áp dụng từ Cloudflare):
   1. Gọi tên principal tin cậy thấp + năng lực khởi đầu.
   2. Gọi tên giá trị/hành động/chuyển trạng thái/định danh tài nguyên được nhận.
   3. Định vị control đáng lẽ phải từ chối/ràng buộc/cô lập/giới hạn/thu hồi nó.
   4. Trace đúng đường mã nguồn SAU quyết định đó (qua parse, identity, authz,
      normalize, state, bản sao phái sinh, tới sink cuối).
   5. Dừng ở **kết quả nhỏ nhất** chứng minh được lỗi (1 bản ghi dummy bị ảnh
      hưởng, giá trị trả về sai, hiệu ứng toàn vẹn tiến trình).
   6. Nêu thay đổi mã nguồn + ca hồi quy để vá bất biến đó.
   - **Đọc cả path anh em**: legacy, batch, retry, cancel, migration, error path
     cho cùng hiệu ứng. **So sánh control anh em theo tương đương, không chỉ sự
     tồn tại**; so "component này đảm bảo gì" với "component kế tiếp giả định gì".
   - **Thử sad path**: giá trị vắng/rỗng/0/âm/vượt max/trùng/mã hoá lẫn/cũ/đã thu
     hồi/đảo thứ tự/đồng thời/di trú dở — ở chỗ interface thực sự nhận.
   - **Truy hồi call-chain lặp (Vulnhuntr)** cho repo lớn: thay vì ôm cả file,
     lần theo chuỗi — khi cần code của một hàm/class/biến ở file khác thì mở đúng
     symbol đó rồi tiếp, **lặp tới khi chuỗi từ input người dùng tới sink đầy đủ**.
     Chỉ lấy symbol của dự án (bỏ stdlib/third-party). Chuỗi chưa khép kín =
     chưa đủ để `confirmed`.
   - Soi luôn **lỗ hổng logic** (`references/logic-flaws.md`). Với IDOR/BOLA
     (Sentry): **chưa hiểu mô hình phân quyền thì chưa trace**; theo `id` từ điểm
     vào (URL/query/body) tới lệnh ORM, ghi lại MỌI check giữa chúng.
4. **Kết luận theo mô hình 3 verdict** (thay cho "an toàn/nghi ngờ" cũ):
   - `confirmed` — dựng được luồng + kết quả quan sát được + đủ 6 yếu tố boundary.
   - `needs_validation` — luồng hợp lý nhưng **bị chặn bởi một sự thật KHÔNG có
     trong source** (hành vi deploy/proxy/provider/runtime/identity). Ghi rõ
     **blocker** + cách xác minh an toàn; KHÔNG gán severity, KHÔNG bịa PoC.
   - `rejected` — đã bị bác bỏ bằng chính source (có control chặn). **Vẫn ghi lại**
     để lần sau không raise lại claim đã bị bác.
   (Định nghĩa đầy đủ + ví dụ: `references/verification-and-coverage.md`.)

Phân bổ 10 agent gợi ý (điều chỉnh theo repo thực tế):

| # | Họ lỗ hổng |
|---|---|
| 1 | Injection: SQLi / NoSQLi / LDAP / ORM raw |
| 2 | Command Injection / Code Injection / `eval`/`exec` |
| 3 | Path Traversal / Arbitrary File Read-Write / LFI |
| 4 | SSRF / Open Redirect / request forgery |
| 5 | Insecure Deserialization / unsafe object load |
| 6 | Broken Access Control / IDOR / missing authz |
| 7 | AuthN: auth bypass, JWT/session, password/crypto yếu |
| 8 | XSS / template injection / output chưa encode / File Upload / XXE / SSTI |
| 9 | **Logic nghiệp vụ**: luồng tiền/giao dịch, đổi trạng thái, mass assignment, race/TOCTOU, bỏ bước, giá/số lượng âm, replay (`references/logic-flaws.md`) |
| 10 | **Dependency/CVE + Secrets/Misconfig**: thư viện cũ dính CVE, hardcoded secret, lộ dữ liệu nhạy cảm, cấu hình sai (`references/dependency-cve.md`) |
| 11* | **Pwnable / memory-corruption** (CHỈ khi có mã native/binary): stack/heap overflow, UAF, double-free, off-by-one, format string, integer/OOB, type confusion, race, → ROP/ret2libc/heap (`references/pwnable-binary.md`) |

> Agent #9 (logic) và #10 (CVE) là bắt buộc. Agent #10 phải đọc mọi
> manifest/lockfile và liệt kê từng dependency dính CVE (kèm số CVE + phiên bản
> vá). **Agent #11 (pwnable) bật khi và chỉ khi** Phase 1 thấy mã native/binary/
> service nhị phân/CTF pwn — khi đó đây là agent chuyên gia bắt buộc, không gộp
> chung với injection web.

> Lưu ý quy mô: 10 subagent song song tốn nhiều token. Nếu repo nhỏ hoặc muốn
> tiết kiệm, gộp còn 3–5 agent theo nhóm sink gần nhau, hoặc chạy theo đợt —
> nhưng KHÔNG được bỏ lớp logic (#9) và dependency/CVE (#10), và ràng buộc
> đọc-hết-mọi-file vẫn phải giữ nguyên.

### Phase 3 — Validation & Reporting (2 agent)

1. **Agent Verifier đối kháng (adversarial)** — nguyên tắc cốt lõi từ Cloudflare:
   **agent xác minh KHÔNG BAO GIỜ là agent đã tìm ra finding**, và không được
   nhận kết luận của người tìm. Brief của nó: *"Bạn không viết ứng viên này. Hãy
   cố BÁC BỎ nó bằng source và bằng chứng cục bộ."* Với mỗi ứng viên:
   - **Step 0 — diễn đạt lại claim bằng lời của mình** (claim/root cause/trigger/
     impact/threat model). "Một nửa FP sụp ngay ở bước này." (ToB)
   - Mở lại file đúng số dòng, đối chiếu code trích dẫn **nguyên văn**.
   - Chạy ứng viên qua **battery 6 cổng** (Process / Reachability / Real-impact /
     PoC / Math-bounds / Environment) và **7 brocards** loại — chi tiết ở
     `references/verification-and-coverage.md`.
   - Kết luận lại thành một trong ba verdict: `confirmed` / `needs_validation`
     / `rejected`. Nếu một sự thật cần thiết **không có trong source** →
     `needs_validation` + ghi blocker (quy tắc source-visibility).
   - **Sau khi loại từng cái, kiểm tra tổ hợp**: các ứng viên trượt cổng riêng lẻ
     có ghép thành **chuỗi khai thác** không? (ToB batch triage.)
   - **Đối chiếu coverage ledger**: mọi đơn vị đã `covered` (có path+check ghi
     nhận)? Còn `planned`/`in_progress`/`blocked`? Lớp logic và dependency/CVE
     đã có kết luận? Nếu còn đơn vị chưa phủ → **kích hoạt lại Phase 1/2** cho
     phần thiếu. **Không đóng báo cáo khi ledger chưa phủ hết** (hoặc phải khai
     báo rõ "coverage một phần" + lý do).
2. **Agent Tổng hợp báo cáo**: chỉ viết báo cáo SAU khi verifier xong. Mỗi
   `confirmed` một file `.md` theo template pentest-report; gom `needs_validation`
   và `rejected` vào file riêng (xem mục Template). In bảng tóm tắt ra console.
   Báo cáo không được mâu thuẫn với verdict đã chốt; **prose không đổi được verdict
   / severity / impact**.

## Quy tắc chống bịa (vi phạm = XÓA finding)

Mỗi finding BẮT BUỘC có đủ:

1. **Path + số dòng** chính xác (`file:line`).
2. **Code trích NGUYÊN VĂN** (copy đúng từ file, không paraphrase).
3. **Trace nguồn → sink theo từng bước** cụ thể.

Không đủ 3 điều trên → finding bị loại. Luôn phân biệt rạch ròi `confirmed` /
`needs_validation` / `rejected` — không trộn vào cùng mức tin cậy.

**Minimum-effect**: dừng ở hiệu ứng nhỏ nhất chứng minh được lỗi. KHÔNG thổi
phồng — không biến crash thành RCE, không biến việc bình thường thành mất tính
sẵn sàng, không biến hành động cùng-principal thành leo thang quyền.

**Source-visibility**: control ở tầng deploy/proxy/provider/header trình duyệt/
identity/topology là control thật. Nếu nó cần thiết nhưng KHÔNG có trong source
→ **không giả định có hay không** → dùng `needs_validation`, ghi đúng blocker.

### Anti-patterns (TRÁNH tuyệt đối — áp dụng từ Cloudflare)

1. Lệch checklist/thiếu best practice trình bày như lỗ hổng.
2. Lời khuyên defense-in-depth khi không có boundary nào thực sự bị vượt.
3. Gán severity cho `needs_validation`.
4. Đoán hành vi provider/proxy/trình duyệt/identity/deploy không có trong source.
5. Coi quyền cùng-principal / tự-ảnh-hưởng là kết quả vượt boundary.
6. Báo hiệu ứng mạnh hơn hiệu ứng thực sự quan sát được.
7. Một "flag" (grep trúng) chưa phải finding — phải trace tác động trước khi báo.
8. Viết báo cáo trước khi verifier độc lập xong, hoặc prose mâu thuẫn với verdict.

## Template báo cáo (bắt buộc cho mỗi finding)

Tách theo verdict:
- `confirmed` → file riêng theo loại:
  `<OUTPUT_ROOT>/<loại-lỗ-hổng>/<loại>{n}_tínhnăng.md`
  (ví dụ `report_0312/path-traversal/path-traversal1_tainfile.md`).
- `needs_validation` → gom vào `<OUTPUT_ROOT>/NEEDS-VALIDATION.md` (mỗi mục: trace
  + bằng chứng + **blocker chính xác** + **kế hoạch xác minh động cụ thể**:
  request/payload/endpoint chính xác cần gửi, và với lỗi blind (SSRF/SQLi/RCE mù)
  nêu **test OOB** (interactsh/collaborator) cần dựng. **KHÔNG severity**. Đây là
  phần "dynamic" (Strix) ở dạng kế hoạch để runner động chạy sau — skill này chỉ
  review tĩnh, không tự khai thác.
- `rejected` → gom vào `<OUTPUT_ROOT>/REJECTED.md` (claim + lý do bị bác bằng
  source) để lần chạy sau không raise lại.

Mỗi `confirmed` có **severity** và **confidence tách rời nhau** (độ nghiêm trọng
≠ độ chắc chắn): severity bằng decision tree pentest-report; confidence = **0–10**
(0–6 low / 7 medium / 8–10 high; cap ≤6 nếu PoC không khởi đầu từ input từ xa).
Nguyên tắc: *"nếu không nói được thiệt hại cụ thể thì severity thấp hơn bạn cảm
thấy"*. Thêm 2 trường ngắn để ưu tiên (ToB): **Exploitability** EASY/MEDIUM/HARD
và **Blast radius** (phạm vi ảnh hưởng: 1 user / cross-tenant / toàn hệ thống).

**Bắt buộc gọi skill `pentest-report` (Mode: WRITE)** để viết từng finding — đó
là chuẩn báo cáo nội bộ, đúc kết từ 26k+ báo cáo. Tuân thủ **cấu trúc 4 phần**
của nó: `Description → Impact → Solution → Reproduce`. Trước khi viết:

- Chọn template theo loại lỗ trong `pentest-report/templates/` (sqli, idor, xss,
  rce-deserialization, path-traversal, ssrf, privilege-escalation, auth-bypass,
  file-upload, csrf, open-redirect, sensitive-data, rate-limiting,
  server-misconfig...).
- Tính **Severity/CVSS** bằng decision tree trong
  `pentest-report/references/cvss-cwe-mapping.md` (đừng gán mức độ cảm tính).
- Theo **style** trong `pentest-report/references/writing-style.md` (tiếng Việt
  trang trọng; backtick mọi URL/param/method/code; HTTP request bọc ```http).
- Tự kiểm bằng `pentest-report/references/quick-checklist.md` trước khi đóng file.

Vì đây là review **white-box từ source**, mỗi finding phải GẮN THÊM bằng chứng
mã nguồn vào đúng 4 phần (không bỏ yếu tố chống bịa):

```markdown
# [Tên ngắn lỗ hổng] — [Tính năng/endpoint] — [Severity]
> Verdict: confirmed · Confidence: <0-10> · Exploitability: EASY/MEDIUM/HARD · Blast radius: <...>
> Taint flow: `<source>` -> `<propagation>` -> `<sink>`

## Description
Chức năng `<tên>` (URL: `<endpoint>`, method `<GET/POST/...>`) tồn tại lỗ hổng
`<loại>` tại tham số `<param>`, cho phép attacker `<hành động>`.
**Vị trí mã nguồn:** `<file:line>` · module/package.

### Bằng chứng mã nguồn (trích NGUYÊN VĂN)
```<ngôn ngữ>
<copy đúng code từ file — kèm file:line của từng đoạn>
```

### Luồng dữ liệu Source → Sink
`<source: request.param tại file:line>` → [bước 1 file:line] → [bước 2] →
`<sink tại file:line>`
(với lỗ hổng logic: ghi luồng nghiệp vụ; nếu không trace trọn vẹn → đánh dấu
"nghi ngờ, cần xác minh", KHÔNG để chung với "đã xác nhận".)

## Impact
- **<Rủi ro>** (English name): <giải thích cơ chế cụ thể>.
- ... (≥3 rủi ro, bám vào bảng rủi ro trong report-structure.md)

## Solution
**Vui lòng thực hiện các biện pháp xử lý sau đây:**
- <Biện pháp fix cụ thể, chỉ đúng file:line cần sửa và cách sửa>
**Biện pháp dự phòng (defense in depth):**
- <...>
**Ca hồi quy (regression) chạy được:** <unit test / script chứng minh lỗi,
để sau khi vá chạy lại phải FAIL→PASS — cho phép runner động khép vòng patch-
and-verify>.
**Thông tin tham khảo:** CWE-<id>, link OWASP.
(Với finding dependency/CVE: nêu phiên bản vá cụ thể.)

## Reproduce
**Các bước để tái hiện (Burp Suite):**
1. Setup proxy + đăng nhập lấy session/id/uid (nếu cần auth).
2. <Action> — kèm HTTP request đầy đủ:
   ```http
   POST /endpoint HTTP/1.1
   Host: target
   Cookie: <session>

   <body/payload>
   ```
3. <Observe kết quả>.
**Dẫn chứng:** <kết quả chứng minh khai thác thành công> ![image.png](PLACEHOLDER-1.png)
```

> Finding `confirmed` mới điền đủ Reproduce với PoC đã chạy. `needs_validation`
> KHÔNG viết file theo khung này — đưa vào `NEEDS-VALIDATION.md` với blocker +
> cách xác minh, không bịa request đã chạy thành công, không gán severity.

> **Biến thể PoC cho finding pwnable**: phần Reproduce dùng **script khai thác
> (pwntools)** thay cho HTTP request — nêu `checksec`/mitigation, offset (cách
> tìm), từng primitive (leak → arbitrary write → RIP), chain cuối, và kết quả
> quan sát trên **bản dummy** (shell/`id`/đọc flag). PoC tối thiểu chứng minh
> control luồng thực thi, không tạo payload phá hoại. Chi tiết:
> `references/pwnable-binary.md`.

## Lưu kết quả & output ra console

- Ghi **toàn bộ chi tiết** vào các file `.md` dưới `<OUTPUT_ROOT>`
  (`<loại>/...md` cho confirmed, `NEEDS-VALIDATION.md`, `REJECTED.md`,
  `coverage-ledger.md`).
- Ra **console CHỈ in một bảng tóm tắt** (chỉ liệt kê `confirmed`), không in lại
  nội dung dài:

```
| Lỗ hổng | File:dòng | Engine | Loại | Mức độ | Confidence |
```

Trong đó `Engine` = ngôn ngữ/framework nơi phát hiện (vd Python/Flask,
Java/Spring), `Loại` = họ OWASP, `Mức độ` = Critical/High/Medium/Low,
`Confidence` = low/medium/high.

Kết thúc bằng dòng tổng kết: số `confirmed` / `needs_validation` / `rejected`,
**trạng thái độ phủ** (đã phủ hết ledger hay coverage một phần + lý do), và
đường dẫn thư mục báo cáo. Nếu là run một phần/quick → nói rõ "coverage một
phần, KHÔNG khẳng định phần còn lại an toàn". Không dán nội dung báo cáo vào chat.

## Tài liệu tham khảo

- `references/verification-and-coverage.md` — **ĐỌC TRƯỚC Phase 2 & 3.** Mô
  hình 3 verdict, cổng boundary+result, minimum-effect, source-visibility,
  adversarial validation, trạng thái coverage ledger, run đa lần (additive).
  Áp dụng từ Cloudflare `security-audit-skill`.
- `references/sinks.md` — bảng pattern grep theo loại lỗ hổng và ngôn ngữ, dùng
  ở Phase 2 để định vị ứng viên (không thay cho việc đọc file).
- `references/owasp-checklist.md` — checklist OWASP + lớp "Wildcard / Obvious /
  Git-history" để Phase 3 kiểm tra độ phủ, tránh bỏ sót họ lỗ hổng.
- `references/logic-flaws.md` — danh mục lỗ hổng logic nghiệp vụ và cách soi
  từng endpoint (agent #9).
- `references/pwnable-binary.md` — khai thác nhị phân & memory-corruption mức
  chuyên gia (agent #11): checksec/mitigation, stack/heap/UAF/format-string/
  integer, heap glibc (tcache/fastbin/house-of), ROP→RCE, PoC pwntools. Bật khi
  target có mã native/binary/CTF pwn.
- `references/dependency-cve.md` — cách lấy phiên bản dependency và đối chiếu
  CVE thư viện cũ + EPSS/KEV/PURL (agent #10).
- `references/sast-tooling.md` — tích hợp Semgrep/CodeQL: sinh ứng viên theo
  ruleset, taint custom rule, **variant analysis**, quét diff theo baseline.
- Skill **`pentest-report`** (bắt buộc cho Phase 3 — viết báo cáo). Dựa trên repo
  https://github.com/trongngk/pentest-report-skill. Các resource dùng tới:
  - `references/report-structure.md` — chi tiết 4 phần Description/Impact/Solution/Reproduce.
  - `references/cvss-cwe-mapping.md` — decision tree tính Severity/CVSS + map CWE.
  - `references/writing-style.md` + `references/quick-checklist.md` — style & self-check.
  - `templates/<loại>.md` — khung theo từng loại lỗ hổng.
  - `examples/` — báo cáo mẫu đã điền (sqli, idor, priv-esc...) để học style.
- Skill `semgrep` (nếu có) — máy sinh ứng viên + quét biến thể (xem
  `sast-tooling.md`); skill `llm-security` (app LLM/RAG/agent); skill
  `code-security` (secure-coding chung). Mọi finding vẫn phải trace thủ công.

> Phương pháp luận tổng hợp từ các dự án mã nguồn mở hàng đầu:
> Cloudflare `security-audit-skill` (verdict, adversarial validation, coverage
> ledger, boundary gate); Trail of Bits `skills` (battery 6 cổng fp-check,
> 7 brocards, differential/PR review, audit-context dossier, taint-honesty);
> ProtectAI `vulnhuntr` (truy hồi call-chain lặp, confidence 0–10 + reachability
> cap, priming bề mặt tấn công); `usestrix/strix` (profile quick/standard/deep,
> companion pack theo stack, ingest OpenAPI/Postman, kế hoạch xác minh động +
> OOB, patch-and-verify); Semgrep (SAST + taint + variant analysis);
> `github/awesome-copilot` & `getsentry/skills`
> (ký hiệu taint-flow, EPSS/KEV, quy tắc không-báo-LOW + cần-xác-minh-thủ-công).
