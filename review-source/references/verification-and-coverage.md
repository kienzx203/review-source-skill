# Xác minh & Độ phủ — kỷ luật chống bịa

Áp dụng từ Cloudflare `security-audit-skill`. Đọc TRƯỚC khi chạy Phase 2 và
Phase 3. Mục tiêu: biến "cảm giác có lỗ hổng" thành bằng chứng đếm được, và
biến "đã xem qua" thành độ phủ kiểm toán được.

## Mục lục
1. Mô hình 3 verdict
2. Cổng ứng viên (candidate gate)
3. Minimum-effect
4. Source-visibility
5. Adversarial validation
6. Coverage ledger — trạng thái & quy tắc
7. Fingerprint & gom trùng
8. Run đa lần (additive)
9. Severity & confidence

---

## 1. Mô hình 3 verdict

Mọi ứng viên kết thúc ở ĐÚNG MỘT trạng thái:

- **`confirmed`** — dựng được luồng trọn vẹn + kết quả quan sát được (hoặc chủ
  hệ thống quan sát được) + đủ 6 yếu tố boundary. Có severity + confidence.
- **`needs_validation`** — giả thuyết hợp lý, có trace + bằng chứng source,
  NHƯNG bị chặn bởi một sự thật **không nhìn thấy trong source** (xem mục 4).
  Ghi **blocker chính xác** + **cách xác minh an toàn**. KHÔNG severity, KHÔNG
  PoC bịa, KHÔNG "hoàn thành suy đoán".
- **`rejected`** — đã bị bác bỏ bằng chính source (control thực sự chặn). Vẫn
  **lưu lại** claim + lý do bác, để lần chạy sau không raise lại điều đã bác.

Một ứng viên bị source bác bỏ KHÔNG phải `needs_validation`. `needs_validation`
chỉ dành cho "bị chặn bởi sự thật ngoài source", không phải "chưa chắc".

## 2. Cổng ứng viên (candidate gate)

Để lên `confirmed`, ứng viên phải QUA ĐỦ 6 cổng (battery từ Trail of Bits
`fp-check` — TẤT CẢ phải pass):

1. **Process** — có bằng chứng cho từng bước (trace file:line + root cause +
   control mạnh nhất nhìn thấy trong source).
2. **Reachability** — có bằng chứng đường đi do kẻ tấn công điều khiển, và PoC
   xác nhận tới được.
3. **Real impact** — hệ quả thật (RCE / leo quyền / lộ thông tin / vượt boundary
   có nghĩa). *Chỉ là "kém bền vững vận hành" → trượt.*
4. **PoC validation** — PoC (pseudocode / chạy được / unit test) cho thấy
   attacker control + trigger + impact.
5. **Math bounds** — nếu lỗi phụ thuộc điều kiện số học (length/index/offset/
   tràn), phải **chứng minh bằng đại số** rằng điều kiện xấu KHẢ THI. Nếu toán
   học chứng minh validation đã chặn → trượt (là `rejected`).
6. **Environment** — các lớp bảo vệ môi trường KHÔNG triệt tiêu hoàn toàn lỗ hổng.

Và các quy tắc nền:

- **Step 0 — diễn đạt lại claim bằng lời của mình TRƯỚC khi làm gì khác.** "Một
  nửa false positive sụp ngay ở bước này vì claim không còn mạch lạc khi phát
  biểu chính xác." (ToB). Ghi: claim, root cause, trigger, impact, threat model.
- **Không thổi phồng** (xem mục 3). **Severity phải chứng minh** — LLM thiên về
  "thấy lỗ hổng" và thổi severity.
- Thiếu sự thật source-visible / không quan sát được cục bộ → `needs_validation`,
  nêu blocker chính xác (mục 4).
- Thiếu best practice mà không có principal/tài nguyên bị ảnh hưởng → loại hoặc
  hardening note.
- Trả về rỗng khi không có gì qua cổng. Không cố nặn ra LOW finding.

### 7 brocards — quy tắc loại (ToB vulnerability-triage)

Verifier loại ứng viên nếu trúng một trong các brocard (trừ khi có ngoại lệ nêu):

1. **Không lỗ hổng nếu thiếu threat model** — phải đủ attacker + năng lực + cơ
   chế khai thác + impact thật; thiếu một phần → `needs_validation`.
2. **Không "exploit từ trên trời rơi xuống"** — loại nếu kẻ tấn công ĐÃ có sẵn
   (hoặc hơn) năng lực mà exploit định mang lại; chỉ nhận nếu nó cho thêm thực sự.
3. **Không lỗ hổng ngoài phạm vi sử dụng** — loại nếu path không tới được trong
   dùng thực; nhận nếu tới được (hoặc code dùng rộng không chứng minh được an
   toàn cho mọi caller).
4. **Không lỗ hổng từ hành vi đúng chuẩn** — hành vi tuân thủ spec thì không phải
   bug (trừ khi dự án hứa chặt hơn).
5. **Không lỗ hổng từ hành vi đã ghi tài liệu** — đã document rõ (nhất là có cảnh
   báo bảo mật) thì không phải bug.
6. **Không "thuốc chữa tệ hơn bệnh"** — loại nếu chi phí/đổ vỡ của remediation
   rõ ràng lớn hơn rủi ro.
7. **Báo cáo không đủ cũng không cần** — đánh giá bằng MÔ TẢ KỸ THUẬT, bỏ qua số
   CVE/điểm CVSS/uy tín người báo. Điểm cao + mô tả mơ hồ → `needs_validation`.

### Taint-honesty (ToB taint-trace + awesome-copilot)

- **Reachability ≠ taint flow**: một path "tới được" chưa chứng minh dữ liệu bẩn
  CHẢY qua đó. Phải có luồng dữ liệu thật.
- **Sanitizer có tính đặc thù**: HTML-escape KHÔNG chống SQL/shell; mỗi sink cần
  đúng loại làm sạch của nó.
- **Skip/empty/failed ≠ clean**: "không có finding" phải phân biệt với "chưa quét
  / quét lỗi". "Looks fine" không phải bằng chứng — cần trace + bằng chứng cụ thể.
- **Sau khi loại từng cái, kiểm tra tổ hợp**: các ứng viên bị trượt cổng riêng lẻ
  có **ghép thành chuỗi khai thác** không? (ToB fp-check batch triage.)

## 3. Minimum-effect

Dừng ở hiệu ứng NHỎ NHẤT chứng minh được lỗi. Không:
- biến crash → code execution;
- biến việc thường → mất tính sẵn sàng của tài nguyên chia sẻ;
- biến hành động cùng-principal → leo thang quyền.

Không tạo dữ liệu dai dẳng / hậu-sự-cố / che giấu vượt quá mức tối thiểu.

## 4. Source-visibility

Control ở tầng **deploy, proxy, provider/cloud, header trình duyệt, chính sách
identity, ACL broker, đóng gói, topology** là control THẬT. Nếu nó cần thiết cho
kết luận nhưng KHÔNG có trong repo:

> Không giả định là có, cũng không giả định là không. Dùng `needs_validation`,
> ghi đúng cái đang thiếu và cách chủ hệ thống kiểm chứng an toàn.

## 5. Adversarial validation

- **Người xác minh KHÔNG BAO GIỜ là người tìm ra.** Agent verifier là agent mới,
  không được đưa kết luận của người tìm.
- Nhiệm vụ của verifier là **cố bác bỏ** ứng viên từ source + bằng chứng cục bộ
  bị giới hạn, không phải xác nhận lại.
- Nếu verifier NÂNG verdict (nhất là lên `confirmed`) hoặc đổi vật chất root
  cause/trace/input/impact/severity → bản thay thế đó phải qua **một verifier
  độc lập nữa** mới được áp dụng.
- "Validator chạy xong" chỉ chứng minh định dạng + ledger nhất quán, KHÔNG chứng
  minh finding đúng.

## 6. Coverage ledger — trạng thái & quy tắc

Ghi ở `<OUTPUT_ROOT>/coverage-ledger.md` (hoặc .json). Mỗi **đơn vị phủ** =
`entry surface/endpoint × trust boundary × subsystem × attack class`, có ID ổn
định. Trạng thái:

| Trạng thái | Ý nghĩa |
|---|---|
| `planned` | đã lên kế hoạch, chưa ai làm |
| `in_progress` | đang có agent phụ trách |
| `blocked` | bị chặn, ghi rõ lý do |
| `covered` | ĐÃ đọc path + làm check cụ thể (ghi file:line + check) |
| `candidate` | sinh ra ứng viên, chờ verifier |
| `deferred` | hoãn có chủ đích |
| `out_of_scope` | ngoài phạm vi — **không bao giờ tính là `covered`** |

Quy tắc vàng:
- **Độ phủ chỉ tính qua path + check đã ghi.** "Số agent đã chạy", "đã quét
  xong", "một wave im lặng" KHÔNG phải bằng chứng độ phủ.
- Đơn vị mở lại thì **lưu trữ bằng chứng cũ (attempts), không ghi đè**.
- Không đóng run khi còn `planned`/`in_progress` chưa giải quyết — hoặc phải
  khai báo run một phần + lý do.
- Mỗi wave hunting xong, một **critic** (agent mới) rà: entrypoint chưa map,
  path song song chưa check, lifecycle mode thiếu, companion class đã chọn mà
  chưa có đơn vị, exclusion vô lý, đơn vị đóng mà không có path/check. Critic
  **chỉ đề xuất độ phủ, không đề xuất finding**. Vòng lặp của parent (không phải
  mình `stop` của critic) quyết định có chạy wave nữa không.

## 7. Fingerprint & gom trùng

- Mỗi root cause có **một fingerprint ổn định, suy ra từ source**, dùng chung
  cho mọi trạng thái. Không nhét số dòng/wave/agent/severity/verdict vào đó.
- Gom ứng viên theo fingerprint rồi theo root cause: **một root cause lộ nhiều
  đường vào/nhiều hiệu ứng = một ứng viên** với trace đầy đủ mạnh nhất, nhưng
  mỗi biến thể vẫn chứng minh tác động riêng.

## 8. Run đa lần (additive)

Chạy lại cải thiện độ phủ (một run thường chỉ tìm ~một nửa số lỗ nhiều run gộp
lại tìm ra). Khi có ledger của run trước:
- Chỉ mang theo `confirmed` cũ nếu **source + điều kiện không đổi**, và vẫn phải
  cho qua verify hiện tại. "Chỉ còn ref source cũ" KHÔNG chứng minh path chưa đổi.
- Source đã đổi cho một `confirmed` cũ → tạo đơn vị `planned` để revalidate,
  KHÔNG đưa vào danh sách loại trừ.
- `needs_validation`/`deferred`/`blocked`/`out_of_scope`/source-đổi của run
  trước → đều thành việc của run hiện tại.
- `rejected` cũ chỉ "dập" đúng claim đã bác chưa đổi, KHÔNG dập độ phủ của đơn vị.
- Không có ledger cũ → nói rõ trong phần tổng kết. **Không bao giờ ngụ ý một run
  là đã quét sạch mục tiêu.**

## 9. Severity & confidence (tách rời)

- **Severity** (chỉ cho `confirmed`) = likelihood × impact; dùng decision tree
  trong `pentest-report/references/cvss-cwe-mapping.md`. "Overall severity không
  vượt quá tác động đã chứng minh." Câu hỏi phân biệt: *kết quả đã chứng minh có
  đánh bại hoàn toàn một control cho hành động có hậu quả thật, hay chỉ làm yếu
  đi? Nếu không nói được thiệt hại cụ thể → severity thấp hơn bạn cảm thấy.*
- **Confidence** = thang **0–10**, **độc lập** với severity (tách ưu tiên khỏi
  độ chắc). Quy ước (Vulnhuntr): `<7` khó là lỗ hổng → thường `rejected`/không
  báo; `=7` cần điều tra thêm → `needs_validation`; `≥8` rất có khả năng là thật
  → đủ cân nhắc `confirmed`. Map ra nhãn in bảng: 0–6 = low, 7 = medium, 8–10 =
  high.
- **Reachability cap (Vulnhuntr)**: nếu PoC **không khởi đầu từ input người dùng
  từ xa** (HTTP/API/RPC/socket) — ví dụ cần quyền local/CLI/đã là admin — thì
  **ép confidence ≤ 6**. Lỗ "chỉ khai thác được tại chỗ" bị tự động hạ, không
  được lên `confirmed` remote.
- **Không báo lỗ hổng LOW thuần lý thuyết** (Sentry): HIGH = đã trace + xác nhận
  → báo kèm bằng chứng; MEDIUM = nghi có nhưng chưa xác nhận → `needs_validation`,
  KHÔNG khẳng định; LOW/lý thuyết/đã bị mitigate → **không báo**.
