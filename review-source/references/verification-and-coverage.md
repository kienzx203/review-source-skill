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

Một ứng viên chỉ được giữ khi:

1. Có **trace source tương đối đầy đủ** (file:line) + bằng chứng cho root cause,
   gồm cả **control mạnh nhất nhìn thấy trong source**.
2. Để thành `confirmed`: có **kết quả cục bộ quan sát được**, tác động có nghĩa
   qua một boundary đã nêu, điều kiện đầy đủ, và **không còn lớp nào chặn**.
3. **Không thổi phồng** (xem mục 3).
4. Nếu một sự thật cần thiết không nhìn thấy trong source / không quan sát được
   cục bộ → `needs_validation`, nêu blocker chính xác.
5. Thiếu best practice mà không có principal/tài nguyên bị ảnh hưởng → loại hoặc
   hardening note, KHÔNG phải finding.
6. Trả về rỗng khi không có gì qua cổng. Không cố nặn ra LOW finding.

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
- **Confidence** = low/medium/high, **độc lập** với severity (tách ưu tiên khỏi
  độ chắc). Một lỗ Critical nhưng chứng cứ còn mỏng = severity cao, confidence
  thấp → cần verify thêm.
