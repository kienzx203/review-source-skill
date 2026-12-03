# Lỗ hổng logic nghiệp vụ — cách soi từng endpoint

Lỗ hổng logic KHÔNG khớp pattern grep. Chỉ phát hiện được khi **đọc hiểu ý định
nghiệp vụ của từng endpoint** rồi tự hỏi: "kẻ tấn công có thể làm sai lệch luồng
này bằng request hợp lệ về cú pháp nhưng sai về ý định không?".

Với MỖI endpoint, đọc handler đầy đủ và kiểm tra các câu hỏi dưới đây. Mỗi câu
"có khả năng" → trace tiếp để xác nhận, dựng PoC HTTP.

## 1. Kiểm soát truy cập theo chủ sở hữu (IDOR logic)
- Endpoint thao tác theo `id`/`uid` lấy từ request có so khớp **chủ sở hữu**
  (`resource.owner_id == current_user.id`) không, hay chỉ `findById(id)`?
- Có endpoint admin nào chỉ ẩn ở UI mà không chặn ở server (force browsing)?
- Phân quyền kiểm ở đúng tầng chưa, hay chỉ ở route cha còn route con bỏ?

## 2. Luồng tiền / giao dịch / hoàn tiền
- Số tiền, số lượng, giá lấy từ client có được **xác thực lại ở server** không?
  (giá sản phẩm lấy từ request thay vì từ DB → thao túng giá.)
- Cho phép **số âm / 0** (số lượng âm → cộng tiền; hoàn tiền nhiều lần)?
- Có kiểm tra số dư/hạn mức trước khi trừ không? Thứ tự kiểm-tra-rồi-trừ có bị
  race không?
- Coupon/điểm thưởng có thể áp **nhiều lần** (replay) không?

## 3. Thay đổi trạng thái / máy trạng thái
- Có thể nhảy bước (bỏ qua xác thực OTP, bỏ bước thanh toán, tự duyệt đơn của
  chính mình)?
- Chuyển trạng thái có kiểm tra trạng thái hiện tại hợp lệ không (vd huỷ đơn đã
  giao, duyệt lại đơn đã duyệt)?
- Nâng cấp quyền/role qua endpoint cập nhật hồ sơ (gửi kèm `role=admin`)?

## 4. Mass assignment / over-posting
- Model bind trực tiếp toàn bộ body (`Model(**request.json)`, `update(req.body)`)
  mà không allowlist field → client gắn thêm `is_admin`, `balance`, `verified`.

## 5. Race condition / TOCTOU
- Thao tác nhạy cảm (rút tiền, đổi mã, dùng voucher) có khoá/giao dịch nguyên tử
  không, hay đọc-rồi-ghi tách rời → gửi song song nhiều request để vượt giới hạn.

## 6. Bỏ bước xác thực / luồng khôi phục
- Reset mật khẩu: token đoán được, không hết hạn, không gắn user, trả token
  trong response?
- Xác thực email/OTP có thể bỏ qua bằng cách gọi thẳng endpoint bước sau?
- Đăng ký: tự gán quyền, tự kích hoạt tài khoản?

## 7. Giới hạn số lần / rate (logic)
- Đăng nhập/OTP/gửi mail không giới hạn → brute force, bom thư.
- Enumeration: phản hồi khác nhau giữa "user tồn tại" và "không tồn tại".

## 8. Tin cậy sai dữ liệu client
- Quyết định bảo mật dựa trên header/cookie/hidden field do client gửi
  (`X-Is-Admin`, `role` trong JWT không verify, `price` trong form).

## Ghi finding logic
Vì không có "sink" cổ điển, phần **Luồng dữ liệu** của báo cáo ghi theo luồng
nghiệp vụ: `Request hợp lệ → [bước nghiệp vụ bị lạm dụng] → Hệ quả`. Vẫn bắt
buộc có file:line của đoạn code thiếu kiểm tra, trích nguyên văn, và PoC HTTP
dựng được (kèm bước login lấy id/uid nếu cần).
