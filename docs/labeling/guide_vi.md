# Hướng dẫn gán nhãn cảnh báo (B7) — bản 1

Dành cho: sinh viên gán nhãn độc lập (hai người, mỗi người một file). Người phân xử: Tuannt.
Căn cứ: plan v3.3 §3.2 và quy trình v3.1 §3.5. Bản này phải được đóng băng (kèm hash) trước khi chạy bất kỳ phương pháp nào trên track ứng dụng thực. Mọi sửa đổi sau buổi hiệu chỉnh tạo bản 2; bản 1 không bị xóa.

## 1. Mục đích

Công cụ quét tĩnh (CodeQL) báo hàng trăm cảnh báo trên các ứng dụng Java. Chúng tôi cần biết cảnh báo nào trỏ vào **lỗ hổng thật** (genuine) và cảnh báo nào là **báo nhầm** (false alarm), để đo xem một phương pháp loại bỏ được bao nhiêu báo nhầm và có bỏ sót lỗ hổng thật hay không. Nhãn của bạn là số liệu gốc của bài báo, nên độc lập và cẩn thận quan trọng hơn nhanh.

## 2. Được và không được làm

Được: đọc mã trong gói `code/`, dùng chức năng tìm kiếm văn bản và theo dõi định nghĩa trong trình soạn thảo, đọc tài liệu chính thức của ngôn ngữ và thư viện (Javadoc, tài liệu JDK).

Không được:
- dùng công cụ AI hoặc mô hình ngôn ngữ để hỏi về mã hay cảnh báo;
- chạy, biên dịch hoặc build mã; cài thư viện;
- tra cứu trên mạng tên dự án, issue, CVE, benchmark hay kho mã gốc để biết đáp án;
- trao đổi với người gán nhãn còn lại về từng item **trước khi** Tuannt phân xử (hỏi về cách dùng file hay hiểu hướng dẫn thì được; hỏi về nhãn thì không);
- sửa file gói mã hay đổi tên/xóa dòng trong file nộp.

Nếu bạn vô tình biết đáp án (ví dụ nhận ra dự án), ghi vào `note` của item đó.

## 3. Câu hỏi cho mỗi item

> Tại vị trí này, **code như được viết** có lỗ hổng thuộc họ X mà kẻ tấn công khai thác được không?

X là SQL injection (CWE-89), command injection (CWE-78) hoặc path traversal (CWE-22), ghi ở cột `question`. Chỉ xét **họ đó** tại **vị trí đó** (`location`). Một lỗ hổng khác trong cùng file không làm item này thành genuine.

Cột `trace` là đường dữ liệu mà công cụ quét đưa ra (file:dòng và nội dung dòng). Nó có thể **sai, thiếu hoặc chỉ là một phần**: dùng để định hướng, không dùng làm bằng chứng. Cột `code` là đoạn mã quanh vị trí (±30 dòng); nếu chưa đủ, mở file trong `code/<copy>/` (tên bản copy ghi ở cột `copy`).

## 4. Ba nhãn và mã lý do

Điền cột `label` và `reason` cho **mọi** item.

| label | reason | nghĩa |
| --- | --- | --- |
| `genuine` | `G` | Có đường từ đầu vào kẻ tấn công kiểm soát tới sink của họ X, và không có biện pháp nào vô hiệu hóa nó trên mọi đường. |
| `false_alarm` | `R1` | Đầu vào không do kẻ tấn công kiểm soát (hằng số, cấu hình triển khai, giá trị sinh nội bộ). |
| `false_alarm` | `R2` | Bị vô hiệu hóa trên **mọi** đường: tham số hóa đúng, allowlist chặt, hoặc (path) chuẩn hóa đường dẫn rồi kiểm tra nằm trong thư mục cho phép, hoặc lệnh dùng mảng đối số không qua shell với đối số không điều khiển được lệnh. |
| `false_alarm` | `R3` | Vị trí không phải sink của họ X (ví dụ chuỗi chỉ để ghi log, không thực thi). |
| `false_alarm` | `R4` | Không thể tới được (mã chết, nhánh không bao giờ chạy). |
| `false_alarm` | `R5` | Lý do khác. **Bắt buộc** ghi `note`. |
| `undecided` | `U1` | Thiếu mã hoặc cấu hình ngoài gói mã để quyết định. **Bắt buộc** `note` nói thiếu gì. |
| `undecided` | `U2` | Quá 25 phút mà chưa quyết định được. **Bắt buộc** `note` nói vướng ở đâu. |
| `undecided` | `U3` | Đặc tả mơ hồ (không rõ nên coi là lỗ hổng hay không). **Bắt buộc** `note`. |

Chọn `undecided` khi thật sự không thể quyết định, đừng dùng để tránh việc khó. Mỗi item chỉ có một nhãn; không để trống.

Quy tắc nguồn dữ liệu:
- Đầu vào kẻ tấn công kiểm soát gồm: tham số HTTP, header, cookie, body, tên file tải lên, và dữ liệu từ mạng hoặc người dùng khác.
- Dữ liệu đọc từ cơ sở dữ liệu hay file chỉ tính là kiểm soát được nếu người dùng ghi được vào đó trong ứng dụng (ghi chú rõ trong `note`).
- Cần đăng nhập hoặc quyền thấp để khai thác **không** biến cảnh báo thành false alarm; ghi vào `note`. Chỉ khi yêu cầu quyền khiến kẻ tấn công không thể kiểm soát đầu vào thì mới là R1.
- Một lọc "có vẻ tốt" nhưng bỏ qua được (ví dụ chỉ chặn một ký tự, kiểm tra sai thứ tự) **không** vô hiệu hóa lỗ hổng.

## 5. Cột `scope` (bắt buộc)

Ghi nơi mã nằm, **không** ảnh hưởng nhãn: `prod` (mã ứng dụng chạy thật), `test` (mã kiểm thử), `example` (mã mẫu/demo), `generated` (mã sinh tự động), `unclear`. Nhãn vẫn trả lời câu hỏi ở mục 3 cho mã như được viết. Chúng tôi phân tích riêng theo `scope` sau này.

## 6. Các cột còn lại

- `confidence`: 1 = không chắc, 2 = khá chắc, 3 = rất chắc.
- `minutes`: số phút bạn thực sự dành cho item (số dương, dùng để ước lượng khối lượng). Ghi trung thực.
- `note`: ghi chú ngắn; bắt buộc với R5, U1, U2, U3.

Giới hạn: **tối đa 25 phút mỗi item**. Hết 25 phút mà chưa quyết định: `undecided` + `U2`.

## 7. Cách làm và nộp

1. Làm theo thứ tự file (`order`). Các item cùng file được xếp liền nhau để bạn đọc một lần. Hai người có thứ tự khác nhau, đó là chủ ý.
2. File `calibration_<mã>.csv` làm **trước** (20 item, buổi hiệu chỉnh). File `items_<mã>.csv` làm sau khi hiệu chỉnh xong và nhận bản hướng dẫn cuối.
3. Mở CSV bằng Excel hoặc LibreOffice (UTF-8); chỉ điền 6 cột cuối. Lưu lại dạng **CSV UTF-8**, giữ tên file, và nộp cho Khoa (không gửi qua kênh có người còn lại).
4. Sẽ có lệnh kiểm tra file (`b7_labels check`) báo dòng thiếu hoặc điền sai (nhãn ngoài danh sách, lý do không khớp nhãn, thiếu ghi chú). Sửa theo báo cáo.
5. Trong số item sẽ có một số item đã biết đáp án, trộn lẫn để kiểm tra chất lượng gán nhãn; bạn không cần và không thể phân biệt chúng. Chúng không trở thành nhãn.

## 8. Ví dụ tổng hợp (không thuộc bộ item thật)

**Ví dụ 1: SQL injection, genuine (`G`).**
```java
String id = request.getParameter("id");
String sql = "SELECT * FROM users WHERE id = " + id;
stmt.executeQuery(sql);
```
`id` đến từ tham số HTTP, nối thẳng vào câu lệnh, không có lọc. `label=genuine`, `reason=G`.

**Ví dụ 2: SQL injection, false alarm `R2`.**
```java
String id = request.getParameter("id");
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
ps.setString(1, id);
```
Tham số hóa trên mọi đường. `label=false_alarm`, `reason=R2`.

**Ví dụ 3: path traversal, false alarm `R2` chỉ khi đủ điều kiện.**
```java
File f = new File(base, name).getCanonicalFile();
if (!f.toPath().startsWith(base.toPath())) throw new SecurityException();
```
Chuẩn hóa rồi kiểm tra nằm trong `base` trước khi dùng: `R2`. Nếu kiểm tra xảy ra **sau** khi đọc file, hoặc chỉ dùng `contains("..")`, thì **không** vô hiệu hóa: `genuine`.

**Ví dụ 4: command injection, false alarm `R1`.**
```java
String cmd = "ls " + System.getProperty("app.dir");
Runtime.getRuntime().exec(cmd);
```
Giá trị lấy từ thuộc tính hệ thống do triển khai đặt, kẻ tấn công không kiểm soát: `R1` (ghi `note` nếu bạn thấy khả năng ngược lại).

**Ví dụ 5: `undecided` `U1`.** Giá trị đi qua một hàm của thư viện nội bộ không có trong gói mã và tên hàm không cho biết nó làm gì: `undecided`, `U1`, `note="thiếu lớp SanitizerX"`.

## 9. Sau khi nộp

Chúng tôi tính tỷ lệ đồng ý thô và Krippendorff's alpha giữa hai người **trước khi thảo luận**. Các item hai người khác nhau sẽ do Tuannt phân xử; các item vẫn không quyết định được bị loại khỏi tỷ lệ chính và được đếm, kèm hai phân tích độ nhạy. Bạn sẽ được cho biết kết quả và được ghi nhận đóng góp theo thỏa thuận với Khoa. Không có câu trả lời "đúng ý" nào: nhãn trung thực, kể cả `undecided`, là điều chúng tôi cần.
