# Đặc tả Bộ 18 Luật Bảo mật & Công thức Điểm Trạng thái (Mini-CSPM)

> **Học phần:** An ninh mạng (123038) — **Đề tài 27:** Xây dựng công cụ đánh giá trạng thái an ninh đám mây từ cấu hình hạ tầng (Mini-CSPM)  
> **Nguồn chân lý cấu trúc (Machine-Readable):** [`rules/rules.yaml`](../rules/rules.yaml)  
> **Môi trường thực nghiệm mục tiêu:** Terraform IaC + LocalStack Community Edition (`http://localhost:4566`, bản miễn phí)

---

## 1. Tổng quan Bộ 18 Luật Kiểm tra

Bộ tiêu chí của **Mini-CSPM** gồm **18 luật bảo mật** phủ đều 4 miền cốt lõi của Cloud Security theo yêu cầu Đề tài 27 (15–20 kiểm tra) và ánh xạ trực tiếp vào lý thuyết **Chương 6.1 — Bảo mật Điện toán Đám mây** (Mô hình Trách nhiệm Chia sẻ, 5 nhóm tài sản & rủi ro, Nguyên tắc Đặc quyền tối thiểu, Mã hóa dữ liệu & Quản lý khóa, Giám sát tập trung và Khả năng phục hồi) cùng **CIS AWS Foundations Benchmark v3.0**.

### Phân bố theo Miền & Mức độ nghiêm trọng

| Miền (Domain) | Số luật | Critical | High | Medium | Low | Mã luật |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **IAM** (Danh tính & Phân quyền) | 5 | 2 | 1 | 2 | 0 | `IAM-01` .. `IAM-05` |
| **Storage / S3** (Lưu trữ dữ liệu) | 5 | 2 | 2 | 0 | 1 | `STG-01` .. `STG-05` |
| **Network / SG** (Mạng & Tường lửa ảo) | 4 | 2 | 0 | 2 | 0 | `NET-01` .. `NET-04` |
| **Logging** (Nhật ký & Giám sát) | 4 | 0 | 3 | 0 | 1 | `LOG-01` .. `LOG-04` |
| **Tổng cộng** | **18** | **6** | **6** | **4** | **2** | **18 luật** |

---

## 2. Chi tiết 18 Luật Bảo mật

### 2.1. Miền IAM — Quản lý Danh tính & Truy cập (`IAM-01` .. `IAM-05`)

| Mã luật | Mức độ | Tiêu đề & Tài nguyên kiểm tra | Logic kiểm tra cốt lõi | Khắc phục khuyến nghị | Tham chiếu |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **IAM-01** | **Critical** | **Chính sách IAM cấp toàn quyền quản trị (`*/*`)**<br>`aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy` | Parse JSON của `policy`. **FAIL** nếu có statement `Effect == "Allow"` chứa `Action` là `"*"` (hoặc `"*:*"`) **và** `Resource` là `"*"`. | Thu hồi quyền wildcard `*/*`, chỉ cấp đúng hành động và ARN tài nguyên cụ thể theo *Least Privilege*. | Ch6.1 (Slide 10, 14–15); CIS AWS 1.16 |
| **IAM-02** | **Medium** | **Gán trực tiếp policy cho IAM User thay vì Group/Role**<br>`aws_iam_user_policy`, `aws_iam_user_policy_attachment` | **FAIL** nếu tồn tại policy (inline hoặc managed) gắn trực tiếp vào `aws_iam_user`. | Gom người dùng vào `aws_iam_group` theo vai trò và gắn policy cho Group, hoặc dùng `aws_iam_role`. | Ch6.1 (Slide 14–15); CIS AWS 1.15 |
| **IAM-03** | **High** | **Trust Policy của IAM Role cho phép `Principal: "*"` không điều kiện**<br>`aws_iam_role` | Parse `assume_role_policy`. **FAIL** nếu có statement `Effect == "Allow"` với `Principal == "*"` hoặc `{"AWS": "*"}` mà thiếu `Condition` ràng buộc. | Giới hạn `Principal` chỉ gồm service hoặc ARN tài khoản tin cậy; bổ sung `Condition` (`sts:ExternalId`, `aws:PrincipalArn`). | Ch6.1 (Slide 10, 14); CIS AWS 1.16 / NIST SP 800-210 |
| **IAM-04** | **Medium** | **Chính sách mật khẩu tài khoản IAM yếu hoặc chưa cấu hình**<br>`aws_iam_account_password_policy` | **FAIL** nếu thiếu `aws_iam_account_password_policy` hoặc không đạt: độ dài $\ge 14$, đủ chữ hoa/thường/số/ký tự đặc biệt, chống tái sử dụng $\ge 5$, hết hạn $\le 90$ ngày. | Khai báo `aws_iam_account_password_policy` đạt đầy đủ baseline độ phức tạp và vòng đời mật khẩu. | Ch6.1 (Slide 10, 15); CIS AWS 1.8, 1.9 |
| **IAM-05** | **Critical** | **Khóa truy cập gán cứng (hardcoded key) trong IaC hoặc Access Key tĩnh**<br>`terraform_iac_source`, `aws_iam_access_key` | **FAIL** nếu quét tĩnh phát hiện chuỗi khóa giả định/thật (`FAKE_DEMO_AKIA...`, `AKIA[0-9A-Z]{16}`, hoặc `aws_secret_access_key` dạng hằng số ngoài block provider mock), hoặc khai báo/tồn tại `aws_iam_access_key` tĩnh. | Xóa toàn bộ khóa khỏi mã IaC, thu hồi khóa lộ; thay bằng IAM Role cấp *temporary credentials* (STS) hoặc Secrets Manager. | Ch6.1 (Slide 14, 17); CIS AWS 1.12, 1.14 |

### 2.2. Miền Storage / S3 — Bảo vệ Dữ liệu Lưu trữ (`STG-01` .. `STG-05`)

| Mã luật | Mức độ | Tiêu đề & Tài nguyên kiểm tra | Logic kiểm tra cốt lõi | Khắc phục khuyến nghị | Tham chiếu |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **STG-01** | **Critical** | **S3 Bucket không bật đầy đủ 4 cờ Public Access Block**<br>`aws_s3_bucket`, `aws_s3_bucket_public_access_block` | Với mỗi S3 bucket, **FAIL** nếu thiếu `aws_s3_bucket_public_access_block` hoặc bất kỳ cờ nào trong 4 cờ (`block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`) $\ne$ `true`. | Gắn `aws_s3_bucket_public_access_block` với cả 4 cờ đều bằng `true` cho mọi bucket. | Ch6.1 (Slide 14, 67); CIS AWS 2.1.4 |
| **STG-02** | **Critical** | **S3 Bucket có ACL công khai hoặc Policy chứa `Principal: "*"`**<br>`aws_s3_bucket_acl`, `aws_s3_bucket_policy` | **FAIL** nếu ACL là `public-read`, `public-read-write`, `authenticated-read`, hoặc Bucket Policy có statement `Allow` với `Principal: "*"` không điều kiện giới hạn. | Đặt ACL về `private`, xóa statement `Allow Principal: "*"` khỏi Bucket Policy; dùng xác thực bắt buộc hoặc Pre-signed URL ngắn hạn. | Ch6.1 (Slide 14, 67, 70); CIS AWS 2.1.4 |
| **STG-03** | **High** | **S3 Bucket chưa bật mã hóa dữ liệu lúc nghỉ (SSE)**<br>`aws_s3_bucket`, `aws_s3_bucket_server_side_encryption_configuration` | Với mỗi S3 bucket, **FAIL** nếu không có cấu hình SSE mặc định (`sse_algorithm` thuộc `{"AES256", "aws:kms"}`). | Bật `aws_s3_bucket_server_side_encryption_configuration` dùng `aws:kms` hoặc tối thiểu `AES256`. | Ch6.1 (Slide 16, 67); AWS Security Hub S3.4 |
| **STG-04** | **Low** | **S3 Bucket chưa bật Versioning**<br>`aws_s3_bucket`, `aws_s3_bucket_versioning` | Với mỗi S3 bucket, **FAIL** nếu thiếu `aws_s3_bucket_versioning` hoặc `status != "Enabled"`. | Bật `status = "Enabled"` để bảo vệ toàn vẹn và hỗ trợ khôi phục phiên bản trước khi xóa/ghi đè nhầm. | Ch6.1 (Slide 20); CIS AWS 2.1.3 / S3.14 |
| **STG-05** | **High** | **S3 Bucket Policy không bắt buộc HTTPS/TLS (`aws:SecureTransport`)**<br>`aws_s3_bucket`, `aws_s3_bucket_policy` | Với mỗi S3 bucket, **FAIL** nếu thiếu statement `Effect: "Deny"`, `Principal: "*"`, `Action: "s3:*"`, `Condition: {"Bool": {"aws:SecureTransport": "false"}}`. | Thêm statement `Deny` từ chối mọi yêu cầu không mã hóa TLS vào `aws_s3_bucket_policy`. | Ch6.1 (Slide 16); CIS AWS 2.1.1 |

### 2.3. Miền Network / Security Group — Phân đoạn Mạng Ảo (`NET-01` .. `NET-04`)

| Mã luật | Mức độ | Tiêu đề & Tài nguyên kiểm tra | Logic kiểm tra cốt lõi | Khắc phục khuyến nghị | Tham chiếu |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **NET-01** | **Critical** | **Security Group mở cổng quản trị SSH (22) hoặc RDP (3389) ra Internet**<br>`aws_security_group`, `aws_vpc_security_group_ingress_rule` | **FAIL** nếu có luật ingress chứa `0.0.0.0/0` hoặc `::/0` và phạm vi cổng bao gồm `22` hoặc `3389` (hoặc `protocol = "-1"`). | Giới hạn CIDR nguồn về dải IP quản trị/VPN nội bộ hoặc Bastion Host `/32`; ưu tiên SSM Session Manager. | Ch6.1 (Slide 14, 18); CIS AWS 5.2, 5.3 |
| **NET-02** | **Critical** | **Security Group mở cổng CSDL hoặc toàn bộ cổng (`-1`) ra Internet**<br>`aws_security_group`, `aws_vpc_security_group_ingress_rule` | **FAIL** nếu luật ingress từ `0.0.0.0/0` hoặc `::/0` cho phép `protocol = "-1"`, dải `0-65535`, hoặc bất kỳ cổng CSDL nào thuộc `{1433, 3306, 5432, 6379, 27017}`. | Đặt CSDL trong private subnet; chỉ cho phép ingress từ Security Group của tầng ứng dụng trên đúng cổng CSDL. | Ch6.1 (Slide 14–15); AWS Security Hub EC2.19 |
| **NET-03** | **Medium** | **Security Group cho phép toàn bộ lưu lượng đi ra (Unrestricted Egress)**<br>`aws_security_group`, `aws_vpc_security_group_egress_rule` | **FAIL** nếu Security Group nghiệp vụ có luật egress với `protocol = "-1"` (hoặc `0-65535`) tới `0.0.0.0/0` hoặc `::/0`. | Áp dụng từ chối mặc định cho egress; chỉ mở các đích nội bộ VPC hoặc cổng dịch vụ cần thiết (ví dụ TCP 443, DNS 53). | Ch6.1 (Slide 15); NIST SP 800-210 |
| **NET-04** | **Medium** | **VPC Default Security Group chưa được khóa (còn luật mở)**<br>`aws_default_security_group`, `aws_vpc` | **FAIL** nếu VPC không khai báo `aws_default_security_group` rỗng hoặc ở trạng thái thực tế Security Group `default` vẫn còn luật ingress/egress. | Khai báo `aws_default_security_group` không có block `ingress` và `egress`; mọi tài nguyên phải gắn Security Group riêng. | Ch6.1 (Slide 14–15); CIS AWS 5.4 |

### 2.4. Miền Logging — Nhật ký Kiểm toán & Cảnh báo (`LOG-01` .. `LOG-04`)

| Mã luật | Mức độ | Tiêu đề & Tài nguyên kiểm tra | Logic kiểm tra cốt lõi | Khắc phục khuyến nghị | Tham chiếu |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **LOG-01** | **High** | **S3 Bucket dữ liệu chưa bật Server Access Logging vào bucket nhật ký riêng**<br>`aws_s3_bucket`, `aws_s3_bucket_logging` | Với mọi S3 bucket dữ liệu (không mang tag `Role = "log-archive"`), **FAIL** nếu thiếu `aws_s3_bucket_logging` trỏ tới một `target_bucket` riêng biệt. | Tạo bucket chuyên biệt cho nhật ký (`Role = "log-archive"`) và cấu hình `aws_s3_bucket_logging` cho mọi bucket dữ liệu. | Ch6.1 (Slide 19, 67, 70); CIS AWS 3.6 / S3.9 |
| **LOG-02** | **Low** | **CloudWatch Log Group không đặt thời gian lưu giữ tối thiểu ($\ge 90$ ngày)**<br>`aws_cloudwatch_log_group` | **FAIL** nếu không có `aws_cloudwatch_log_group`, hoặc tồn tại Log Group có `retention_in_days` rỗng/`0` hoặc `< 90`. | Đặt `retention_in_days >= 90` (ví dụ `90` hoặc `365`) cho mọi CloudWatch Log Group kiểm toán. | Ch6.1 (Slide 19, 23); AWS Security Hub CloudWatch |
| **LOG-03** | **High** | **CloudWatch Log Group chưa mã hóa bằng KMS Key (có bật Key Rotation)**<br>`aws_cloudwatch_log_group`, `aws_kms_key` | **FAIL** nếu `kms_key_id` của Log Group bị trống, hoặc `aws_kms_key` tương ứng không đặt `enable_key_rotation = true`. | Tạo `aws_kms_key` với `enable_key_rotation = true` và gắn vào `kms_key_id` của Log Group. | Ch6.1 (Slide 16, 19); CIS AWS 3.7 / CloudWatch.16 |
| **LOG-04** | **High** | **Thiếu Metric Filter & CloudWatch Alarm cho sự kiện thay đổi IAM/SG/S3**<br>`aws_cloudwatch_log_metric_filter`, `aws_cloudwatch_metric_alarm`, `aws_sns_topic` | **FAIL** nếu thiếu `aws_cloudwatch_log_metric_filter` theo dõi thay đổi chính sách an ninh được nối với `aws_cloudwatch_metric_alarm` có `actions_enabled = true` và `alarm_actions` (SNS Topic) không rỗng. | Thiết lập cặp Metric Filter + CloudWatch Alarm (`actions_enabled = true`) gửi cảnh báo qua SNS Topic khi phát sinh thay đổi IAM/SG/Bucket Policy. | Ch6.1 (Slide 18–19); CIS AWS 4.1, 4.4, 4.10 |

---

## 3. Công thức Tính điểm Trạng thái An ninh (Posture Score: 0–100)

### 3.1. Trọng số theo Mức độ nghiêm trọng

Mỗi luật bảo mật $i \in \{1, \dots, 18\}$ có trọng số cơ sở $w_i$ phản ánh mức độ rủi ro và tác động nếu bị khai thác:

| Mức độ nghiêm trọng (Severity) | Trọng số cơ sở ($w_i$) | Số lượng luật | Tổng trọng số cơ sở |
| :--- | :---: | :---: | :---: |
| **Critical** | `10` | 6 | 60 |
| **High** | `5` | 6 | 30 |
| **Medium** | `3` | 4 | 12 |
| **Low** | `1` | 2 | 2 |
| **Tổng cộng** | — | **18** | **104** |

### 3.2. Xử lý trường hợp 1 luật có nhiều tài nguyên vi phạm (Diminishing Penalty + Per-Rule Cap)

Trong thực tế, một lỗi cấu hình (ví dụ `STG-01` hoặc `NET-01`) có thể xuất hiện trên $k_i$ tài nguyên khác nhau:
- Nếu **trừ tuyến tính không giới hạn** ($k_i \times w_i$), chỉ cần 10 S3 bucket lỗi `STG-01` sẽ trừ 100 điểm và làm điểm tổng rơi về `0`, che khuất hoàn toàn tình trạng của các miền IAM, Network và Logging (*score saturation*).
- Nếu **chỉ trừ cố định** $1 \times w_i$ bất kể $k_i$, công cụ sẽ không phản ánh được phạm vi phơi nhiễm (*blast radius*) khi một lỗi bị nhân bản qua IaC (như Slide 18 Chương 6.1 cảnh báo).

Do đó, Mini-CSPM áp dụng **hàm phạt tăng giảm dần có trần cho từng luật**:

$$
P_i = \begin{cases}
0 & \text{nếu } k_i = 0 \text{ (PASS)} \\[6pt]
w_i \times \min\!\big(1 + \alpha \cdot (k_i - 1),\; M_{\max}\big) & \text{nếu } k_i \ge 1 \text{ (FAIL)}
\end{cases}
$$

Trong đó:
- $w_i \in \{10, 5, 3, 1\}$: trọng số cơ sở của luật $i$.
- $k_i$: số lượng tài nguyên vi phạm luật $i$.
- $\alpha = 0.25$: hệ số phạt bổ sung cho mỗi tài nguyên vi phạm thêm (tài nguyên đầu tiên chịu `100%` trọng số $w_i$, mỗi tài nguyên lỗi tiếp theo cộng thêm `25%` của $w_i$).
- $M_{\max} = 1.5$: trần hệ số tối đa cho mỗi luật (mức phạt của một luật không bao giờ vượt quá $1.5 \times w_i$, đạt trần từ tài nguyên lỗi thứ 3 trở đi).

**Ví dụ cho luật `STG-01` (`Critical`, $w = 10$):**
- $k = 0$ (tất cả bucket đạt): $P = 0.0$
- $k = 1$ (1 bucket vi phạm): $P = 10 \times 1.00 = 10.0$
- $k = 2$ (2 bucket vi phạm): $P = 10 \times 1.25 = 12.5$
- $k \ge 3$ (3 bucket trở lên vi phạm): $P = 10 \times 1.50 = 15.0$ (chạm trần)

### 3.3. Công thức Posture Score & Cơ chế chống điểm âm (Clamping Floor)

Tổng điểm phạt thô trên toàn bộ hạ tầng:

$$
P_{\text{total}} = \sum_{i=1}^{18} P_i
$$

Vì tổng trọng số cơ sở là $104 > 100$ (và tối đa khi chạm trần nhiều tài nguyên là $104 \times 1.5 = 156$), phép trừ trực tiếp $100 - P_{\text{total}}$ có thể cho giá trị âm. Để bảo đảm điểm luôn thuộc đoạn $[0, 100]$, công cụ áp dụng **hàm chặn dưới tại `0` (lower clamping / floor at 0)**:

$$
\text{Posture Score} = \operatorname{round}\!\Big(\max\!\big(0,\; 100 - P_{\text{total}}\big),\; 2\Big)
$$

> [!NOTE]
> Vì tổng trọng số cơ bản là **104** (tối đa **156** khi áp trần $1.5\times$ cho nhiều tài nguyên vi phạm), các kịch bản vi phạm nặng có thể đều bị chặn về `Posture Score = 0.00`. Do đó ở Phase 3, báo cáo đánh giá sẽ hiển thị đồng thời chỉ số **`raw_penalty`** ($P_{\text{total}}$) và **`passed/18`** bên cạnh **`Posture Score`** để phản ánh đầy đủ mức độ chênh lệch thực tế giữa các cấu hình.

Ngoài ra, báo cáo cung cấp thêm **Điểm theo từng Miền (Domain Score, 0–100)** để hỗ trợ phân tích điểm yếu cục bộ:

$$
\text{Domain Score}_d = \operatorname{round}\!\left(\max\!\left(0,\; 100 \times \left(1 - \frac{\sum_{i \in d} P_i}{\sum_{i \in d} w_i}\right)\right),\; 2\right)
$$

### 3.4. Thang xếp hạng (Posture Grade)

| Khoảng điểm | Xếp hạng | Diễn giải trạng thái an ninh |
| :---: | :---: | :--- |
| `90.00 – 100.00` | **A** | An toàn (Hardened) — Đạt đường cơ sở bảo mật |
| `75.00 – 89.99` | **B** | Tốt — Cần rà soát một số cấu hình mức trung bình/thấp |
| `50.00 – 74.99` | **C** | Trung bình — Tồn tại rủi ro đáng kể cần ưu tiên khắc phục |
| `25.00 – 49.99` | **D** | Kém — Nhiều lỗ hổng cấu hình nghiêm trọng |
| `0.00 – 24.99` | **F** | Nguy hiểm — Hạ tầng phơi nhiễm nghiêm trọng, cần xử lý khẩn cấp |

### 3.5. Minh họa tính điểm trên 4 kịch bản điển hình

| Kịch bản minh họa | Chi tiết vi phạm | $P_{\text{total}}$ | $100 - P_{\text{total}}$ | **Posture Score** | Xếp hạng |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **1. `v2-hardened` (Chuẩn)** | 0/18 luật vi phạm | `0.00` | `100.00` | **`100.00`** | **A** |
| **2. `v1-insecure` (Toàn bộ lỗi)** | 18/18 luật vi phạm (mỗi luật 1 tài nguyên) | `104.00` | `-4.00` | **`0.00`** *(chặn dưới)* | **F** |
| **3. Nhiều tài nguyên lỗi ở 1 luật** | 2 S3 bucket vi phạm `STG-01` ($10 \times 1.25$) và 1 SG vi phạm `NET-01` ($10$) | `22.50` | `77.50` | **`77.50`** | **B** |
| **4. Drift sau khi hardened** | Từ `v2-hardened`, sửa tay mở SSH `0.0.0.0/0` (`NET-01`: `10`) và tắt Public Access Block (`STG-01`: `10`) | `20.00` | `80.00` | **`80.00`** (`-20.00`) | **B** |

---

## 4. Đánh giá Tính khả thi trên LocalStack Community (Bản Miễn phí)

Để toàn bộ kịch bản thực nghiệm (Phase 2–4) chạy **100% cục bộ, miễn phí, không gọi AWS thật và không vấp lỗi API Pro-only**, mọi luật trong bộ 18 luật đều đã được kiểm chứng tính tương thích với **LocalStack Community Edition**:

| Mã luật | Dịch vụ AWS | Static IaC (Terraform JSON/HCL) | Live Drift Check (`boto3` -> `:4566`) | Ghi chú & Giới hạn Mock của LocalStack Free |
| :--- | :--- | :---: | :---: | :--- |
| `IAM-01` | IAM | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | Lưu và đọc đầy đủ managed/inline policy JSON. |
| `IAM-02` | IAM | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `list_attached_user_policies` & `list_user_policies` hoạt động chính xác. |
| `IAM-03` | IAM | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `list_roles` trả về `AssumeRolePolicyDocument`. |
| `IAM-04` | IAM | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `get_account_password_policy` hoạt động đầy đủ (trả `NoSuchEntity` nếu chưa đặt). |
| `IAM-05` | IAM / IaC | Hỗ trợ đầy đủ | Hỗ trợ một phần *(Partial)* | **Lưu ý:** Chuỗi khóa nhúng cứng (`FAKE_DEMO_AKIA...`) chỉ quan sát được ở mức **Static IaC** (vì Cloud API không lưu mã nguồn `.tf`). Ở mức **Live Drift**, công cụ bổ sung kiểm tra `iam.list_access_keys` để phát hiện Access Key tĩnh còn hoạt động bị tạo ngoài baseline. |
| `STG-01` | S3 | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `get_public_access_block` hoạt động đầy đủ. |
| `STG-02` | S3 | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `get_bucket_acl` & `get_bucket_policy` hoạt động đầy đủ. |
| `STG-03` | S3 | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `get_bucket_encryption` hoạt động đầy đủ. |
| `STG-04` | S3 | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `get_bucket_versioning` hoạt động đầy đủ. |
| `STG-05` | S3 | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `get_bucket_policy` lưu và trả về đúng JSON có điều kiện `aws:SecureTransport`. **Giới hạn mock:** LocalStack Free chạy HTTP cục bộ (`localhost:4566`) nên không cưỡng chế ngắt kết nối TLS thực ở tầng mạng, nhưng kiểm tra cấu hình & drift vẫn hoàn toàn chính xác. |
| `NET-01` | EC2 (SG) | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `describe_security_groups` trả về đầy đủ `IpPermissions`. |
| `NET-02` | EC2 (SG) | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `describe_security_groups` trả về đầy đủ `IpPermissions`. |
| `NET-03` | EC2 (SG) | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `describe_security_groups` trả về đầy đủ `IpPermissionsEgress`. |
| `NET-04` | EC2 (VPC/SG) | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `describe_security_groups` lọc `group-name=default` hoạt động đầy đủ. |
| `LOG-01` | S3 Logging | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `get_bucket_logging` lưu và trả về đúng cấu hình `LoggingEnabled`. **Giới hạn mock:** Bản Free không tự động xuất tệp log nền theo thời gian thực khi truy cập object. |
| `LOG-02` | CloudWatch Logs | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `describe_log_groups` trả về chính xác `retentionInDays`. |
| `LOG-03` | Logs + KMS | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `describe_log_groups` (`kmsKeyId`) & `kms.get_key_rotation_status` hoạt động đầy đủ. |
| `LOG-04` | Logs + CW + SNS | Hỗ trợ đầy đủ | Hỗ trợ đầy đủ | `describe_metric_filters`, `describe_alarms`, `list_topics` hoạt động đầy đủ (với filter pattern cơ bản). |

### Giải thích quyết định kiến trúc cho Miền Logging trên LocalStack Free
- **Không đưa `aws_cloudtrail` vào tập tài nguyên triển khai live** vì dịch vụ CloudTrail thuộc gói **LocalStack Pro** (sẽ báo lỗi `501 Not Implemented` khi `terraform apply` trên LocalStack Community Free).
- **Không dùng `aws_flow_log` làm tiêu chí bắt buộc live** vì VPC Flow Logs trên bản Free chỉ ở mức mock hạn chế và không ghi lưu lượng gói tin thực tế.
- Thay vào đó, 4 luật `LOG-01..04` sử dụng **S3 Server Access Logging**, **CloudWatch Log Group Retention**, **KMS Encryption + Key Rotation**, và **CloudWatch Metric Filter + Alarm + SNS** — tất cả đều nằm trong gói **LocalStack Community Free**, cho phép triển khai hạ tầng thật bằng Terraform và kiểm chứng Drift thật bằng `boto3`.

---

## 5. Giới hạn của Kiểm tra Tĩnh (Static IaC) và Vai trò của Drift Detection

Bám sát yêu cầu lý thuyết Đề tài 27 (*"drift và giới hạn của kiểm tra tĩnh"*):
1. **Kiểm tra tĩnh (Static IaC Analysis)** phát hiện lỗi sớm trước khi triển khai (*shift-left*), kể cả những lỗi mà API đám mây không thể thấy (như `IAM-05` — chuỗi secret bị hardcode trong tệp `.tf`).
2. **Hạn chế của kiểm tra tĩnh:** Không thể phát hiện các thay đổi thủ công ngoài luồng (*out-of-band / ClickOps*) thực hiện trực tiếp trên cloud sau khi triển khai, không đánh giá được tài nguyên ngầm mặc định do cloud tự tạo (như Default Security Group nếu không khai báo trong Terraform), và không kiểm chứng được thực thi thực tế ở tầng runtime.
3. **Kết hợp Live Drift Detection (`boto3` vs Baseline Terraform):** Mini-CSPM đối chiếu trạng thái đang chạy trên LocalStack với cấu hình baseline đã chuẩn hóa, giúp phát hiện kịp thời sai lệch cấu hình (ví dụ ai đó mở lại cổng SSH `0.0.0.0/0` hoặc tắt S3 Public Access Block sau khi deploy `v2-hardened`) và tính lại Posture Score theo thời gian thực.
