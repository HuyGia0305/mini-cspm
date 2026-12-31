# mini-cspm

Mini-CSPM: công cụ đánh giá trạng thái an ninh đám mây từ cấu hình Terraform (LocalStack).
Đề tài 27, môn An ninh mạng (123038).

> Chỉ dùng LocalStack 4.14.0 (cổng 4566). Không kết nối AWS thật.

## Cài đặt (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Thành viên

| Thành viên | Phụ trách | Nhánh |
|---|---|---|
| Gia Huy | Core Engine | `feat/core-engine` |
| Quốc Huy | Lab, Live Scan, Drift | `feat/infra-and-live` |
| Trí | Reporter, Checkov, báo cáo | `feat/reporter-and-docs` |

## Cách chạy

Bổ sung khi CLI hoàn thành.
