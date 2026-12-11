# ETC Signing Service (.NET 10)

Signing API dùng Azure Key Vault để ký và xác minh chữ ký. Thuật toán xử lý và hợp đồng hai API raw sign/verify được giữ ở tầng application; private key không rời Key Vault. API XML hiện có cũng dùng key và certificate cùng tên trong Key Vault.

## Chạy service

Thiết lập `.env` theo `.env.example`, sau đó chạy:

```bash
docker compose up -d --build
```

Service lắng nghe tại `http://localhost:8080`. Cần cung cấp Azure Key Vault và Azure credential cho container. `DefaultAzureCredential` hỗ trợ managed identity khi chạy trên Azure; môi trường phát triển có thể dùng `az login` hoặc các biến service principal (`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`). Identity cần quyền ký/xác minh key, đọc key/certificate tương ứng và liệt kê key cho readiness check.

## Ký và xác minh

`POST /api/v1/sign` nhận `slot`, `CKA_LABEL`, `algorithm`, `inputMode` và `data`. `slot` vẫn được giữ để tương thích hợp đồng API cũ; gửi `azure-key-vault`. `CKA_LABEL` tiếp tục là tên key theo hợp đồng API cũ. Azure Key Vault không cho ký tự `_` trong tên object, nên label kiểu `SIGNING_KEY_01` ánh xạ thành key tên `SIGNING-KEY-01`.

```json
{
  "slot": "azure-key-vault",
  "CKA_LABEL": "SIGNING_KEY_01",
  "algorithm": "RSA_SHA256_PKCS1",
  "inputMode": "DATA",
  "data": "Hello World",
  "digestAlgorithm": null
}
```

Với `DATA`, service băm UTF-8 data theo thuật toán đã chọn rồi gửi digest tới Key Vault. Với `DIGEST`, service giữ tương thích với xử lý hiện tại: giá trị `data` UTF-8 được băm bởi application trước khi provider nhận digest. `POST /api/v1/verify` nhận cùng dữ liệu và `signature` Base64; kết quả response là `true` hoặc `false`.

Các thuật toán RSA PKCS#1 v1.5, RSA-PSS và ECDSA SHA-256/384/512 được hỗ trợ. SHA-1 còn trong danh sách tên tương thích của API cũ nhưng Azure Key Vault không hỗ trợ ký SHA-1, vì vậy request dùng SHA-1 sẽ trả lỗi không hỗ trợ.

## XML

Các endpoint XML hiện có tại `/api/v1/sign/xml` và `/api/v1/sign/xml/verify` tiếp tục hoạt động. XML sign cần certificate trong Azure Key Vault Certificates có cùng tên với key sau khi áp dụng prefix và ánh xạ underscore; verify lấy public key từ Key Vault và kiểm tra certificate chain theo cấu hình hiện có.

## Cấu hình

- `AzureKeyVault:VaultUri`: HTTPS URI của vault.
- `AzureKeyVault:KeyNamePrefix`: prefix tùy chọn cho tên key.
- `AzureKeyVault:CertificateNamePrefix`: prefix tùy chọn cho tên certificate.
- `Vault:*`: cấu hình HashiCorp Vault đang dùng để nạp secret DEK1; đây là hệ thống riêng với Azure Key Vault ký số.
- `DEK1:*`: thời hạn, clock skew và giới hạn body cho xác thực request.
- `CertificateValidation:*`: trusted root và intermediate certificate dùng để validate certificate XML.

Endpoint `POST /api/v1/keys` đã được gỡ. Key và certificate cần được tạo/import, gán quyền và quản lý trực tiếp trong Azure Key Vault.

## DEK1 xác thực API

Các API được bảo vệ bằng DEK1 HMAC-SHA256. `/health/live`, `/health/ready` và `/api/v1/hsm/health` là endpoint public cho health check. Secret DEK1 được nạp lúc startup từ HashiCorp Vault KV v2 tại mount `secret`, path `dek1/config`, với field `SecretKey` và `Algorithm` bằng `HMAC-SHA256`.

Mỗi request API cần header `X-DEK1-Signature` và `X-DEK1-Expire`. Canonical message gồm method, path/query, expire và SHA-256 của raw body trên bốn dòng phân cách bằng LF. Secret Vault là HMAC key; request body mới là dữ liệu xác thực. Xem mã `ETC.Security.DEK1` để biết định dạng signature đầy đủ.

