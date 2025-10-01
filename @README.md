# Postman Collection — GitHub Security Bot (Local Prototype)

Bu dosya, lokal Go backend prototipini Postman ile test etmek için örnek bir koleksiyon ve kullanım talimatlarını içerir.

## Postman Koleksiyonu (v2.1)
Aşağıdaki JSON'u Postman'e Import edin (File → Import → Raw text):

```json
{
  "info": {
    "name": "GitHub Security Bot — Local Prototype",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    "_postman_id": "e3a4c1e0-0000-4000-9000-111111111111"
  },
  "item": [
    {
      "name": "Health",
      "request": {
        "method": "GET",
        "header": [
          {"key": "Accept", "value": "application/json"}
        ],
        "url": {"raw": "http://localhost:8080/api/v1/health", "protocol": "http", "host": ["localhost"], "port": "8080", "path": ["api","v1","health"]}
      }
    },
    {
      "name": "Create Scan",
      "event": [
        {
          "listen": "test",
          "script": {
            "exec": [
              "pm.test('Status is 202', function () { pm.response.to.have.status(202); });",
              "const json = pm.response.json();",
              "pm.environment.set('scan_id', json.scan_id);"
            ],
            "type": "text/javascript"
          }
        }
      ],
      "request": {
        "method": "POST",
        "header": [
          {"key": "Content-Type", "value": "application/json"}
        ],
        "url": {"raw": "http://localhost:8080/api/v1/scans", "protocol": "http", "host": ["localhost"], "port": "8080", "path": ["api","v1","scans"]},
        "body": {
          "mode": "raw",
          "raw": "{\n  \"repository\": {\n    \"url\": \"https://github.com/org/repo\",\n    \"branch\": \"main\"\n  },\n  \"scan_options\": {\n    \"scan_types\": [\"sast\", \"sca\", \"secrets\", \"container\"]\n  }\n}"
        }
      }
    },
    {
      "name": "List Scans",
      "request": {
        "method": "GET",
        "header": [
          {"key": "Accept", "value": "application/json"}
        ],
        "url": {"raw": "http://localhost:8080/api/v1/scans", "protocol": "http", "host": ["localhost"], "port": "8080", "path": ["api","v1","scans"]}
      }
    },
    {
      "name": "Get Scan",
      "request": {
        "method": "GET",
        "header": [
          {"key": "Accept", "value": "application/json"}
        ],
        "url": {"raw": "http://localhost:8080/api/v1/scans/{{scan_id}}", "protocol": "http", "host": ["localhost"], "port": "8080", "path": ["api","v1","scans","{{scan_id}}"]}
      }
    },
    {
      "name": "Scan Status",
      "request": {
        "method": "GET",
        "header": [
          {"key": "Accept", "value": "application/json"}
        ],
        "url": {"raw": "http://localhost:8080/api/v1/scans/{{scan_id}}/status", "protocol": "http", "host": ["localhost"], "port": "8080", "path": ["api","v1","scans","{{scan_id}}","status"]}
      }
    },
    {
      "name": "Scan Results",
      "request": {
        "method": "GET",
        "header": [
          {"key": "Accept", "value": "application/json"}
        ],
        "url": {"raw": "http://localhost:8080/api/v1/scans/{{scan_id}}/results", "protocol": "http", "host": ["localhost"], "port": "8080", "path": ["api","v1","scans","{{scan_id}}","results"]}
      }
    }
  ],
  "event": [
    {
      "listen": "prerequest",
      "script": {"type": "text/javascript", "exec": []}
    },
    {
      "listen": "test",
      "script": {"type": "text/javascript", "exec": []}
    }
  ],
  "variable": [
    {"key": "scan_id", "value": ""}
  ]
}
```

## Kullanım Adımları
1) Postman → Import → Raw Text → Yukarıdaki koleksiyon JSON’unu yapıştırın.
2) Önce "Health" isteğini çalıştırın (sunucu ayakta mı doğrulayın).
3) "Create Scan" isteğini gönderin; test script’i `scan_id` değerini environment’a set eder.
4) Ardışık olarak "Scan Status" ve "Scan Results" isteklerini çalıştırın ({{scan_id}} otomatik dolar).
5) İsterseniz "List Scans" ile tüm taramaları görebilirsiniz.

## Sunucuyu Çalıştırma
```bash
# Proje kökü
go run ./cmd/server
# Farklı port
PORT=8081 go run ./cmd/server
```

Notlar
- Rate limit aktif: IP başına kapasite 20, saniyede 5 token yenilenir.
- Tüm veriler in-memory, restart sonrası sıfırlanır.
