# SIEM – Security Log Monitoring and Analysis with Elasticsearch & Kibana

## 1. Proje Hakkında

Bu proje, güvenlik loglarının merkezi bir sistemde toplanması, indekslenmesi, sorgulanması ve analiz edilmesi amacıyla geliştirilmiştir.

Elasticsearch kullanılarak güvenlik kayıtları depolanmış, Kibana üzerinden KQL ve ES|QL sorguları ile şüpheli aktiviteler incelenmiş ve sonuçlar görsel bir güvenlik panelinde sunulmuştur.

## 2. Kullanılan Teknolojiler

- Windows 11
- Elasticsearch 9.6.0
- Kibana 9.6.0
- Python
- PowerShell
- KQL (Kibana Query Language)
- ES|QL (Elasticsearch Query Language)

## 3. Veri Seti

**Önemli:** Bu projede kullanılan tüm log kayıtları eğitim ve test amacıyla oluşturulmuş sentetik verilerdir. Gerçek saldırı kayıtları değildir.

Veri seti Python ile oluşturulmuştur.

- Tarih aralığı: 10–16 Aralık 2026
- Toplam kayıt: 1.474
- Zaman dilimi: UTC+3

### Oluşturulan senaryolar

- Brute Force: Bir kullanıcı hesabına yönelik tekrarlanan başarısız giriş denemeleri.
- Password Spraying: Birden fazla kullanıcı hesabına yönelik parola denemeleri.
- Port Scanning: Farklı ağ portlarına yönelik bağlantı girişimleri.
- Firewall Blocking: Güvenlik duvarı tarafından engellenen bağlantılar.
- Normal Traffic: Olağan ağ ve kullanıcı aktiviteleri.

`labels.scenario` alanı, sentetik veri üretiminde senaryoları belirtmek için kullanılmıştır. Tespit sorguları bu alana dayanmaz.

## 4. Kurulum ve Çalıştırma

1. Elasticsearch başlatılır.
2. Ayrı bir terminal penceresinde Kibana başlatılır.
3. Proje klasöründe PowerShell açılır.
4. Log yükleme betiği çalıştırılır:

```powershell
powershell -ExecutionPolicy Bypass -File .\yukle.ps1
```

5. Elasticsearch'e ait `elastic` kullanıcı parolası girilir.
6. Kibana üzerinden Stack Management > Saved Objects > Import bölümüne gidilir.
7. `dashboard.ndjson` dosyası içe aktarılır.

## 5. Güvenlik Analizleri

### Brute Force Detection

Bir IP adresinden gerçekleştirilen başarısız giriş denemeleri incelenmiştir.

Örnek bulgu:
- Kaynak IP: `203.0.113.66`
- Kullanıcı: `admin`
- Başarısız giriş: 60
- Ardından başarılı giriş: 1

### Password Spraying Detection

Tek bir IP adresinden birden fazla kullanıcı hesabına yönelik başarısız girişler analiz edilmiştir.

Örnek bulgu:
- Kaynak IP: `198.51.100.23`
- Başarısız giriş: 20
- Farklı kullanıcı sayısı: 10

### Port Scanning Detection

Engellenen bağlantılar ve hedeflenen farklı portlar incelenmiştir.

Örnek bulgu:
- Kaynak IP: `203.0.113.150`
- Engellenen bağlantı: 60
- Farklı hedef port sayısı: 20

## 6. Kullanılan Sorgular

### KQL Sorguları

Başarısız girişler:

```text
event.action : "login_failed"
```

Başarılı girişler:

```text
event.action : "login_success"
```

Engellenen bağlantılar:

```text
event.action : "firewall_block"
```

Yönetici hesaplarına yönelik başarısız girişler:

```text
event.action : "login_failed" and user.name : ("admin" or "root")
```

### ES|QL Sorgusu

Kaynak IP adreslerine göre başarısız girişlerin sayısını ve hedeflenen farklı kullanıcıları analiz etmek için:

```sql
FROM siem-logs
| WHERE event.action == "login_failed"
| STATS deneme = COUNT(*), kullanici = COUNT_DISTINCT(user.name) BY source.ip
| WHERE deneme >= 10
| SORT deneme DESC
```

## 7. Analiz Sonuçları

| Ölçüm | Sonuç |
|---|---:|
| Toplam log kaydı | 1.474 |
| Başarılı giriş | 211 |
| Başarısız giriş | 108 |
| İzin verilen bağlantı | 1.050 |
| Engellenen bağlantı | 105 |

## 8. Kibana Güvenlik Paneli

Kibana üzerinde oluşturulan SIEM güvenlik panelinde aşağıdaki bilgiler görselleştirilmiştir:

- Toplam log sayısı
- Başarılı ve başarısız girişler
- En çok olay üreten IP adresleri
- Engellenen bağlantılar
- Zamana göre güvenlik olayları

## 9. Kazanımlar

Bu proje kapsamında:

- Elasticsearch kurulumu ve yapılandırması
- Güvenlik loglarının indekslenmesi
- Bulk API ile toplu veri aktarımı
- Kibana üzerinden log analizi
- KQL ve ES|QL sorguları yazma
- Brute Force, Password Spraying ve Port Scanning senaryolarını inceleme
- Güvenlik olaylarını görselleştirme

konularında uygulamalı deneyim kazanılmıştır.

---

**Proje:** SIEM – Security Log Monitoring and Analysis  
**Amaç:** Eğitim ve uygulama amaçlı güvenlik loglarının analizi  
**Veri:** Sentetik güvenlik kayıtları