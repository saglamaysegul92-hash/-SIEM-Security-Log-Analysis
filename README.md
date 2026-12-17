# SIEM – Security Log Monitoring and Analysis with Elasticsearch & Kibana

## 1. Proje Hakkında

Bu proje, güvenlik loglarının merkezi bir sistemde toplanması, indekslenmesi, sorgulanması ve analiz edilmesi amacıyla geliştirilmiştir.

Elasticsearch kullanılarak güvenlik kayıtları depolanmış, Kibana üzerinden KQL ve ES|QL sorguları ile şüpheli aktiviteler incelenmiş ve elde edilen sonuçlar görsel bir güvenlik panelinde sunulmuştur.

Projenin temel amacı, olası güvenlik tehditlerini log kayıtları üzerinden tespit etmeyi ve SIEM sistemlerinin çalışma mantığını uygulamalı olarak öğrenmektir.

## 2. Kullanılan Teknolojiler

- Windows 11
- Elasticsearch 9.6.0
- Kibana 9.6.0
- Python
- PowerShell
- KQL (Kibana Query Language)
- ES|QL (Elasticsearch Query Language)
- GitHub

## 3. Veri Seti

Projede kullanılan tüm log kayıtları eğitim ve test amacıyla Python aracılığıyla üretilmiş sentetik verilerdir. Gerçek saldırı kayıtları değildir.

- Toplam kayıt sayısı: 1.474
- Veri üretim aralığı: 10–16 Aralık 2026
- Veri üretim dosyası: `uret_loglar.py`
- Elasticsearch indeksi: `siem-logs`

### Oluşturulan Senaryolar

- Brute Force: Tek bir IP adresinden çok sayıda başarısız giriş denemesi.
- Password Spraying: Bir IP adresinden farklı kullanıcı hesaplarına yönelik giriş denemeleri.
- Port Scanning: Farklı portlara yönelik bağlantı girişimleri.
- Firewall Block: Güvenlik duvarı tarafından engellenen bağlantılar.
- Normal Traffic: Olağan ağ ve kullanıcı aktiviteleri.

## 4. Proje Kurulumu

1. Elasticsearch servisi başlatılır.
2. Kibana servisi ayrı bir terminal penceresinde çalıştırılır.
3. PowerShell üzerinden log yükleme betiği çalıştırılır:

```powershell
powershell -ExecutionPolicy Bypass -File .\yukle.ps1
```

4. Log kayıtları Elasticsearch üzerindeki `siem-logs` indeksine aktarılır.
5. Kibana üzerinden Discover ekranında kayıtlar incelenir.
6. Dashboard, Kibana > Stack Management > Saved Objects > Import bölümünden içe aktarılır.

## 5. Kullanılan KQL Sorguları

| Analiz | KQL Sorgusu |
|---|---|
| Başarısız girişler | `event.action : "login_failed"` |
| Başarılı girişler | `event.action : "login_success"` |
| Engellenen bağlantılar | `event.action : "firewall_block"` |
| Yönetici hesabına yönelik denemeler | `event.action : "login_failed" and user.name : ("admin" or "root")` |
| Riskli portlara erişim | `event.action : "firewall_block" and destination.port : (23 or 445 or 3389)` |

## 6. ES|QL ile Şüpheli Aktivite Analizi

### Brute Force ve Password Spraying Tespiti

```sql
FROM siem-logs
| WHERE event.action == "login_failed"
| STATS deneme = COUNT(*), kullanici = COUNT_DISTINCT(user.name) BY source.ip
| WHERE deneme >= 10
| SORT deneme DESC
```

Bu sorgu, başarısız giriş denemelerini kaynak IP adresine göre gruplandırır. Çok sayıda başarısız deneme yapan IP adreslerini tespit etmeye yardımcı olur.

### Password Spraying Analizi

```sql
FROM siem-logs
| WHERE event.action == "login_failed" AND source.ip == "198.51.100.23"
| STATS deneme_sayisi = COUNT(*), farkli_kullanici = COUNT_DISTINCT(user.name)
```

Bu sorgu, tek bir IP adresinden kaç başarısız giriş denemesi yapıldığını ve kaç farklı kullanıcı hesabının hedef alındığını gösterir.

### Port Scanning Analizi

```sql
FROM siem-logs
| WHERE event.action == "firewall_block" AND source.ip == "203.0.113.150"
| STATS engellenen_baglanti = COUNT(*), farkli_port = COUNT_DISTINCT(destination.port)
```

Bu sorgu, belirli bir IP adresinden gelen engellenmiş bağlantıları ve hedef alınan farklı port sayılarını analiz eder.

## 7. Analiz Sonuçları

| Ölçüm | Sonuç |
|---|---:|
| Toplam log kaydı | 1.474 |
| Başarılı giriş | 211 |
| Başarısız giriş | 108 |
| İzin verilen bağlantı | 1.050 |
| Engellenen bağlantı | 105 |

### Tespit Edilen Senaryolar

**Brute Force**
- Kaynak IP: `203.0.113.66`
- 60 başarısız giriş denemesi
- Hedef kullanıcı: `admin`
- Ardından 1 başarılı giriş

**Password Spraying**
- Kaynak IP: `198.51.100.23`
- 20 başarısız giriş denemesi
- 10 farklı kullanıcı hesabı

**Port Scanning**
- Kaynak IP: `203.0.113.150`
- 60 engellenen bağlantı
- 20 farklı hedef port

## 8. Dashboard

Kibana üzerinde oluşturulan güvenlik panelinde aşağıdaki bilgiler görselleştirilmiştir:

- Toplam log sayısı
- Başarılı ve başarısız girişler
- En çok olay üreten IP adresleri
- Engellenen bağlantılar
- Zamana göre olay dağılımı

Dashboard ve analiz ekranlarının görüntüleri `images` klasöründe bulunmaktadır.

## 9. Proje Dosyaları

| Dosya | Açıklama |
|---|---|
| `dashboard.ndjson` | Kibana dashboard dışa aktarım dosyası |
| `mapping.json` | Elasticsearch indeks alanı yapılandırması |
| `siem-logs.ndjson` | Sentetik güvenlik logları |
| `uret_loglar.py` | Sentetik log üretim betiği |
| `yukle.ps1` | Logları Elasticsearch'e aktarma betiği |
| `README.md` | Proje dokümantasyonu |

## 10. Kazanımlar

Bu proje kapsamında:

- SIEM sistemlerinin temel çalışma mantığı öğrenildi.
- Elasticsearch üzerinde indeks oluşturma ve log depolama işlemleri gerçekleştirildi.
- Bulk API kullanılarak log aktarımı yapıldı.
- Kibana Discover üzerinden log incelemesi gerçekleştirildi.
- KQL ve ES|QL sorguları kullanıldı.
- Brute Force, Password Spraying ve Port Scanning senaryoları analiz edildi.
- Güvenlik verileri dashboard üzerinden görselleştirildi.

---

**Not:** Bu çalışma eğitim amaçlı hazırlanmış bir laboratuvar projesidir. Kullanılan log verileri sentetiktir ve gerçek saldırı kayıtlarını temsil etmez.
