# Programming Language Security Analyzer

Python kaynak kodunu **statik analiz** ile tarayıp güvensiz kodlama kalıplarını bulan bir araç.
Kod çalıştırılmaz; `ast` modülüyle Soyut Sözdizimi Ağacı (AST) çıkarılır ve ağaç kurallara göre gezilir.

**Grup üyeleri:** (isim, öğrenci no) — *buraya yazın*

## Kurulum ve kullanım

Sadece Python 3.9+ gerekir, harici paket yok.

```bash
python -m secanalyzer samples/vulnerable_app.py              # metin raporu
python -m secanalyzer samples/ --format html -o report.html  # HTML rapor
python -m secanalyzer samples/ --format json --min-severity MEDIUM
python -m unittest discover -s tests -v                      # testler
```

Çıkış kodu: HIGH bulgu varsa `1`, yoksa `0`.

## Mimari

```mermaid
flowchart TD
    A[Python dosyası / klasör] --> B[cli.py: dosyaları topla]
    B --> C[ast.parse: AST üret]
    C -->|SyntaxError| X[SYNTAX bulgusu]
    C --> D[SecurityVisitor: ağacı gez]
    D --> E1[Import: takma adları çöz]
    D --> E2[Assign: sabit şifre, dinamik string takibi]
    D --> E3[Call: eval, shell, SQL, pickle, hash ...]
    D --> E4[ExceptHandler: bare except]
    D --> E5[FunctionDef: type hint kontrolü]
    E1 & E2 & E3 & E4 & E5 --> F[Finding listesi]
    X --> F
    F --> G[report.py: text / JSON / HTML]
```

Dosyalar: `secanalyzer/analyzer.py` (motor ve kurallar), `report.py` (çıktılar), `cli.py` (komut satırı).

## Kurallar

| ID | Önem | Ne arar | Ders kavramı |
|---|---|---|---|
| SEC001 | HIGH | `eval` / `exec` | secure programming |
| SEC002 | HIGH | `os.system`, `subprocess(shell=True)` | secure programming |
| SEC003 | HIGH | Koda gömülü şifre / API anahtarı | secure programming |
| SEC004 | HIGH | Dinamik SQL (f-string, `+`, `%`, `.format`, değişken üzerinden) | static analysis, veri akışı (basit) |
| SEC005 | MEDIUM | Boş `except:` ve sessizce yutulan hata | exceptions |
| SEC006 | HIGH | `pickle.loads`, `yaml.load` (SafeLoader'sız) | type safety / güvensiz deserialization |
| SEC007 | MEDIUM | MD5 / SHA-1 | secure programming |
| SEC008 | LOW | `random` ile token üretimi | secure programming |
| SEC009 | HIGH | `verify=False` | secure programming |
| SEC010 | MEDIUM | `debug=True` | secure programming |
| SEC011 | MEDIUM | `tempfile.mktemp` | secure programming |
| SEC012 | LOW | Type hint eksikliği | type safety |

## Bilinen sınırlılıklar (raporun "Limitations" bölümü için)

- Sadece Python; veri akışı analizi çok basit (yalnızca aynı dosyada, kapsam ayırt etmeden değişken takibi).
- Yanlış alarm (false positive) olabilir: örn. SEC012 her fonksiyon için uyarır, `random` her kullanımda güvenlik açığı değildir.
- Kaçırılan açıklar (false negative) olabilir: başka dosyadan gelen veri, `getattr` ile dolaylı çağrı, `exec` yerine kod üreten yapılar.
- Dinamik (çalışma zamanı) analiz yapmaz.

## Yapılacaklar (proje gereksinimleri)

- [ ] **Research:** en az 3 kaynak (öneri: Bandit dokümantasyonu, OWASP Top 10, bir static analysis survey makalesi, CWE listesi)
- [ ] **Problem tanımı:** neden gerekli? (güvenlik açıklarının çoğu kod seviyesinde, erken yakalamak ucuz)
- [ ] **Tasarım:** yukarıdaki akış şemasını slayta/rapora taşıyın
- [ ] **Uygulama:** bu repo
- [ ] **Test ve demo:** `tests/`, `samples/`, ekran görüntüleri; **gerçek bir açık kaynak projede çalıştırın** (ör. küçük bir GitHub Flask projesi) ve bulguları tartışın
- [ ] **Değerlendirme:** Bandit ile karşılaştırma (`pip install bandit; bandit -r samples/`), sınırlılıklar, gelecek iyileştirmeler
- [ ] **Teslim:** rapor + slayt + kaynak kod, tüm grup üyelerinin isim ve bilgileri dahil

## Geliştirme fikirleri (zaman kalırsa)

- Streamlit ile kod yapıştırıp sonucu gösteren web arayüzü
- Satır içi `# nosec` desteği
- Yeni kurallar: `assert` ile doğrulama, `input()` verisinin `open()` yoluna gitmesi (path traversal), `xml` XXE
- Kural başına CWE numarası ekleme
