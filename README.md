# kvkk-ai-guard

[![CI](https://github.com/ceminson/kvkk-ai-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/ceminson/kvkk-ai-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-B0180E.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-211B16.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(stdlib)-54473D.svg)](kvkk_ai_guard/detector.py)

**Google Antigravity ve Claude Code icin sifir bagimlilikli KVKK / Turkce PII `PreToolUse` guvenlik duvari.**

[Canlı Tarayıcı Laboratuvarı (0 Bulut ↗)](https://ceminson.github.io/kvkk-ai-guard/) · [English README](README.en.md) · [Guvenlik Politikasi](SECURITY.md)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/demo-terminal-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/demo-terminal.svg" />
    <img src="assets/demo-terminal.svg" alt="kvkk-ai-guard live PreToolUse firewall demo" width="880" />
  </picture>
</p>

Yapay zeka ajanlarina "kisisel veri paylasma" diye prompt yazmak yetmez — uzun oturumlarda ajan bir web aramasina veya dis MCP sunucusuna yanlislikla T.C. kimlik numarasi, IBAN, cep telefonu ya da musteri/hasta/ogrenci adini yazabilir.

`kvkk-ai-guard`, **sorgu bilgisayarinizdan cikmadan hemen once** (`PreToolUse` hook katmaninda) devreye girer ve kisisel veriyi **kod duzeyinde durdurur**.

---

## Neyi Yakalar? (Sifir Yanlis Alarm Tasarimi)

| Veri Turu | Dogrulama Yontemi | Neden Yanlis Alarm Vermez? |
|---|---|---|
| **T.C. Kimlik No (TCKN)** | Resmi **Mod-11** algoritmasi | Rastgele 11 haneli siparis/fatura numaralarini engellemez |
| **TR IBAN** | ISO 13616 **Mod-97** kontrol toplami | Sahte/ornek `TR00...` metinlerinde yanlis alarm vermez |
| **Odeme Karti** | **Luhn** algoritmasi (16–19 hane) | Normal sayi dizilerini kart sanmaz |
| **TR Cep Telefonu** | `+90 5XX`, `05XX`, `5XX` (bosluklu/tireli) | Uluslararasi ve yerel tum TR cep formatlarini yakalar |
| **E-posta** | Standart e-posta deseni | Metin ve ic ice JSON alanlarinin tamamini tarar |
| **Ozel Yasakli Liste** | `~/.kvkk-ai-guard/blocklist.txt` | Turkce `İ/ı/Ş/ş/Ğ/ğ` duyarli kelime siniri eslesmesi (hasta, danisan, ogrenci, muvekkil veya proje adlari) |

## Guvenlik Ilkeleri
- **Sifir Harici Paket (`stdlib` only):** `pip` agi veya 3. parti paket gerekmez; tek tek okunup denetlenebilir saf Python 3.9+.
- **Fail-Closed (Guvenli Taraf):** Hook'a bozuk/okunamayan JSON gelirse sessizce izin vermez, **engeller**.
- **Sifir PII Loglama:** `~/.kvkk-ai-guard/blocked.log` yalnizca zaman, ajan, arac adi ve kategori (`TCKN`, `IBAN` vb.) yazar; **engellenen gercek kisisel veriyi diske asla yazmaz.**
- **Otomatik Yedekli Kurulum:** Mevcut `~/.gemini/config/hooks.json` ve `~/.claude/settings.json` ayarlarinizi silmez, once tarihli yedek alir ve diger hook'larinizi korur.

---

## 30 Saniyede Kurulum (macOS, Windows, Linux)

```bash
git clone https://github.com/ceminson/kvkk-ai-guard.git
cd kvkk-ai-guard

# 1. Once canli demoyu gor
python3 install.py demo

# 2. Hem Google Antigravity hem Claude Code'a otomatik kur (mevcut ayarlari yedekler)
python3 install.py install
```

*(Windows'ta `python3` yerine `python` yazabilirsiniz. Paket olarak kurmak isterseniz: `pip install -e .` ardindan `kvkk-guard install`.)*

### Sadece Tek Ajana Kurulum / Kaldirma / Durum
```bash
python3 install.py install --antigravity   # Yalniz Antigravity
python3 install.py install --claude        # Yalniz Claude Code
python3 install.py status                  # Aktif kurulum ve yasakli liste durumu
python3 install.py uninstall               # Yalniz kvkk-ai-guard hook'unu temizce kaldirir
```

### Terminalden Metin Tarama ve Maskeleme
Herhangi bir yapay zekaya metin yapistirmadan once yerel maskeleme:
```bash
python3 install.py scan "Hasta TCKN 10000000146 raporu"
cat notlar.txt | python3 install.py mask > anonim_notlar.txt
```

### Ozel Yasakli Isim Listesi
`~/.kvkk-ai-guard/blocklist.txt` dosyasina her satira bir hassas ad/proje kodu ekleyin:
```text
# Ornek
Ahmet Yilmaz
Gizli Proje Alfa
```

---

## Mimari Akis

```mermaid
flowchart LR
    A["Antigravity / Claude Code"] -->|"search_web / WebFetch / MCP"| B["kvkk-ai-guard PreToolUse Hook"]
    B -->|"TCKN / IBAN / Tel / Kart / Blocklist"| C{"PII Var mi?"}
    C -->|"Evet veya Bozuk JSON"| D["DENY + Sifir-PII Log"]
    C -->|"Temiz"| E["ALLOW -> Dis Arac Calisir"]
```

## Testler
```bash
python3 -m unittest discover -s tests -v
```

## Lisans
[MIT](LICENSE)
