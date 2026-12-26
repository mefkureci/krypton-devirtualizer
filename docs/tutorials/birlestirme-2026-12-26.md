# Yerel çalışma ile GitHub sürümünü birleştirme

## Sorun

`86e7bf5` commit'inden sonra iki ayrı kol oluştu: bilgisayarda commit'lenmemiş denetim düzeltmeleri
(AsmResolver 6.1.0 dahil), GitHub'da ise güvenli çalıştırma işi. İkisi de Runner'ı (hedefi çalıştıran yardımcı
program) başlatan kodu değiştirdiği için 9 dosyada 27 çakışma vardı.

## Ne seçildi, neden

| Konu | Seçilen | Neden |
|---|---|---|
| Analiz ve AsmResolver 6.1.0 | Yerel | GitHub'da karşılığı yok |
| Runner'ı başlatma | Yerel `RunnerInvoker`, içinde GitHub'ın `LimitedProcess`'i | Tek kapı kalır, bellek sınırı da korunur |
| Yakalanan verinin bağı | GitHub: dosya adında hash | İkinci bir `.sha256` dosyası taşımak gerekmez |
| Süre sınırı | Yerel: 300 sn, ayarlanabilir | Büyük dosyada 60 sn yetmeyebilir |
| Eski yakalamayı kullanma | Yerel: izin varken de kullanılır | Aynı girdi için hedef yeniden çalışmaz |
| Komut satırı | GitHub: `--output`, hatalı seçeneği reddetme | Yanlış yazılan seçenek sessizce geçmez |
| Örnek testi | Yerel: statik çalışır; `KRYPTON_TEST_ALLOW_EXECUTION=1` ile çalıştırır | İzinsiz de bir şey denetler |

Yarım kalan yakalama dosyası artık silinir. Bağ yalnızca dosya adıyla kurulduğu için, silinmezse sonraki koşu onu
tamamlanmış sanırdı.

## Test edilmeyen

`--allow-execution` ile .NET Reactor korumalı gerçek bir dosyada uçtan uca koşu.
