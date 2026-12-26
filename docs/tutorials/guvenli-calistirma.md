# Hedefi çalıştırmadan analiz

## Sorun

README, `Krypton.Runner` için "sandbox" (yalıtılmış ortam) diyordu. Oysa Runner hedefi senin yetkilerinle
çalıştırıyordu: dosyalarına ve ağa erişebilirdi. Zararlı yazılım analizinde bu, bilgisayara bulaşma demektir.

| Eksik | Neden | Çözüm |
|---|---|---|
| Hedef habersiz çalışıyor | Runner birçok adımda kendiliğinden başlıyordu | Varsayılan statik kip, çalıştırmak için `--allow-execution` |
| 60 saniyelik sınır işlemiyor | Sınırdan önce çıktının bitmesi bekleniyordu | Çıktı arka planda okunuyor, süre dolunca süreç öldürülüyor |
| Çok hata yazan hedef kilitliyor | İki çıktı sırayla okunuyordu, biri dolunca süreç bekliyordu | İkisi birlikte okunuyor |
| Başka örneğin verisi kullanılıyor | Ara dosyalar yalnızca ada göre bulunuyordu | Dosya adında örneğin SHA-256 değerinin başı var |
| Başarısızlık anlaşılmıyor | Çıkış kodu hep 0'dı | 0: çıktı var, 1: hata, 2: çıktı yok |
| Dosyalar örneğin yanına yazılıyor | Klasör seçilemiyordu | `--output <klasör>` |
| Yanlış yazılan seçenek yok sayılıyor | Denetlenmiyordu | Hata veriyor |
| Test edilmeden "geçti" görünüyor | Örnek yoksa test hemen bitiyordu | "Atlandı" olarak görünüyor |

## Nasıl çalışır?

Hedefi başlatabilen tek yer `RunnerInvoker.Invoke`. İzin yoksa süreç başlatılmaz.
Süre sınırı adım başına 300 saniyedir (`KRYPTON_RUNNER_TIMEOUT_SECONDS`). Süreci `LimitedProcess` yönetir. Windows'ta süreci bir Job Object'e (süreç grubuna) koyar: 2 GB bellek sınırı
vardır, iş bitince hedefin geride bıraktığı süreçler de kapanır.

**Bu yalıtım değildir.** Süre ve bellek sınırı takılmayı önler, dosya ve ağ erişimini engellemez.

## Kullanım

Zararlı yazılım:

1. Ana bilgisayarda statik: `Krypton.dll ornek.exe --output cikti --no-pause`
2. Yetmezse ağı kapalı sanal makinede: aynı komut ve `--allow-execution`
3. Sanal makinedeki `ornek-<hash>-*.json` dosyalarını ana bilgisayardaki `cikti` klasörüne kopyala, 1. adımı tekrarla.
   NecroBit gövdeleri, gizli çağrılar, alan değerleri ve metinler bu dosyalardan okunur, hedef çalıştırılmaz.
4. Sanal makineyi eski haline döndür.

CTF: `--allow-execution` ekle. Çıkış kodu 0 değilse çıktı yoktur.

## Davranış değişikliği

Eski komutlar artık hedefi çalıştırmaz. Eski sonucu almak için `--allow-execution` veya `KRYPTON_ALLOW_EXECUTION=1` gerekir. Sürükle bırak da statiktir.
İzin varken de önceki yakalama dosyaları kullanılır; yeniden yakalamak için onları sil.
`-keyed-strings.json` gibi eski adlı ara dosyalar okunmaz.

## Test

`ExecutionControlTests.cs`: statik kurucusu dosya oluşturan bir program üretir. İzin yokken dosya oluşmamalı,
izin varken oluşmalı. Takılan, çok hata yazan ve geride süreç bırakan programlar da denenir.

Test edilmeyen: .NET Reactor ile korunmuş gerçek dosyalar.
