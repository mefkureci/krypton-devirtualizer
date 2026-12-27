# Çalışan çıktı: neden açılmıyordu, ne değişti

## Kullanım
Korumalı dosyayı `Krypton-Calistir.cmd` üzerine sürükleyin, `EVET` yazın. Betik gerekirse derler, hedefi
çalıştırarak gövdeleri yakalar, çıktıyı yeni bir klasöre yazar, çıktıyı açar ve sonucu söyler.

Statik mod (varsayılan) hedefin kodunu çalıştırmaz. NecroBit (Reactor'ın metot gövdelerini dosyada boş
bırakıp açılışta belleğe koyan koruması) varsa gövdeler dosyada yoktur; statik çıktı okunur ama açılmaz.

## Zincir
Hataların her biri bir sonrakini gizliyordu.

| Belirti | Kök neden | Çözüm |
|---|---|---|
| Runner'da `FileLoadException 0x80131515`, hiçbir gövde yakalanmıyor | Tarayıcıyla inen dosyada Windows'un "internetten geldi" işareti var (`Zone.Identifier`); .NET Framework böyle dosyayı `LoadFrom` ile yüklemez | `Krypton.Runner/App.config`: `loadFromRemoteSources`. Test hedefi de artık bu işareti taşıyor |
| `Wrote 0 method body row(s)` | Gövde tablosu `object` türünde bir alanda; Runner yalnız türü sözlük olan alanlara bakıyordu | Alanın türüne değil içindeki değere bakılır. Metotların çoğu boş olup hiç gövde bulunamazsa artık hata verilir |
| Pencere kapanınca yok edilmiyor | "Kullanılmayan kodu temizle" adımı `Form1.Dispose`'u boşaltıyordu: onu bu dosyadaki kod değil Windows Forms çağırır | Nesnesi oluşturulan türün bütün sanal metotları kullanılıyor sayılır |
| `MethodBody is already assigned`, hiçbir gövde geri konmuyor | AsmResolver 6'da bir gövdenin tek sahibi olabilir | `SetBody` önce eski sahibinden ayırır |
| Gövdelerin yarısı bulunamıyor | Tablonun anahtarı kodun adresi: başlık 1 **veya 12** bayt | Runner ikisini de dener |
| Yerel değişkenler ve `try/catch` eksik | Bunlar başlıkta, koruma başlığı bellekte düzeltiyor | Runner bellekteki başlığı da kaydeder |
| `InvalidProgramException` | Yığın sınırı (`.maxstack`) boş gövdenin başlığından alınıyordu | Yakalanan ve hesaplanan değerin büyüğü yazılır |
| Metodun tam sonunda biten `catch`/`finally` düşüyordu | Bitiş noktası bir komuta denk gelmiyor | Gövdenin son etiketi kullanılır |
| Açılışta `TypeInitializationException` | Kod, atlama kararları için korumanın VM'inin doldurduğu sayıları okuyor; o VM çıktıda yok | `ProtectionDetachment.InlineConstants` sayıları sabit olarak yazar |
| `TypeLoadException` (iç içe tür) | Runner `Dis+Ic` yazar, kod yalnız `Dis/Ic` tanıyordu | Tek kurucu: `BuildTypeReference` |
| `TypeLoadException` (uygulaması yok) | Yeniden adlandırma, ezen metotla temel metoda farklı ad veriyordu | Aynı adlı sanal metotlar aynı yeni adı alır |

Sayı yalnızca korumanın kendi türü dışında hiçbir kod o alana yazmıyorsa sabitlenir. Hedefte tür başlatıcısı
hata verdiyse Runner o alanların değerini kaydetmez, yoksa sıfırlar gerçek değer sanılırdı.

## Kendini kapatan kod
En az iki hata ayıklayıcı denetimi (`IsDebuggerPresent` gibi) içeren türlerde, `Environment.Exit`/`FailFast`/`Kill`
çağıran parametresiz metotlar boşaltılır ve logda adıyla yazılır. Bu, hedefin davranışını değiştirir.
`KRYPTON_DISABLE_SELF_DESTRUCT_REMOVAL=1` özgün davranışı korur.

## Sınama
`RunnableOutputTests` aynı yöntemle korunan küçük bir program üretir: gövdeleri boş, kod tabloda. Program 100
döndürür; bir gövde, sayı, ezme ya da başvuru yanlışsa döndüremez. Windows CI'da yakalamadan çıktıya kadar
bütün yol gerçek Runner ile çalışır.
