# Çözebildiğini çöz

## Sorun

`NET_Reactor_Unpack_Me.exe` için üretilen dosyada parola denetiminin üç metodu bozuktu, ama log hepsini
"Replaced" diye gösteriyordu.

| Neden | Çözüm |
|---|---|
| `newarr`, `dup`, `stelem.ref`, `ldlen` komutları `ldtoken`, `nop`, `shl`, `endfinally` sanılıyordu | Dizi kalıbı kuralı: `ArrayIdiomAnchoring` |
| Tür denetimi, türü okunamayan yerel değişkeni "nesne" sayıyor, doğru eşlemeyi çürütüyordu | `Object` artık "bilinmiyor" demek |
| `pop` yerine `finally` dışında `endfinally` seçilebiliyordu | Yeri yanlış komut da onarılıyor |
| 512 yığın hatasına kadar her gövde "çözüldü" gibi yazılıyordu | Her metoda ayrı karar: `MethodVerdict` |
| Tek bilinmeyen komut bütün çıktıyı engelliyordu | Kısmi çıktı varsayılan |
| NecroBit geri yüklemesi çözülmüş metodun üstüne yazabiliyordu | Yalnız çözülemeyen metoda yazar |

## Kural nasıl çalışır?

Korumalı her dosyada byte'ların anlamı farklıdır, bu yüzden kural byte'a değil işlenenlere (komutun yanındaki
sayıya) bakar:

```
11, String, ?, 0, "DRGe", ?, ?, 1, "FGvS", ?, ...
            dup          stelem dup
```

Uzunluk, tür ve sırayla artan numaralar yalnızca bir dizi kurulurken bir araya gelir.

Uygulanması için üç şart var:

1. Dosyanın hiçbir yerinde çelişki olmamalı. Tek çelişkide kural uygulanmaz, nedeni loga yazılır.
2. Kanıt ile tahmin ayrıdır. `f(b, 16, b.Length ? 16)` için `sub` tahmindir: başka işlemler de geçerli kod verir.
3. Ölçülmüş byte (`--allow-execution`) değiştirilmez.

## Metot durumları

`solved`, `guess`, `not solved, still protected`, `not solved, for reading only`, `not solved, no code`.
Anlamları README'deki "Output" bölümünde. Logun sonunda özet vardır:
`VM methods: 8 total, 5 solved, 1 solved with a guess, 2 not solved`.

"Solved", yığın ve türlerin tuttuğunu, başka okunuşun da çürütüldüğünü söyler. Program çalıştırılıp
karşılaştırılmadığı için davranışın aynı olduğunun kanıtı değildir.

## Sınırlar

- Kural yalnızca bu kalıpları içeren dosyalarda işe yarar.
- NecroBit gövdelerini (örneğin pencereyi kuran kodu) geri getirmez, onun için `--allow-execution` gerekir.
- Korumalı bırakılan metodun yeni dosyada çalışması denenmedi: Reactor değişikliği fark edebilir.

## Test

`SolveWhatIsPossibleTests.cs`: aynı kalıp rastgele byte değerleriyle, kalıba benzeyen ama yanlış kod, tek çelişki,
ölçülmüş byte, çözülen ve çözülemeyen metodun bir arada olduğu dosya.
