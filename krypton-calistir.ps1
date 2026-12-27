# Korumalı bir .NET dosyasından ÇALIŞAN bir çıktı üretir ve çıktının açıldığını dener.
# Kullanım: dosyayı Krypton-Calistir.cmd üzerine sürükleyin.
param(
    [string]$Target,
    [string]$OutputDirectory,
    [int]$WaitSeconds = 10,
    [switch]$Yes
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$bin = Join-Path $root 'Krypton\bin\Release\net8.0'
$krypton = Join-Path $bin 'Krypton.dll'
$runner = Join-Path $bin 'Krypton.Runner.exe'

function Stop-WithError([string]$message) {
    Write-Host "HATA: $message" -ForegroundColor Red
    exit 1
}

if (!$Target) { Stop-WithError 'Dosya verilmedi. Korumalı dosyayı Krypton-Calistir.cmd üzerine sürükleyin.' }
if (!(Test-Path -LiteralPath $Target -PathType Leaf)) { Stop-WithError "Dosya bulunamadı: $Target" }
$file = Get-Item -LiteralPath $Target

# Eski bir derleme, düzeltilmiş hataları yeniden üretir
$build = !(Test-Path -LiteralPath $krypton) -or !(Test-Path -LiteralPath $runner)
if (!$build) {
    $oldest = (Get-Item -LiteralPath $krypton, $runner, (Join-Path $bin 'Krypton.Core.dll'), (Join-Path $bin 'Krypton.Pipeline.dll') |
        Sort-Object LastWriteTimeUtc | Select-Object -First 1).LastWriteTimeUtc
    $build = [bool](Get-ChildItem -LiteralPath $root -Directory -Filter 'Krypton*' |
        Where-Object { $_.Name -ne 'Krypton.Tests' } |
        ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Include *.cs, *.csproj } |
        Where-Object { $_.FullName -notmatch '\\(bin|obj)\\' -and $_.LastWriteTimeUtc -gt $oldest } |
        Select-Object -First 1)
}
if ($build) {
    if (!(Get-Command dotnet -ErrorAction SilentlyContinue)) {
        Stop-WithError '.NET SDK 8 veya üstü gerekli: https://dotnet.microsoft.com/download'
    }
    Write-Host 'Krypton derleniyor...' -ForegroundColor Cyan
    & (Join-Path $root 'build-all.ps1') -Configuration Release
    foreach ($path in $krypton, $runner) {
        if (!(Test-Path -LiteralPath $path)) { Stop-WithError "Derleme bu dosyayı üretmedi: $path" }
    }
    # Derleyici değişmeyen dosyaların tarihini güncellemez, yukarıdaki denetim her seferinde derletirdi
    $now = [DateTime]::UtcNow
    foreach ($name in 'Krypton.dll', 'Krypton.Runner.exe', 'Krypton.Core.dll', 'Krypton.Pipeline.dll') {
        (Get-Item -LiteralPath (Join-Path $bin $name)).LastWriteTimeUtc = $now
    }
}

Write-Host ''
Write-Host "Hedef: $($file.FullName)"
Write-Host 'Çalışan çıktı için hedefin kodu BU BİLGİSAYARDA, SİZİN YETKİLERİNİZLE çalıştırılacak:' -ForegroundColor Yellow
Write-Host 'dosyalarınıza ve ağa erişebilir. Güvenmediğiniz bir dosyayı yalnızca yalıtılmış bir VM içinde açın.' -ForegroundColor Yellow
Write-Host 'Sonunda, denemek için çıktı da açılacak.' -ForegroundColor Yellow
if (!$Yes -and (Read-Host 'Devam etmek için EVET yazın') -cne 'EVET') {
    Write-Host 'İptal edildi, hiçbir şey çalıştırılmadı.'
    exit 1
}

# Her koşuya yeni klasör: eski sürümün eksik yakalamaları yeniden kullanılmasın
if (!$OutputDirectory) {
    $OutputDirectory = Join-Path $file.DirectoryName ('{0}-Krypton-{1:yyyyMMdd-HHmmss}' -f $file.BaseName, (Get-Date))
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).ProviderPath
$log = Join-Path $OutputDirectory 'krypton-log.txt'

& dotnet $krypton $file.FullName --allow-execution --no-pause --output $OutputDirectory | Tee-Object -FilePath $log
if ($LASTEXITCODE -ne 0) { Stop-WithError "Çıktı üretilemedi (kod $LASTEXITCODE). Ayrıntı: $log" }

$output = Join-Path $OutputDirectory "$($file.BaseName)-Devirtualized$($file.Extension)"
if (!(Test-Path -LiteralPath $output)) { Stop-WithError "Çıktı dosyası yok: $output" }
Write-Host ''
Write-Host "Çıktı: $output"
Write-Host "Log:   $log"
if ($file.Extension -ne '.exe') {
    Write-Host 'Bu bir kitaplık, tek başına açılmaz; açılış denemesi yapılmadı.'
    exit 0
}

# Çöken program hata penceresiyle açık kalmasın, yoksa çalışıyor sanılır. Alt süreç bu ayarı devralır.
$native = Add-Type -PassThru -Name ErrorMode -Namespace Krypton -MemberDefinition `
    '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern uint SetErrorMode(uint mode);'
[void]$native::SetErrorMode(0x8003)

function Write-Result([string]$message, [string]$color) {
    Write-Host "SONUÇ: $message" -ForegroundColor $color
    "SONUÇ: $message" | Out-File -FilePath $log -Append
}

Write-Host "Çıktı deneniyor (en çok $WaitSeconds saniye)..." -ForegroundColor Cyan
$start = New-Object System.Diagnostics.ProcessStartInfo $output
$start.UseShellExecute = $false
$start.WorkingDirectory = $file.DirectoryName
try { $process = [System.Diagnostics.Process]::Start($start) }
catch { Write-Result "ÇIKTI AÇILMADI: $($_.Exception.Message)" Red; exit 3 }

if (!$process.WaitForExit($WaitSeconds * 1000)) {
    $process.Refresh()
    if ($process.MainWindowHandle -ne 0) {
        Write-Result "ÇALIŞIYOR, penceresi açıldı: '$($process.MainWindowTitle)'" Green
    }
    else {
        Write-Result 'ÇALIŞIYOR (çökmedi, görünen bir penceresi yok).' Green
    }
    exit 0
}

# Çökmelerin kodu negatiftir: 0xE0434352 (.NET hatası), 0xC0000005, 0x80131623 (FailFast)...
if ($process.ExitCode -lt 0) {
    Write-Result ('ÇIKTI ÇÖKTÜ, kod 0x{0:X8}. Bu klasördeki logu paylaşın: {1}' -f $process.ExitCode, $OutputDirectory) Red
    exit 3
}
Write-Result "ÇÖKMEDEN KAPANDI, kod $($process.ExitCode). Pencereli bir programsa kendini kapatmış olabilir." Yellow
exit 0
