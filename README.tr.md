<img src="docs/logo.svg" alt="" width="96">

# Yamori

[English](README.md)

Yamori (家守), Japonya'da evlerin duvarlarında yaşayan küçük gekonun adıdır ve "evi koruyan" demektir.

Yamori, sunucuların ve ağ cihazlarının kayıtlarını toplayıp saldırıları bulan bir güvenlik izleme programıdır (SIEM). Birbiriyle ilgili alarmları tek bir saldırı hikâyesinde birleştirir: saldırgan nereden girdi, hangi hesabı ele geçirdi, hangi makineye geçti. Tek dosyadan oluşur; ayrı bir veritabanı ya da servis istemez.

![İlk şifre denemesinden AWS hesabına kadar tek bir saldırı](docs/screens/tr/incident.webp)

<table>
  <tr>
    <td width="50%" valign="top"><img src="docs/screens/tr/overview.webp" alt="Genel bakış"><br><b>Genel bakış</b><br>Şu an seni bekleyenler ve son bir günün özeti.</td>
    <td width="50%" valign="top"><img src="docs/screens/tr/assets.webp" alt="Varlıklar"><br><b>Varlıklar</b><br>Makineler, hesaplar ve adresler, riske göre sıralı.</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><img src="docs/screens/tr/coverage.webp" alt="Kapsam"><br><b>Kapsam</b><br>Kuralların hangi saldırı tekniklerini görebildiği.</td>
    <td width="50%" valign="top"><img src="docs/screens/tr/search.webp" alt="Olaylar"><br><b>Olaylar</b><br>Saklanan bütün kayıtlarda arama.</td>
  </tr>
</table>

Görüntüler demodan, kayıtlar taklit. Koyu tema da var.

## Neden

Güvenlik izleme ürünlerinin çoğu ayrı sunucular ve bir uzman ister. Yamori küçük ekipler için yazıldı: boştayken yaklaşık 33 MB bellek kullanır, arayüzü ve terminali Türkçe konuşur, her olayda ne yapılacağını söyler.

## Denemek için

Go 1.27 veya daha yenisi gerekir.

```bash
git clone https://github.com/garmoths/yamori.git
```

```bash
cd yamori && go run ./cmd/yamori demo
```

Demo, taklit edilen bir saldırıyı oynatır ve http://127.0.0.1:8787 adresi için bir şifre yazar. Bilgisayarının dışına bağlanmaz.

Bir Linux sunucunun saldırıya uğrayıp uğramadığına kurulum yapmadan bakmak için:

```bash
sudo ./yamori check
```

## Neler yapar

- Linux, Windows, web sunucusu, AWS ve güvenlik duvarı kayıtlarını okur.
- MITRE ATT&CK ile eşlenmiş 267 kuralla gelir. İstenirse SigmaHQ topluluğunun 3.302 kuralını da kullanır.
- Yeni bir kural paketi açılmadan önce, son yedi günün kayıtlarında kaç alarm daha çıkacağını gösterir.
- Alarmları birleştirir, saldırıyı adım adım yeniden oynatır, rapor üretir.
- Yönetim panellerine küçük bir pencere olarak eklenebilir.

## Ölçülen sonuçlar

- Kurallar yazılırken bakılmamış 114 herkese açık saldırı kaydının 108'inde ilk denemede alarm verdi. Saldırıyla ilgisi olmayan "kayıt silindi" alarmları sayılmazsa 101 (%89).
- Kimsenin saldırmadığı bir Windows Server 2022'nin 242.133 kaydında önce 17, ayarlamadan sonra 3 yanlış alarm çıktı.
- Sunucu yük altında 10 kez zorla kapatıldı: 600.000 satırda kayıp ve tekrar yok.

Ölçümlerin ayrıntısı ve neyi göstermedikleri [İngilizce sayfada](README.md#measured-results).

## Durumu

Geliştirme sürüyor. Kurulum programı henüz gerçek bir sunucuda değil, yalnızca taklit edilen bir sistemde denendi. Windows için ajan servisi henüz yok. Sürümler [CHANGELOG.md](CHANGELOG.md) dosyasında.
