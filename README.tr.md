<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/gecko-dark.webp">
    <img src="docs/gecko-light.webp" alt="Karakterlerden oluşan, yürüyen bir gecko" width="460">
  </picture>
</p>

# Yamori

[English](README.md)

Yamori (家守), Japonya'da evlerin duvarlarında yaşayan küçük gekonun adıdır ve "evi koruyan" demektir.

Yamori, sunucuların ve ağ cihazlarının kayıtlarını toplayıp saldırıları bulan bir güvenlik izleme programıdır (SIEM). Birbiriyle ilgili alarmları tek bir saldırı hikâyesinde birleştirir: saldırgan nereden girdi, hangi hesabı ele geçirdi, hangi makineye geçti. Tek dosyadan oluşur; ayrı bir veritabanı ya da servis istemez.

![İlk şifre denemesinden AWS hesabına kadar tek bir saldırı](docs/incident-tr.webp)

Görüntü demodan, kayıtlar taklit. Koyu tema da var.

## Neden

Güvenlik izleme ürünlerinin çoğu ayrı sunucular ve bir uzman ister. Yamori küçük ekipler için yazıldı: boştayken yaklaşık 33 MB bellek kullanır, arayüzü ve terminali Türkçe konuşur, her olayda ne yapılacağını söyler.

## Denemek için

Apple işlemcili Mac'te:

```bash
curl -fL -o yamori https://github.com/garmoths/yamori/releases/latest/download/yamori-darwin-arm64 && chmod +x yamori && ./yamori demo
```

Linux'ta (ARM için `amd64` yerine `arm64` yaz):

```bash
curl -fL -o yamori https://github.com/garmoths/yamori/releases/latest/download/yamori-linux-amd64 && chmod +x yamori && ./yamori demo
```

Windows dosyası ve sağlama toplamları [sürümler sayfasında](https://github.com/garmoths/yamori/releases).

Demo, taklit edilen bir saldırıyı oynatır ve http://127.0.0.1:8787 adresi için bir şifre yazar. Bilgisayarının dışına bağlanmaz.

Bir Linux sunucunun saldırıya uğrayıp uğramadığına kurulum yapmadan bakmak için:

```bash
sudo ./yamori check
```

## Neler yapar

- Linux, Windows, web, posta ve FTP sunucusu, AWS, Suricata ve güvenlik duvarı kayıtlarını okur.
- MITRE ATT&CK ile eşlenmiş 295 kuralla gelir. İstenirse SigmaHQ topluluğunun 3.302 kuralını da kullanır.
- Yeni bir kural paketi açılmadan önce, son yedi günün kayıtlarında kaç alarm daha çıkacağını gösterir.
- Alarmları birleştirir, saldırıyı adım adım yeniden oynatır, rapor üretir.
- Yönetim panellerine küçük bir pencere olarak eklenebilir.

## Ölçülen sonuçlar

- Kurallar yazılırken bakılmamış 114 herkese açık saldırı kaydının 108'inde ilk denemede alarm verdi. Saldırıyla ilgisi olmayan "kayıt silindi" alarmları sayılmazsa 101 (%89).
- Kimsenin saldırmadığı bir Windows Server 2022'nin 242.133 kaydında önce 17, ayarlamadan sonra 3 yanlış alarm çıktı.
- Sunucu yük altında 10 kez zorla kapatıldı: 600.000 satırda kayıp ve tekrar yok.

Ölçümlerin ayrıntısı ve neyi göstermedikleri [İngilizce sayfada](docs/RESULTS.md).

## Durumu

Geliştirme sürüyor. Kurulum programı henüz gerçek bir sunucuda değil, yalnızca taklit edilen bir sistemde denendi. Windows için ajan servisi henüz yok. Sürümler [CHANGELOG.md](CHANGELOG.md) dosyasında.

## Lisans

[Apache License 2.0](LICENSE). SigmaHQ kuralları Yamori'nin parçası değildir, yalnızca istenirse indirilir ve kendi lisansları vardır.
