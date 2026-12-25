package console

// Running is what a finished installation prints.
const Running = `
Nazar is running. Open it in a browser:

  %s

The browser warns once, because the server made its own certificate. Its key is
  %s

Connect another server: sudo nazar invite
Use it in the terminal: nazar connect %s
If a firewall is on, open port 8787, for example: sudo ufw allow 8787/tcp`

// turkish holds the words only the terminal uses. The others come from the web interface.
var turkish = map[string]string{
	"Watching %s for attacks. Stop with Ctrl-C.": "Saldırılar için izleniyor: %s. Durdurmak için Ctrl-C.",
	"Checked %d lines from the last %s.":         "Son %[2]s içindeki %[1]d satır incelendi.",
	"%d of them could not be read.":              "%d satır okunamadı.",
	"Nothing suspicious so far.":                 "Şu ana kadar şüpheli bir şey yok.",
	"Found so far:":                              "Şu ana kadar bulunanlar:",
	"No open alerts.":                            "Açık alarm yok.",
	"No alerts.":                                 "Alarm yok.",
	"No events match.":                           "Eşleşen olay yok.",
	"live":                                       "canlı",
	"no connection":                              "bağlantı yok",
	"open":                                       "açık",
	"Loading":                                    "Yükleniyor",
	"move":                                       "gez",
	"details":                                    "ayrıntı",
	"back":                                       "geri",
	"resolved":                                   "çözüldü",
	"false alarm":                                "yanlış alarm",
	"investigating":                              "inceleniyor",
	"find":                                       "bul",
	"level":                                      "önem",
	"order":                                      "sıra",
	"quit":                                       "çık",
	"all":                                        "hepsi",
	"Find":                                       "Bul",
	"First seen":                                 "İlk görülme",
	"Last seen":                                  "Son görülme",
	"Times":                                      "Kaç kez",
	"Who":                                        "Kim",
	"Technique":                                  "Teknik",
	"Status":                                     "Durum",
	"Evidence":                                   "Kanıt",
	"The events are no longer stored.":           "Olaylar artık saklanmıyor.",
	"Events in 24 hours":                         "24 saatteki olay",
	"Open alerts":                                "Açık alarm",
	"Servers sending logs":                       "Log gönderen sunucu",
	"silent":                                     "sessiz",
	"Alert %s: %s":                               "Alarm %s: %s",
	"This server made its own certificate. Compare its key with the one on the Connections page:": "Bu sunucu sertifikasını kendi üretti. Anahtarını Bağlantılar sayfasındakiyle karşılaştır:",
	"Trust this server? [y/N] ":          "Bu sunucuya güveniyor musun? [e/H] ",
	"Code from your authenticator app: ": "Doğrulama uygulamandaki kod: ",
	"Connected to %s as %s. The key is in %s and can be deleted on the Connections page.\nTry: nazar top": "%s sunucusuna %s olarak bağlandın. Anahtar %s dosyasında, Bağlantılar sayfasından silinebilir.\nDene: nazar top",
	"Disconnected. The key was deleted.":                                     "Bağlantı kesildi, anahtar silindi.",
	"%s was changed by hand and stays as it is.":                             "%s elle değiştirilmiş, olduğu gibi bırakıldı.",
	"Installing the server":                                                  "Sunucu kuruluyor",
	"Create the first administrator in the browser with this setup code: %s": "İlk yöneticiyi tarayıcıda şu kurulum koduyla oluştur: %s",
	"Choose a password for the administrator %s, 12 or more characters.":     "Yönetici %s için en az 12 karakterli bir şifre seç.",
	"Found on this machine:":                                                 "Bu makinede bulunanlar:",
	"System":                                                                 "Sistem", "Web server": "Web sunucusu", "Programs": "Programlar",
	"Make room before the logs fill the disk.":  "Kayıtlar diski doldurmadan yer aç.",
	"running, but its access log was not found": "çalışıyor ama erişim kaydı bulunamadı",
	"In a container it writes elsewhere. Add the file in /etc/systemd/system/nazar-agent.service, which says how.": "Kapsayıcıda çalışıyorsa kaydı başka yerdedir. Dosyayı /etc/systemd/system/nazar-agent.service içine ekle, nasıl ekleneceği orada yazar.",
	"started programs are not recorded": "başlatılan programlar kaydedilmiyor",
	"To see them, install auditd and add to /etc/audit/rules.d/nazar.rules: -a always,exit -F arch=b64 -S execve":  "Görmek için auditd kur ve /etc/audit/rules.d/nazar.rules dosyasına ekle: -a always,exit -F arch=b64 -S execve",
	"Will someone look at the alerts every day? Then more rules are worth it, they are a download of 3 MB. [y/N] ": "Alarmlara her gün bakan biri olacak mı? Olacaksa daha çok kural işe yarar, 3 MB indirilir. [e/H] ",
	"The rules were not added: %s\nYou can choose them later on the Rules page.":                                   "Kurallar eklenemedi: %s\nDaha sonra Kurallar sayfasından seçebilirsin.",
	"The rules were added.": "Kurallar eklendi.",
	"Webhook address for messages in Slack, Discord or Mattermost (Enter for none): ": "Slack, Discord veya Mattermost bildirimi için webhook adresi (yoksa Enter): ",
	"A test message was sent.":                     "Deneme mesajı gönderildi.",
	"That did not work: %s":                        "Olmadı: %s",
	"Run this on the other server within an hour:": "Bir saat içinde diğer sunucuda şunu çalıştır:",
	"Sending %s to %s. Stop with Ctrl-C.":          "%s kayıtları %s adresine gönderiliyor. Durdurmak için Ctrl-C.",
	"This machine now sends its logs to %s:":       "Bu makine artık kayıtlarını %s adresine gönderiyor:",
	"%s was removed.":                              "%s kaldırıldı.",
	"The data in %s was kept.":                     "%s içindeki veriler silinmedi.",
	Running: `
Nazar çalışıyor. Tarayıcıda aç:

  %s

Sunucu sertifikasını kendi ürettiği için tarayıcı bir kez uyarır. Anahtarı:
  %s

Başka bir sunucu bağla: sudo nazar invite
Terminalden kullan: nazar connect %s
Güvenlik duvarı açıksa 8787 kapısını aç, örneğin: sudo ufw allow 8787/tcp`,
	"Version %s is already the version of the server.": "Sürüm %s, sunucununkiyle aynı.",
	"This machine now runs version %s.":                "Bu makine artık %s sürümünü çalıştırıyor.",
	"Logs":                                             "Kayıtlar", "Server": "Sunucu", "Agent": "Ajan", "Disk": "Disk", "Backup": "Yedek", "Connection": "Bağlantı", "Version": "Sürüm", "Clock": "Saat", "Terminal": "Terminal",
	"running": "çalışıyor", "not running": "çalışmıyor", "none yet": "henüz yok",
	"none found in the usual places":                                               "bilinen yerlerde bulunamadı",
	"%s cannot be read":                                                            "%s okunamıyor",
	"%.1f GB free of %.1f GB":                                                      "%.1f GB boş, toplam %.1f GB",
	"the server has %s":                                                            "sunucuda %s var",
	"differs from the server by %s":                                                "sunucudan %s farklı",
	"connected to %s":                                                              "%s adresine bağlı",
	"Name a file, for example: nazar check /path/to/access.log":                    "Bir dosya adı ver, örneğin: nazar check /yol/access.log",
	"Run this with sudo.":                                                          "Bunu sudo ile çalıştır.",
	"See the reason with: journalctl -u nazar":                                     "Nedenini şununla gör: journalctl -u nazar",
	"See the reason with: journalctl -u nazar-agent":                               "Nedenini şununla gör: journalctl -u nazar-agent",
	"Make room, or lower -max-size in nazar.service.":                              "Yer aç ya da nazar.service içindeki -max-size değerini düşür.",
	"Make one now: sudo systemctl start nazar-backup":                              "Şimdi al: sudo systemctl start nazar-backup",
	"The daily backup did not run, see: journalctl -u nazar-backup":                "Günlük yedek çalışmamış, bak: journalctl -u nazar-backup",
	"The server has another key. If it was set up again, join again: nazar invite": "Sunucunun anahtarı farklı. Yeniden kurulduysa tekrar bağlan: nazar invite",
	"Check that the server runs and that port 8787 is open.":                       "Sunucunun çalıştığından ve 8787 kapısının açık olduğundan emin ol.",
	"Run: sudo nazar update":                                                       "Çalıştır: sudo nazar update",
	"Turn on time synchronization: sudo timedatectl set-ntp true":                  "Saat eşitlemesini aç: sudo timedatectl set-ntp true",
	"Sign in again with: nazar connect":                                            "Yeniden giriş yap: nazar connect",
	"Window too small":                                                             "Pencere çok küçük",
}
