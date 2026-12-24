// The English text is the key, so a missing translation falls back to readable English.
const TR = {
  Overview: 'Genel bakış', Incidents: 'Saldırılar', Alerts: 'Alarmlar', Search: 'Arama', Rules: 'Kurallar', Admin: 'Yönetim',
  'Go to': 'Git', 'Go to a page or search events': 'Sayfaya git veya olaylarda ara', 'Switch theme': 'Temayı değiştir', 'Sign out': 'Çıkış yap', 'Sign in': 'Giriş yap',
  Name: 'Ad', Password: 'Şifre', Live: 'Canlı', Connecting: 'Bağlanıyor', Reconnecting: 'Yeniden bağlanıyor', Open: 'Açık', View: 'Göster',
  Critical: 'Kritik', High: 'Yüksek', Medium: 'Orta', Low: 'Düşük', Informational: 'Bilgi', Investigating: 'İnceleniyor', Resolved: 'Çözüldü', 'False positive': 'Yanlış alarm',
  Events: 'Olaylar', 'in the last': 'son', From: 'Başlangıç', 'Show as table': 'Tablo olarak göster', 'Latest alerts': 'Son alarmlar', 'All alerts': 'Tüm alarmlar', 'No alerts yet.': 'Henüz alarm yok.',
  'Alerts by source address': 'Kaynak adrese göre alarmlar', 'Alerts by ATT&CK technique': 'ATT&CK tekniğine göre alarmlar', 'Nothing in this period.': 'Bu aralıkta bir şey yok.',
  events: 'olay', alerts: 'alarm', now: 'şimdi', 'm ago': ' dk önce', 'h ago': ' sa önce', 'd ago': ' gün önce',
  Severity: 'Önem', Status: 'Durum', 'Any severity': 'Tüm önemler', 'Any status': 'Tüm durumlar', 'No open alerts match.': 'Eşleşen açık alarm yok.', 'No alerts match.': 'Eşleşen alarm yok.',
  'Select an alert to see its evidence.': 'Kanıtlarını görmek için bir alarm seç.', Seen: 'Görülme', Technique: 'Teknik', Rule: 'Kural', 'View definition': 'Tanımını gör', Evidence: 'Kanıt',
  'The events have passed the retention period.': 'Olayların saklama süresi doldu.', 'Search 15 minutes before and after': '15 dakika öncesini ve sonrasını ara', Note: 'Not', 'What did you find?': 'Ne buldun?',
  'Save note': 'Notu kaydet', 'Note saved': 'Not kaydedildi', 'Status changed': 'Durum değişti', 'Could not save': 'Kaydedilemedi', 'Last change by': 'Son değiştiren:',
  'Load more': 'Daha fazla', 'No events match. Try a longer time range or fewer terms.': 'Eşleşen olay yok. Aralığı genişlet veya daha az terim kullan.', 'Examples:': 'Örnekler:', 'Add to search': 'Aramaya ekle', Last: 'Son',
  'Test a rule': 'Kural dene', 'All rules': 'Tüm kurallar', 'Test on last 24 hours': 'Son 24 saatte dene', 'Log source': 'Log kaynağı', correlation: 'korelasyon', 'newest events only': 'yalnızca en yeni olaylar',
  'Run the rule against stored events to see what it would have caught. No alerts are created.': 'Kuralı kayıtlı olaylarda çalıştırıp neleri yakalayacağını gör. Alarm oluşturulmaz.', 'Nothing matched in the last 24 hours.': 'Son 24 saatte eşleşme yok.', 'events match': 'olay eşleşti',
  'Ingest tokens': "Gönderim token'ları", Created: 'Oluşturulma', Revoke: 'İptal et', Revoked: 'İptal edildi', 'Server name': 'Sunucu adı', 'Create token': 'Token oluştur', 'Copy token': "Token'ı kopyala", Copied: 'Kopyalandı',
  'Copy this token now. It is not shown again.': "Token'ı şimdi kopyala. Bir daha gösterilmez.", 'Create a token so that a server can send logs.': 'Bir sunucunun log gönderebilmesi için token oluştur.', 'Agents that use it stop sending logs.': "Bu token'ı kullanan sunucular log gönderemez.",
  Users: 'Kullanıcılar', Role: 'Yetki', Access: 'Erişim', You: 'Sen', Enable: 'Etkinleştir', Disable: 'Devre dışı bırak', 'Add user': 'Kullanıcı ekle', 'User added': 'Kullanıcı eklendi', 'Password, 12 or more characters': 'Şifre, en az 12 karakter', Viewer: 'İzleyici', Administrator: 'Yönetici', Analyst: 'Analist',
  'Audit log': 'Denetim kaydı', 'entries verified': 'kayıt doğrulandı', 'Tampering detected:': 'Kayıtlar değiştirilmiş:', Time: 'Zaman', Who: 'Kim', Action: 'İşlem', Target: 'Hedef', Address: 'Adres', 'Not saved': 'Kaydedilmedi',
  'Search events for': 'Olaylarda ara:', 'No incidents in this period.': 'Bu aralıkta saldırı yok.', 'Related alerts, joined into one story per attacker.': 'İlgili alarmlar, saldırgan başına tek hikâyede birleştirildi.',
  'Mute similar alerts': 'Benzer alarmları sustur', 'Every alert of this rule': 'Bu kuralın tüm alarmları', day: 'gün', days: 'gün', 'Why is this harmless?': 'Bu neden zararsız?', 'Applies to': 'Kapsam', Duration: 'Süre', Reason: 'Gerekçe', Mute: 'Sustur', Muted: 'Susturuldu',
  'Events are still stored and correlations still see them.': 'Olaylar yine saklanır ve korelasyonlar onları görmeye devam eder.', 'Muted alerts': 'Susturulan alarmlar', Hidden: 'Gizlenen', Until: 'Bitiş', Unmute: 'Susturmayı kaldır',
  open: 'açık', handled: 'hepsi ele alındı', on: 'hedef', as: 'hesap', steps: 'adım', 'Time range': 'Zaman aralığı', 'Older alerts are not included.': 'Daha eski alarmlar dahil değil.',
  reconnaissance: 'Keşif', initial_access: 'İçeri giriş', execution: 'Komut çalıştırma', persistence: 'Kalıcılık', privilege_escalation: 'Yetki yükseltme', defense_evasion: 'İz gizleme', credential_access: 'Şifre çalma',
  discovery: 'İç keşif', lateral_movement: 'Yayılma', collection: 'Veri toplama', exfiltration: 'Veri sızdırma', impact: 'Zarar verme',
  'SSH Login Failed': 'SSH girişi başarısız', 'SSH Login Succeeded': 'SSH girişi başarılı', 'Nazar Login Failed': 'Nazar girişi başarısız', 'Unparsed Log Line': 'Okunamayan log satırı', 'Web Page Not Found': 'Sayfa bulunamadı',
  'SSH Brute Force': 'SSH şifre tahmini (kaba kuvvet)', 'SSH Password Spraying': 'Birçok hesapta SSH şifre denemesi', 'Successful SSH Login After Brute Force': 'Şifre tahmininden sonra SSH girişi başarılı', 'Direct Root Login Over SSH': 'SSH ile doğrudan root girişi',
  'Sudo Attempt By Unauthorized User': 'Yetkisiz kullanıcı sudo denedi', 'Password Hashes Read Through Sudo': 'Şifre özetleri okundu', 'Shell Escape Through Allowed Sudo Command': 'İzinli sudo komutundan root kabuğu açıldı', 'System Logs Deleted': 'Sistem logları silindi', 'Reverse Shell Command': 'Ters kabuk: saldırgana uzaktan bağlantı açıldı',
  'Second Account With UID 0 Created': 'Gizli yönetici hesabı oluşturuldu', 'SQL Injection Attempt': 'SQL enjeksiyonu denemesi', 'Path Traversal Attempt': 'Sunucudaki dosyaları okuma denemesi', 'Log4Shell Exploitation Attempt': 'Log4Shell açığını kullanma denemesi', 'Vulnerability Scanner User Agent': 'Açık tarama aracı kullanıldı',
  'Web Shell In Upload Directory': 'Yükleme klasöründe zararlı dosya çalıştı', 'Web Content Discovery': 'Gizli sayfa taraması', 'Encoded PowerShell Command': 'Gizlenmiş PowerShell komutu', 'LSASS Memory Dump': 'Bellekten Windows şifreleri çalındı', 'Shadow Copies Deleted': 'Yedekler silindi (fidye yazılımı işareti)',
  'Office Application Started A Shell': 'Office belgesi komut çalıştırdı', 'Windows Security Log Cleared': 'Windows güvenlik kaydı silindi', 'Brute Force Against Nazar': "Nazar'a şifre tahmini saldırısı", 'Many Unparsed Log Lines': 'Çok sayıda okunamayan log satırı',
  Account: 'Hesap', 'Two-step login': 'İki adımlı giriş', 'Code from your authenticator app': 'Doğrulama uygulamandaki kod', On: 'Açık', Off: 'Kapalı', 'Turn on': 'Aç', 'Turn off': 'Kapat', 'Set up': 'Kur', Reset: 'Sıfırla', Code: 'Kod',
  'QR code for your authenticator app': 'Doğrulama uygulaması için QR kodu', 'Scan this with an authenticator app, then enter the code it shows.': 'Bunu bir doğrulama uygulamasıyla okut, sonra gösterdiği kodu gir.', 'Or type this key into the app:': 'Ya da bu anahtarı uygulamaya yaz:',
  'Two-step login is on': 'İki adımlı giriş açıldı', 'Two-step login is off': 'İki adımlı giriş kapatıldı', 'Your other sessions were signed out.': 'Diğer oturumların kapatıldı.', 'Turn off two-step login for': 'İki adımlı giriş kapatılsın mı:',
  'A stolen password alone is then not enough to sign in. If you lose your phone, an admin can reset it.': 'Açınca, çalınmış bir şifre tek başına girişe yetmez. Telefonunu kaybedersen bir yönetici sıfırlayabilir.',
  'Current password': 'Şu anki şifre', 'New password, 12 or more characters': 'Yeni şifre, en az 12 karakter', 'Change password': 'Şifreyi değiştir', 'Password changed': 'Şifre değişti',
  'wrong name or password': 'Ad veya şifre yanlış', 'wrong password': 'Şifre yanlış', 'wrong code': 'Kod yanlış', 'wrong code, check the clock of your phone': 'Kod yanlış, telefonunun saatini kontrol et', 'too many attempts, try again in a few minutes': 'Çok fazla deneme oldu, birkaç dakika sonra tekrar dene', 'sign in required': 'Giriş yapman gerekiyor', 'already exists': 'Bu ad zaten var', 'the last active admin cannot be removed': 'Son etkin yönetici kaldırılamaz', 'password must have at least 12 characters and at most 256 bytes': 'Şifre en az 12 karakter olmalı', 'your role does not allow this': 'Yetkin buna izin vermiyor',
  'Download report': 'Raporu indir', 'Report not created': 'Rapor oluşturulamadı',
  'Server Stopped Sending Logs': 'Sunucu log göndermeyi kesti', 'Last sign of life': 'Son yaşam sinyali', Silent: 'Sessiz', 
  'Program Started From Temporary Directory': 'Geçici klasörden program çalıştırıldı', 'Kernel Module Loaded By Hand': 'Çekirdeğe elle modül yüklendi', 'Linux Auditing Disabled': 'Linux denetim kaydı kapatıldı', 'Forged Log Entry': 'Sahte log kaydı',
  'AWS Console Login Failed': 'AWS girişi başarısız', 'AWS Console Brute Force': 'AWS şifre tahmini', 'AWS Root Account Login': 'AWS root hesabıyla giriş', 'AWS Console Login Without MFA': 'İki adımlı doğrulama olmadan AWS girişi', 'AWS Administrator Rights Granted': 'AWS yönetici yetkisi verildi', 'AWS Monitoring Disabled': 'AWS izleme kapatıldı',
};

const saved = localStorage.getItem('lang');
export const lang = saved || (navigator.language.startsWith('tr') ? 'tr' : 'en');
document.documentElement.lang = lang;
export const t = (s) => (lang === 'tr' && Object.hasOwn(TR, s) ? TR[s] : s);
export function switchLanguage() { localStorage.setItem('lang', lang === 'tr' ? 'en' : 'tr'); location.reload(); }
