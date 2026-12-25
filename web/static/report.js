import { t, lang } from './i18n.js';
import { NAME } from './brand.js';

// Log lines are written by attackers. Inline values lose backticks and line breaks, and
// evidence goes into a fence longer than any run of backticks inside it, so no log line can
// add headings, links or images to the report.
const code = (s) => `\`${String(s).replace(/[`\r\n|]/g, ' ').trim() || ' '}\``;
export function fence(text) {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
  const bar = '`'.repeat(longest + 1);
  return `${bar}text\n${text}\n${bar}`;
}

const ADVICE = {
  credential_access: ['Change the passwords and keys of every account listed above.', 'Yukarıdaki tüm hesapların şifrelerini ve anahtarlarını değiştir.'],
  initial_access: ['Block the source addresses and close the way they came in.', 'Kaynak adresleri engelle ve girdikleri yolu kapat.'],
  execution: ['Isolate the affected servers from the network before you examine them.', 'Etkilenen sunucuları incelemeden önce ağdan ayır.'],
  persistence: ['Look for new accounts, scheduled tasks, kernel modules and web shells. Rebuild the server if in doubt.', 'Yeni hesap, zamanlanmış görev, çekirdek modülü ve zararlı web dosyası ara. Emin değilsen sunucuyu baştan kur.'],
  privilege_escalation: ['Assume that the attacker had full control of the server.', 'Saldırganın sunucuda tam yetki aldığını varsay.'],
  defense_evasion: ['Do not trust logs that are only stored on the affected servers.', 'Yalnızca etkilenen sunucuda duran loglara güvenme.'],
  discovery: ['Check which machines the intruder could reach from there.', 'Saldırganın oradan hangi makinelere ulaşabildiğini kontrol et.'],
  lateral_movement: ['Search the machines that were tried for successful logins.', 'Denenen makinelerde başarılı giriş olup olmadığına bak.'],
  impact: ['Check that your backups exist and can be restored.', 'Yedeklerin durduğunu ve geri yüklenebildiğini kontrol et.'],
};

export const advice = (stages) => stages.filter((s) => ADVICE[s]).map((s) => ADVICE[s][lang === 'tr' ? 1 : 0]);

// report builds a Markdown document. evidence maps alert IDs to their events.
export function report(incident, evidence, stamp, history = []) {
  const tr = lang === 'tr', list = (xs) => (xs.length ? xs.map(code).join(', ') : '–');
  const lines = [
    `# ${tr ? 'Saldırı raporu' : 'Incident report'}`, '',
    `| | |`, `|---|---|`,
    `| ${t('Severity')} | ${t(incident.level[0].toUpperCase() + incident.level.slice(1))} |`,
    `| ${tr ? 'Başlangıç' : 'Start'} | ${stamp(incident.first_seen)} |`,
    `| ${tr ? 'Son hareket' : 'Last activity'} | ${stamp(incident.last_seen)} |`,
    `| ${tr ? 'Saat dilimi' : 'Time zone'} | ${Intl.DateTimeFormat().resolvedOptions().timeZone} |`,
    `| ${tr ? 'Kaynak adresler' : 'Source addresses'} | ${list(incident.addresses)} |`,
    `| ${tr ? 'Hesaplar' : 'Accounts'} | ${list(incident.accounts)} |`,
    `| ${tr ? 'Sunucular' : 'Servers'} | ${list(incident.hosts)} |`, '',
  ];
  const todo = advice(incident.stages);
  if (todo.length) lines.push(`## ${tr ? 'Yapılacaklar' : 'What to do'}`, '', ...todo.map((s) => `- [ ] ${s}`), '');
  lines.push(`## ${tr ? 'Zaman çizelgesi' : 'Timeline'}`, '');
  for (const a of incident.alerts) {
    lines.push(`### ${stamp(a.first_seen)} ${t(a.title).replace(/[\r\n]/g, ' ')}`, '');
    const who = Object.entries(a.entity || {}).map(([k, v]) => `${k} ${code(v)}`).join(', ');
    if (who) lines.push(who, '');
    const events = evidence.get(a.id) || [];
    lines.push(events.length ? fence(events.map((e) => `${stamp(e.time)}  ${e.message.replace(/[\r\n]+/g, ' ')}`).join('\n')) : tr ? 'Olaylar okunamadı veya saklama süresi doldu.' : 'The events could not be read or have passed the retention period.', '');
  }
  const said = history.filter((e) => e.kind === 'comment');
  if (said.length) lines.push(`## ${tr ? 'Notlar' : 'Notes'}`, '', ...said.flatMap((e) => [`${stamp(e.time)} ${code(e.actor)}`, '', fence(e.text), '']));
  lines.push(tr ? `Bu rapor ${NAME} kurallarının bulduklarını gösterir. Kuralların görmediği adımlar olabilir.` : `This report shows what the ${NAME} rules found. There may be steps they did not see.`, '');
  return lines.join('\n');
}
