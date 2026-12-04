// Nœud Code "Nettoyer URLs" (Run Once for All Items)
// À placer entre "Extract IOCs" et "Route par type".
// Retire identifiants, paramètres et fragment des liens avant VirusTotal et urlscan.io.
// MODE : 'sans-parametres' (garde le chemin) ou 'domaine-seul' (le plus strict).
const MODE = 'sans-parametres';

function cleanUrl(raw) {
  // Sans objet URL (absent du bac à sable n8n) : retire identifiants, paramètres et fragment
  const m = /^(https?):\/\/(?:[^\/?#@\s]*@)?([^\/?#\s]+)([^?#\s]*)/i.exec(String(raw).trim());
  if (!m) return null;
  let path = m[3] || '/';
  if (MODE === 'domaine-seul') path = '/';
  return m[1].toLowerCase() + '://' + m[2].toLowerCase() + path;
}

const out = [];
const seen = new Set();
for (const item of $input.all()) {
  const j = item.json;
  if (j.type !== 'url') { out.push(item); continue; }
  const c = cleanUrl(j.value);
  if (!c || seen.has(c)) continue;          // lien invalide ou doublon après nettoyage
  seen.add(c);
  out.push({ json: { ...j, value: c, stripped: c !== j.value } });
}

// Si plus rien à analyser, on retombe sur la branche "none"
if (!out.length) {
  const f = $input.first().json;
  out.push({ json: { from: f.from, subject: f.subject, type: 'none', value: '' } });
}
return out;
