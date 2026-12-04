// Nœud Code "Calculer le verdict" (Run Once for All Items)
// Remplacez MON_ADRESSE par votre adresse avant utilisation.
const MON_ADRESSE = 'votre.adresse@gmail.com';

const lines = [];
let worst = 0;

for (const item of $input.all()) {
  const j = item.json;

  // Résultat urlscan.io (préparé par le nœud "Résumé urlscan")
  if (j.source === 'urlscan') {
    if (!j.ok) {
      lines.push('- urlscan : ' + j.url + ' : résultat indisponible');
      continue;
    }
    const lvl = j.malicious ? 2 : (j.score > 0 ? 1 : 0);
    worst = Math.max(worst, lvl);
    let txt = '- urlscan : ' + j.url + ' : score ' + j.score + (j.malicious ? ' (MALVEILLANT)' : '');
    if (j.brands.length) txt += ', marque(s) imitée(s) : ' + j.brands.join(', ');
    if (j.categories.length) txt += ', catégorie(s) : ' + j.categories.join(', ');
    if (j.domainAgeDays !== null && j.domainAgeDays < 30) txt += ' ! domaine récent (' + j.domainAgeDays + ' jours)';
    if (j.report) txt += '\n  Rapport : ' + j.report;
    lines.push(txt);
    continue;
  }

  // Recherche VirusTotal par empreinte (V5) : aucun lien n'est soumis
  if (j.source === 'vt-url') {
    if (!j.known) {
      lines.push('- VirusTotal : ' + j.url + ' : ' + (j.unavailable
        ? 'recherche indisponible'
        : 'lien inconnu de VirusTotal (non envoyé, aucune analyse)'));
      continue;
    }
    const lvl = j.malicious >= 3 ? 2 : (j.malicious > 0 || j.suspicious > 0 ? 1 : 0);
    worst = Math.max(worst, lvl);
    let txt = '- VirusTotal : ' + j.url + ' : ' + j.malicious + ' malveillant(s), ' + j.suspicious + ' suspect(s), ' + j.clean + ' sans détection';
    if (j.ageDays !== null) txt += ' (rapport vieux de ' + j.ageDays + ' jour(s))';
    if (j.ageDays !== null && j.ageDays > 30) txt += ' ! rapport ancien';
    lines.push(txt);
    continue;
  }

  // Fichier inconnu de VirusTotal (erreur 404)
  if (j.error || !j.data) {
    lines.push('- Pièce jointe inconnue de VirusTotal : à traiter avec prudence');
    continue;
  }

  const a = j.data.attributes || {};
  let label, s;

  if (j.data.type === 'file') {
    const sha = j.data.id;
    const f = $('Extract IOCs').all().find(x => x.json.value === sha);
    label = 'Fichier ' + (f ? f.json.filename : sha.slice(0, 12));
    s = a.last_analysis_stats;
  } else {
    label = j.meta && j.meta.url_info ? j.meta.url_info.url : 'URL';
    s = a.stats;
    if (a.status !== 'completed') {
      lines.push('- ' + label + ' : analyse encore en cours');
      continue;
    }
  }

  const level = s.malicious >= 3 ? 2 : (s.malicious > 0 || s.suspicious > 0 ? 1 : 0);
  worst = Math.max(worst, level);
  lines.push('- ' + label + ' : ' + s.malicious + ' malveillant(s), ' + s.suspicious + ' suspect(s), ' + (s.harmless + s.undetected) + ' sans détection');
}

const verdicts = ['AUCUNE MENACE DETECTEE', 'SUSPECT - ne cliquez pas', 'MALVEILLANT - phishing probable'];
const tags = ['OK', 'SUSPECT', 'ALERTE'];

// Analyse de l'expéditeur (nœud "Analyse expéditeur")
const sender = $('Analyse expéditeur').first().json.sender;
const senderLines = [
  'Adresse : ' + sender.fromAddr,
  'SPF : ' + sender.spf + ' | DKIM : ' + sender.dkim + ' | DMARC : ' + sender.dmarc
].concat(sender.flags.length ? sender.flags.map(f => '! ' + f) : ['Aucune anomalie détectée']);

// Analyse IA (nœud "Lire IA")
const ai = $('Lire IA').first().json.ai || { ok: false, error: 'absent' };
const aiLines = ai.ok
  ? ['Score IA : ' + ai.score + '/100 (' + ai.verdict + ')'].concat(ai.raisons.map(r => '- ' + r))
  : ['Analyse IA indisponible (' + (ai.error || 'erreur') + ') : verdict basé sur les règles seules'];

// Score global : l'IA et l'expéditeur peuvent durcir le verdict, jamais l'adoucir
let score = (ai.ok ? ai.score : 0) + sender.points * 6;
let floor = 0;
if (worst === 2) floor = 90;                         // VirusTotal / urlscan : ALERTE
else if (sender.dmarc === 'fail') floor = 60;        // DMARC en échec
else if (worst === 1) floor = 50;                    // VirusTotal / urlscan : SUSPECT
if (sender.dmarc === 'fail' && worst === 2) floor = 90;
score = Math.min(100, Math.max(score, floor));

const scoreLevel = score >= 70 ? 2 : (score >= 35 ? 1 : 0);
const finalLevel = Math.max(worst, scoreLevel);

// Defang : hxxps://example[.]com (le lien du rapport urlscan reste cliquable)
function defang(text) {
  return String(text || '').replace(/\b(?:https?|ftp):\/\/[^\s<>"')\]]+/gi, u =>
    /^https:\/\/urlscan\.io\/result\//i.test(u) ? u
      : u.replace(/^http/i, 'hxxp').replace(/^ftp/i, 'fxp').replace(/\./g, '[.]'));
}

const original = $('Extract IOCs').first().json;
return [{ json: {
  to: MON_ADRESSE,
  subject: defang('[Analyse phishing - ' + tags[finalLevel] + '] ' + original.subject),
  body: defang('MAIL ANALYSE : ' + original.subject + '\nExpediteur : ' + original.from +
        '\n\nVERDICT : ' + verdicts[finalLevel] + '\nScore global : ' + score + '/100' +
        '\n\nDetails :\n' + lines.join('\n') +
        '\n\nAnalyse de l\'expéditeur :\n' + senderLines.join('\n') +
        '\n\nAnalyse IA :\n' + aiLines.join('\n'))
} }];
