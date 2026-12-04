// Nœud Code "Verdict texte seul" (Run Once for All Items)
// Sortie "none" du Switch : mail sans lien ni pièce jointe.
// Remplacez MON_ADRESSE par votre adresse avant utilisation.
const MON_ADRESSE = 'votre.adresse@gmail.com';

// Defang : hxxps://example[.]com (le lien du rapport urlscan reste cliquable)
function defang(text) {
  return String(text || '').replace(/\b(?:https?|ftp):\/\/[^\s<>"')\]]+/gi, u =>
    /^https:\/\/urlscan\.io\/result\//i.test(u) ? u
      : u.replace(/^http/i, 'hxxp').replace(/^ftp/i, 'fxp').replace(/\./g, '[.]'));
}

return $input.all().map(item => {
  const j = item.json;
  // Extract IOCs ne transmet que from, subject, type, value : on relit sender et ai ici
  const src = $('Lire IA').first().json;
  const s = src.sender;
  const ai = src.ai || { ok: false, error: 'absent' };

  // Score global : l'IA et l'expéditeur peuvent durcir, jamais adoucir
  let score = (ai.ok ? ai.score : 0) + s.points * 6;
  if (s.dmarc === 'fail') score = Math.max(score, 60);
  score = Math.min(100, score);

  const level = score >= 70 ? 2 : (score >= 35 ? 1 : 0);
  const tags = ['RIEN A ANALYSER', 'SUSPECT', 'ALERTE'];
  const verdicts = [
    'AUCUN SIGNE DE PHISHING (mail sans lien ni pièce jointe)',
    'SUSPECT - ne répondez pas',
    'PHISHING PROBABLE - ne répondez pas'
  ];

  const senderLines = [
    'Adresse : ' + s.fromAddr,
    'SPF : ' + s.spf + ' | DKIM : ' + s.dkim + ' | DMARC : ' + s.dmarc
  ].concat(s.flags.length ? s.flags.map(f => '! ' + f) : ['Aucune anomalie détectée']);

  const aiLines = ai.ok
    ? ['Score IA : ' + ai.score + '/100 (' + ai.verdict + ')'].concat(ai.raisons.map(r => '- ' + r))
    : ['Analyse IA indisponible (' + (ai.error || 'erreur') + ') : verdict basé sur les règles seules'];

  return { json: {
    to: MON_ADRESSE,
    subject: defang('[Analyse phishing - ' + tags[level] + '] ' + j.subject),
    body: defang('MAIL ANALYSE : ' + j.subject + '\nExpediteur : ' + j.from +
          '\n\nVERDICT : ' + verdicts[level] + '\nScore global : ' + score + '/100' +
          '\n\nCe mail ne contient ni lien ni pièce jointe : analyse limitée à l\'expéditeur et au texte.' +
          '\n\nAnalyse de l\'expéditeur :\n' + senderLines.join('\n') +
          '\n\nAnalyse IA :\n' + aiLines.join('\n'))
  } };
});
