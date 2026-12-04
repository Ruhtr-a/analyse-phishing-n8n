// Nœud Code "Résumé VT lien" (Run Once for All Items)
// Résume la recherche VirusTotal par empreinte (aucune URL soumise).
// Le nœud HTTP renvoie un item par lien, dans le même ordre que "Préparer recherche VT".
const sources = $('Préparer recherche VT').all();
const now = Date.now() / 1000;

return $input.all().map((item, i) => {
  const j = item.json;
  const url = sources[i] ? sources[i].json.value : '';
  const a = j.data && j.data.attributes;

  if (!a || !a.last_analysis_stats) {
    // Erreur 404 = lien inconnu de VirusTotal ; autre erreur (clé, quota...) = résultat indisponible
    const txt = JSON.stringify(j.error || '').toLowerCase();
    const inconnu = txt.includes('404') || txt.includes('not found') || txt.includes('could not be found');
    return { json: { source: 'vt-url', url, known: false, unavailable: !inconnu } };
  }

  const s = a.last_analysis_stats;
  return { json: {
    source: 'vt-url',
    url,
    known: true,
    malicious: s.malicious || 0,
    suspicious: s.suspicious || 0,
    clean: (s.harmless || 0) + (s.undetected || 0),
    ageDays: a.last_analysis_date ? Math.floor((now - a.last_analysis_date) / 86400) : null
  } };
});
