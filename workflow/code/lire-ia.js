// Nœud Code "Lire IA" (Run Once for All Items)
// Lit la réponse JSON de Groq et restitue le mail d'origine avec sa pièce jointe.
const orig = $('Analyse expéditeur').all();

return $input.all().map((item, i) => {
  const base = orig[i] || orig[0];
  const j = item.json;
  let ai;

  try {
    if (j.error) throw new Error('appel Groq en échec');
    const p = JSON.parse(j.choices[0].message.content);
    let score = Math.round(Number(p.score));
    if (!Number.isFinite(score)) throw new Error('score invalide');
    score = Math.max(0, Math.min(100, score));
    // Le verdict est recalculé depuis le score, jamais repris tel quel du modèle
    const verdict = score >= 70 ? 'phishing' : score >= 35 ? 'suspect' : 'legitime';
    const raisons = Array.isArray(p.raisons)
      ? p.raisons.slice(0, 5).map(r => String(r).slice(0, 200))
      : [];
    ai = { ok: true, score, verdict, raisons };
  } catch (e) {
    ai = { ok: false, error: e.message };
  }

  return { json: { ...base.json, ai }, binary: base.binary };
});
