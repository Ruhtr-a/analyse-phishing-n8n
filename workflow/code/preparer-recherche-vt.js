// Nœud Code "Préparer recherche VT" (Run Once for All Items)
// Calcule l'identifiant VirusTotal du lien (SHA-256 de l'URL) : l'URL elle-même n'est pas envoyée.
const crypto = require('crypto');

return $input.all().map(item => ({
  json: {
    ...item.json,
    vtId: crypto.createHash('sha256').update(String(item.json.value)).digest('hex')
  }
}));
