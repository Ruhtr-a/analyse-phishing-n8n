# Workflow

`analyse-phishing-v5.json` est l'export n8n du workflow (sans clés API, sans adresse e-mail réelle : remplacée par `votre.adresse@gmail.com`). Importez-le dans n8n : voir l'étape 3.8 du [README principal](../README.md).

Avant de publier un nouvel export, ouvrez le fichier et vérifiez qu'il ne contient ni clé API, ni mot de passe, ni votre adresse e-mail, et qu'aucune donnée épinglée (`pinData`) ne contient de vrai mail.

## Code des nœuds Code

| Fichier | Nœud | Rôle |
| --- | --- | --- |
| `code/nettoyer-urls.js` | Nettoyer URLs | Retire identifiants, paramètres et fragment des liens |
| `code/preparer-ia.js` | Préparer IA | Nettoie et masque le texte, construit la requête Groq |
| `code/lire-ia.js` | Lire IA | Lit la réponse de l'IA, recalcule le verdict depuis le score |
| `code/preparer-recherche-vt.js` | Préparer recherche VT | Empreinte SHA-256 du lien |
| `code/resume-vt-lien.js` | Résumé VT lien | Lien connu, inconnu ou indisponible, âge du rapport |
| `code/calculer-le-verdict.js` | Calculer le verdict | Score global, planchers, defang, rédaction du mail |
| `code/verdict-texte-seul.js` | Verdict texte seul | Verdict pour un mail sans lien ni pièce jointe |

Les nœuds `Analyse expéditeur`, `Résumé urlscan` et `Extract IOCs` ne sont pas repris ici : leur code figure dans l'export JSON.

`MON_ADRESSE` (dans `calculer-le-verdict.js` et `verdict-texte-seul.js`) est à remplacer par l'adresse qui reçoit le verdict, **dans les nœuds n8n** (pas seulement dans ces fichiers de référence).

## Nœuds HTTP Request (sans fichier de code)

| Nœud | Requête | Authentification |
| --- | --- | --- |
| `VT recherche URL` | `GET https://www.virustotal.com/api/v3/urls/{{ $json.vtId }}` | Header Auth (`x-apikey`), **On Error : Continue (using regular output)** |
| `VT rapport fichier` | `GET https://www.virustotal.com/api/v3/files/{{ $json.value }}` | Header Auth (`x-apikey`), On Error : Continue |
| `Groq analyse` | `POST https://api.groq.com/openai/v1/chat/completions`, corps `{{ JSON.stringify($json.groqBody) }}` | Bearer Auth `Groq API`, On Error : Continue |

## Placement

Sortie `url` de `Route par type` : `Préparer recherche VT` > `VT recherche URL` > `Résumé VT lien` > entrée du `Merge`. La même sortie `url` alimente aussi `urlscan soumettre` > `Wait urlscan` > `Get a scan` > `Résumé urlscan` > `Merge`. La sortie `file` va à `VT rapport fichier` > `Merge`. La sortie `none` va à `Verdict texte seul` > `Send an Email`.

## Attention

- `NODE_FUNCTION_ALLOW_BUILTIN=crypto` est requis (calcul du SHA-256).
- `Résumé VT lien` associe les résultats aux liens **par position** : ne placez pas de nœud qui filtre ou réordonne les items entre `VT recherche URL` et lui.
- Le bac à sable des nœuds Code de n8n ne fournit pas l'objet `URL` : ne « simplifiez » pas `nettoyer-urls.js` avec `new URL(...)`.
- Ne renommez pas les nœuds : certains codes les citent par leur nom (`Extract IOCs`, `Lire IA`...).
- `MODE` doit avoir la même valeur dans `Nettoyer URLs` et `Préparer IA`.
